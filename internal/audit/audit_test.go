package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/data"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/api"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

var now = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

type fakeRegistry struct {
	pkgs     map[string]*pkg.Package
	inFlight atomic.Int32
	peak     atomic.Int32
}

func (f *fakeRegistry) Fetch(_ context.Context, name, _ string) (*pkg.Package, error) {
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		p := f.peak.Load()
		if n <= p || f.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(time.Millisecond)
	p, ok := f.pkgs[name]
	if !ok {
		return nil, fmt.Errorf("npm %s: %w", name, api.ErrNotFound)
	}
	cp := *p
	return &cp, nil
}

func (f *fakeRegistry) Downloads(_ context.Context, names []string) map[string]int64 {
	out := map[string]int64{}
	for _, n := range names {
		if p, ok := f.pkgs[n]; ok {
			out[n] = p.Downloads
		}
	}
	return out
}

type fakeAdvisories struct {
	ids      map[string][]string
	vulns    map[string]pkg.Vuln
	fail     bool
	mu       sync.Mutex
	lookups  map[string]int
	batchLen int
}

func (f *fakeAdvisories) Batch(_ context.Context, refs []pkg.Ref) ([][]string, error) {
	if f.fail {
		return nil, errors.New("osv down")
	}
	f.batchLen = len(refs)
	out := make([][]string, len(refs))
	for i, r := range refs {
		out[i] = f.ids[r.Name]
	}
	return out, nil
}

func (f *fakeAdvisories) Vuln(_ context.Context, id string) (pkg.Vuln, error) {
	f.mu.Lock()
	f.lookups[id]++
	f.mu.Unlock()
	v, ok := f.vulns[id]
	if !ok {
		return pkg.Vuln{}, errors.New("not found")
	}
	return v, nil
}

type fakeRepos struct{ status pkg.RepoStatus }

func (f fakeRepos) Status(context.Context, pkg.Repo) pkg.RepoStatus { return f.status }

func healthy(name string) *pkg.Package {
	return &pkg.Package{
		Ecosystem:  pkg.NPM,
		Name:       name,
		Created:    now.AddDate(-5, 0, 0),
		Current:    pkg.VersionInfo{Version: "1.0.0", Maintainers: []string{"a", "b"}},
		Repository: "github:o/" + name,
		Downloads:  1_000_000,
	}
}

func newAuditor(t *testing.T, reg *fakeRegistry, adv *fakeAdvisories) *Auditor {
	t.Helper()
	popular, err := signals.ParsePopular(data.Popular)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	return &Auditor{
		Registries: map[pkg.Ecosystem]Registry{pkg.NPM: reg},
		Advisories: adv,
		Repos:      fakeRepos{status: pkg.RepoOK},
		Evaluator:  signals.Evaluator{Now: now, Popular: popular},
		Weights:    cfg.Weights,
		Thresholds: cfg.Thresholds,
		Workers:    3,
	}
}

func deps(names ...string) []pkg.Dependency {
	out := make([]pkg.Dependency, len(names))
	for i, n := range names {
		out[i] = pkg.Dependency{Ref: pkg.Ref{Ecosystem: pkg.NPM, Name: n}}
	}
	return out
}

func TestRun(t *testing.T) {
	reg := &fakeRegistry{pkgs: map[string]*pkg.Package{
		"express": healthy("express"),
		"lodash":  healthy("lodash"),
		"evil":    healthy("evil"),
	}}
	adv := &fakeAdvisories{
		ids: map[string][]string{"lodash": {"GHSA-1", "GHSA-2"}, "evil": {"MAL-1", "GHSA-1"}},
		vulns: map[string]pkg.Vuln{
			"GHSA-1": {ID: "GHSA-1", Severity: pkg.SeverityHigh},
			"GHSA-2": {ID: "GHSA-2", Severity: pkg.SeverityLow},
		},
		lookups: map[string]int{},
	}
	results := newAuditor(t, reg, adv).Run(context.Background(), deps("express", "lodash", "evil", "expresss", "pycharm"))

	if len(results) != 5 {
		t.Fatalf("got %d results", len(results))
	}
	if got := results[0].Assessment; got.Score != 100 || got.Rating != score.Low {
		t.Errorf("express = %d %s", got.Score, got.Rating)
	}
	if got := results[1].Assessment; got.Score >= 100 || len(results[1].Package.Vulns) != 2 {
		t.Errorf("lodash = %d, vulns %v", got.Score, results[1].Package.Vulns)
	}
	if got := results[2].Assessment; got.Score != 0 || got.Rating != score.High {
		t.Errorf("evil = %d %s, want 0 HIGH (malware advisory failed to load but MAL- id is enough)", got.Score, got.Rating)
	}
	if r := results[3]; !errors.Is(r.Err, api.ErrNotFound) || r.Hint != `did you mean "express"?` {
		t.Errorf("expresss = err %v, hint %q", r.Err, r.Hint)
	}
	if r := results[4]; r.Err == nil || r.Hint != "" {
		t.Errorf("pycharm = err %v, hint %q", r.Err, r.Hint)
	}
	if adv.batchLen != 3 {
		t.Errorf("batch had %d refs, want 3", adv.batchLen)
	}
	if adv.lookups["GHSA-1"] != 1 {
		t.Errorf("GHSA-1 looked up %d times, want 1", adv.lookups["GHSA-1"])
	}
	if results[0].Package.RepoStatus != pkg.RepoOK {
		t.Errorf("repo status = %q", results[0].Package.RepoStatus)
	}
}

func TestRunAdvisoriesDown(t *testing.T) {
	reg := &fakeRegistry{pkgs: map[string]*pkg.Package{"express": healthy("express")}}
	adv := &fakeAdvisories{fail: true, lookups: map[string]int{}}
	results := newAuditor(t, reg, adv).Run(context.Background(), deps("express"))
	if !results[0].Package.VulnsUnavailable {
		t.Fatal("expected VulnsUnavailable")
	}
	if s := results[0].Assessment.Signals[0]; s.Name != signals.Vulnerabilities || !s.Skipped {
		t.Errorf("vulnerabilities signal = %+v", s)
	}
}

func TestRunBoundsConcurrency(t *testing.T) {
	reg := &fakeRegistry{pkgs: map[string]*pkg.Package{}}
	names := make([]string, 40)
	for i := range names {
		names[i] = fmt.Sprintf("pkg-%d", i)
		reg.pkgs[names[i]] = healthy(names[i])
	}
	a := newAuditor(t, reg, &fakeAdvisories{lookups: map[string]int{}})
	a.Run(context.Background(), deps(names...))
	if peak := reg.peak.Load(); peak > 3 {
		t.Fatalf("peak concurrency %d exceeds 3 workers", peak)
	}
}

func TestRunUnsupportedEcosystem(t *testing.T) {
	a := newAuditor(t, &fakeRegistry{}, &fakeAdvisories{lookups: map[string]int{}})
	results := a.Run(context.Background(), []pkg.Dependency{{Ref: pkg.Ref{Ecosystem: "cargo", Name: "serde"}}})
	if results[0].Err == nil {
		t.Fatal("expected error")
	}
}

func TestRunFillsDownloadsInOneBatch(t *testing.T) {
	reg := &countingRegistry{fakeRegistry: fakeRegistry{pkgs: map[string]*pkg.Package{"express": healthy("express"), "lodash": healthy("lodash")}}}
	reg.pkgs["lodash"].Downloads = 42
	a := newAuditor(t, &reg.fakeRegistry, &fakeAdvisories{lookups: map[string]int{}})
	a.Registries[pkg.NPM] = reg
	results := a.Run(context.Background(), deps("express", "lodash", "express"))
	if reg.batches.Load() != 1 || reg.names.Load() != 2 {
		t.Errorf("Downloads called %d times with %d names, want 1 call with 2 unique names", reg.batches.Load(), reg.names.Load())
	}
	if results[1].Package.Downloads != 42 {
		t.Errorf("lodash downloads = %d", results[1].Package.Downloads)
	}
}

type countingRegistry struct {
	fakeRegistry
	batches, names atomic.Int32
}

func (c *countingRegistry) Downloads(ctx context.Context, names []string) map[string]int64 {
	c.batches.Add(1)
	c.names.Add(int32(len(names)))
	return c.fakeRegistry.Downloads(ctx, names)
}

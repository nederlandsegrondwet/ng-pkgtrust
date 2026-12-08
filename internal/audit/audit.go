// Package audit fetches package metadata concurrently, runs every signal and
// scores the results.
package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/api"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

// Registry loads package metadata from one ecosystem.
type Registry interface {
	Fetch(ctx context.Context, name, version string) (*pkg.Package, error)
	// Downloads returns weekly download counts; unknown names are left out.
	Downloads(ctx context.Context, names []string) map[string]int64
}

// Advisories looks up known vulnerabilities.
type Advisories interface {
	Batch(ctx context.Context, refs []pkg.Ref) ([][]string, error)
	Vuln(ctx context.Context, id string) (pkg.Vuln, error)
}

// Repos verifies source repository links.
type Repos interface {
	Status(ctx context.Context, repo pkg.Repo) pkg.RepoStatus
}

// Auditor runs audits. All fields except Repos are required.
type Auditor struct {
	Registries map[pkg.Ecosystem]Registry
	Advisories Advisories
	Repos      Repos
	Evaluator  signals.Evaluator
	Weights    config.Weights
	Thresholds config.Thresholds
	Workers    int
}

// Result is the outcome for one dependency.
type Result struct {
	Dependency pkg.Dependency
	Package    *pkg.Package
	Assessment score.Assessment
	Err        error
	// Hint explains a failed lookup, such as a likely typo in the name.
	Hint string
}

// Run audits deps and returns one Result per dependency, in input order.
func (a *Auditor) Run(ctx context.Context, deps []pkg.Dependency) []Result {
	results := make([]Result, len(deps))
	var downloads map[pkg.Ecosystem]map[string]int64
	var wg sync.WaitGroup
	wg.Go(func() { downloads = a.downloads(ctx, deps) })
	forEach(len(deps), a.Workers, func(i int) {
		results[i] = a.fetch(ctx, deps[i])
	})
	wg.Wait()
	for _, r := range results {
		if p := r.Package; p != nil {
			if n, ok := downloads[p.Ecosystem][p.Name]; ok {
				p.Downloads = n
			}
		}
	}
	a.addVulns(ctx, results)
	for i := range results {
		if p := results[i].Package; p != nil {
			results[i].Assessment = score.Compute(a.Evaluator.Evaluate(p), a.Weights, a.Thresholds)
		}
	}
	return results
}

func (a *Auditor) fetch(ctx context.Context, dep pkg.Dependency) Result {
	r := Result{Dependency: dep}
	reg, ok := a.Registries[dep.Ecosystem]
	if !ok {
		r.Err = fmt.Errorf("unsupported ecosystem %q", dep.Ecosystem)
		return r
	}
	p, err := reg.Fetch(ctx, dep.Name, dep.Version)
	if err != nil {
		r.Err = err
		if errors.Is(err, api.ErrNotFound) {
			r.Hint = a.notFoundHint(dep)
		}
		return r
	}
	if a.Repos != nil {
		if repo, ok := pkg.ParseRepo(p.Repository); ok {
			p.RepoStatus = a.Repos.Status(ctx, repo)
		}
	}
	r.Package = p
	return r
}

// downloads looks up download counts for every dependency, one batch per
// ecosystem, while metadata is still being fetched.
func (a *Auditor) downloads(ctx context.Context, deps []pkg.Dependency) map[pkg.Ecosystem]map[string]int64 {
	names := map[pkg.Ecosystem][]string{}
	seen := map[pkg.Ref]bool{}
	for _, d := range deps {
		key := pkg.Ref{Ecosystem: d.Ecosystem, Name: d.Name}
		if _, ok := a.Registries[d.Ecosystem]; ok && !seen[key] {
			seen[key] = true
			names[d.Ecosystem] = append(names[d.Ecosystem], d.Name)
		}
	}
	var mu sync.Mutex
	out := make(map[pkg.Ecosystem]map[string]int64, len(names))
	var wg sync.WaitGroup
	for eco, list := range names {
		wg.Go(func() {
			counts := a.Registries[eco].Downloads(ctx, list)
			mu.Lock()
			out[eco] = counts
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

func (a *Auditor) notFoundHint(dep pkg.Dependency) string {
	if m, ok := a.Evaluator.Popular.Closest(dep.Ecosystem, dep.Name); ok {
		return fmt.Sprintf("did you mean %q?", m.Target)
	}
	return ""
}

// addVulns queries advisories for every fetched package in one batch, then
// loads each distinct advisory once.
func (a *Auditor) addVulns(ctx context.Context, results []Result) {
	var pkgs []*pkg.Package
	var refs []pkg.Ref
	for _, r := range results {
		if r.Package != nil {
			pkgs = append(pkgs, r.Package)
			refs = append(refs, r.Package.Ref())
		}
	}
	if len(refs) == 0 {
		return
	}
	ids, err := a.Advisories.Batch(ctx, refs)
	if err != nil {
		for _, p := range pkgs {
			p.VulnsUnavailable = true
		}
		return
	}

	details := a.loadVulns(ctx, ids)
	for i, p := range pkgs {
		for _, id := range ids[i] {
			p.Vulns = append(p.Vulns, details[id])
		}
	}
}

func (a *Auditor) loadVulns(ctx context.Context, ids [][]string) map[string]pkg.Vuln {
	var unique []string
	seen := map[string]bool{}
	for _, list := range ids {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				unique = append(unique, id)
			}
		}
	}
	var mu sync.Mutex
	details := make(map[string]pkg.Vuln, len(unique))
	forEach(len(unique), a.Workers, func(i int) {
		id := unique[i]
		v, err := a.Advisories.Vuln(ctx, id)
		if err != nil {
			v = pkg.Vuln{ID: id, Severity: pkg.SeverityUnknown, Malicious: api.IsMalwareID(id)}
		}
		mu.Lock()
		details[id] = v
		mu.Unlock()
	})
	return details
}

// forEach calls fn for 0..n-1 using at most workers goroutines.
func forEach(n, workers int, fn func(i int)) {
	workers = max(1, min(workers, n))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				fn(i)
			}
		})
	}
	for i := range n {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

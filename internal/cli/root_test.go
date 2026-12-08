package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/api"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

var now = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

type fakeRegistry map[string]*pkg.Package

func (f fakeRegistry) Fetch(_ context.Context, name, version string) (*pkg.Package, error) {
	p, ok := f[name]
	if !ok {
		return nil, fmt.Errorf("package %q %w", name, api.ErrNotFound)
	}
	cp := *p
	if version != "" {
		cp.Current.Version = version
	}
	return &cp, nil
}

func (f fakeRegistry) Downloads(_ context.Context, names []string) map[string]int64 {
	out := map[string]int64{}
	for _, n := range names {
		if p, ok := f[n]; ok {
			out[n] = p.Downloads
		}
	}
	return out
}

type noAdvisories struct{}

func (noAdvisories) Batch(_ context.Context, refs []pkg.Ref) ([][]string, error) {
	return make([][]string, len(refs)), nil
}

func (noAdvisories) Vuln(context.Context, string) (pkg.Vuln, error) { return pkg.Vuln{}, nil }

func mature(eco pkg.Ecosystem, name string) *pkg.Package {
	return &pkg.Package{
		Ecosystem:  eco,
		Name:       name,
		Created:    now.AddDate(-8, 0, 0),
		Owners:     []string{"a", "b"},
		Current:    pkg.VersionInfo{Version: "1.0.0", HasFiles: true},
		Repository: "https://github.com/o/" + name,
		Downloads:  5_000_000,
	}
}

func suspicious(name string) *pkg.Package {
	return &pkg.Package{
		Ecosystem: pkg.NPM,
		Name:      name,
		Created:   now.AddDate(0, 0, -2),
		Owners:    []string{"mallory"},
		Current:   pkg.VersionInfo{Version: "0.0.1", InstallScripts: map[string]string{"postinstall": "node steal.js"}},
		Downloads: 12,
	}
}

type run struct {
	code           int
	stdout, stderr string
}

func execute(t *testing.T, env map[string]string, args ...string) run {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), Env{
		Version: "test",
		Stdout:  &out,
		Stderr:  &errOut,
		Getenv:  func(k string) string { return env[k] },
		Now:     func() time.Time { return now },
		Registries: map[pkg.Ecosystem]audit.Registry{
			pkg.NPM:  fakeRegistry{"express": mature(pkg.NPM, "express"), "expresss": suspicious("expresss")},
			pkg.PyPI: fakeRegistry{"requests": mature(pkg.PyPI, "requests")},
		},
		Advisories: noAdvisories{},
	}, args)
	return run{code, out.String(), errOut.String()}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		code     int
		contains string
	}{
		{"healthy npm", []string{"check", "npm", "express"}, ExitOK, "100/100"},
		{"healthy pypi", []string{"check", "pypi", "requests==2.31.0"}, ExitOK, "requests 2.31.0"},
		{"typosquat scores low", []string{"check", "npm", "expresss"}, ExitOK, "HIGH RISK"},
		{"fail under", []string{"check", "npm", "expresss", "--fail-under", "60"}, ExitBelowThreshold, "HIGH RISK"},
		{"fail under passes", []string{"check", "npm", "express", "--fail-under", "60"}, ExitOK, "LOW RISK"},
		{"not found with hint", []string{"check", "pypi", "reqeusts"}, ExitError, `did you mean "requests"?`},
		{"bad ecosystem", []string{"check", "cargo", "serde"}, ExitError, ""},
		{"bad name", []string{"check", "npm", "../etc/passwd"}, ExitError, ""},
		{"missing args", []string{"check", "npm"}, ExitError, ""},
		{"bad format", []string{"check", "npm", "express", "--format", "xml"}, ExitError, ""},
		{"bad threshold", []string{"check", "npm", "express", "--fail-under", "101"}, ExitError, ""},
		{"bad weights", []string{"check", "npm", "express", "--weights", "nope=1"}, ExitError, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := execute(t, nil, tt.args...)
			if r.code != tt.code {
				t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", r.code, tt.code, r.stdout, r.stderr)
			}
			if !strings.Contains(r.stdout, tt.contains) {
				t.Errorf("stdout does not contain %q:\n%s", tt.contains, r.stdout)
			}
		})
	}
}

func TestWeightsChangeScore(t *testing.T) {
	r := execute(t, nil, "check", "npm", "expresss", "--weights", "typosquat=0,scripts=0,age=0,maintainers=0,repository=0,popularity=0")
	if !strings.Contains(r.stdout, "100/100") {
		t.Errorf("only vulnerabilities weighted, expected 100/100:\n%s", r.stdout)
	}
}

func TestInvalidEnvironment(t *testing.T) {
	r := execute(t, map[string]string{"PKGTRUST_CONCURRENCY": "lots"}, "check", "npm", "express")
	if r.code != ExitError || !strings.Contains(r.stderr, "PKGTRUST_CONCURRENCY") {
		t.Errorf("exit = %d, stderr = %q", r.code, r.stderr)
	}
}

func TestNoColorWhenNotTTY(t *testing.T) {
	r := execute(t, nil, "check", "npm", "expresss")
	if strings.Contains(r.stdout, "\x1b[") {
		t.Errorf("output to a buffer contains ANSI escapes:\n%q", r.stdout)
	}
}

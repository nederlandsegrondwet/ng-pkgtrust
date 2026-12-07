package parser

import (
	"strings"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func refs(deps []pkg.Dependency) []string {
	out := make([]string, len(deps))
	for i, d := range deps {
		out[i] = d.String()
	}
	return out
}

func equal(t *testing.T, got []pkg.Dependency, want ...string) {
	t.Helper()
	g := refs(got)
	if strings.Join(g, " ") != strings.Join(want, " ") {
		t.Errorf("got  %v\nwant %v", g, want)
	}
}

func TestPackageJSON(t *testing.T) {
	const doc = `{
  "name": "app",
  "dependencies": {
    "express": "^4.18.2",
    "lodash": "4.17.21",
    "@types/node": "=20.1.0",
    "local": "file:../local",
    "gitdep": "github:user/repo",
    "ws": "workspace:*",
    "aliased": "npm:react@18.2.0",
    "url": "https://example.com/x.tgz"
  },
  "devDependencies": {
    "jest": "29.7.0",
    "lodash": "4.17.21"
  },
  "optionalDependencies": {"fsevents": "~2.3.0"}
}`
	deps, err := PackageJSON(strings.NewReader(doc), "package.json")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, deps, "@types/node@20.1.0", "react@18.2.0", "express", "lodash@4.17.21", "jest@29.7.0", "fsevents")
	if deps[2].Line != 4 || deps[2].File != "package.json" {
		t.Errorf("express location = %s:%d", deps[2].File, deps[2].Line)
	}
}

func TestPackageJSONMalformed(t *testing.T) {
	for _, doc := range []string{`{`, `[]`, `{"dependencies": ["x"]}`} {
		if _, err := PackageJSON(strings.NewReader(doc), "package.json"); err == nil {
			t.Errorf("PackageJSON(%q): expected error", doc)
		}
	}
}

func TestPackageLockV3(t *testing.T) {
	const doc = `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/express": {"version": "4.18.2"},
    "node_modules/express/node_modules/debug": {"version": "2.6.9"},
    "node_modules/debug": {"version": "4.3.4"},
    "node_modules/@babel/core": {"version": "7.23.0", "dev": true},
    "node_modules/alias": {"name": "react", "version": "18.2.0"},
    "node_modules/linked": {"resolved": "packages/linked", "link": true},
    "node_modules/gitdep": {"version": "git+ssh://git@github.com/a/b.git#abc"},
    "packages/linked": {"version": "0.0.1"},
    "node_modules/dupe/node_modules/debug": {"version": "4.3.4"}
  }
}`
	deps, err := PackageLock(strings.NewReader(doc), "package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, deps, "@babel/core@7.23.0", "debug@2.6.9", "debug@4.3.4", "express@4.18.2", "react@18.2.0")
}

func TestPackageLockV1(t *testing.T) {
	const doc = `{
  "lockfileVersion": 1,
  "dependencies": {
    "express": {"version": "4.17.1", "dependencies": {"debug": {"version": "2.6.9"}}},
    "local": {"version": "file:../local"},
    "aliased": {"version": "npm:react@16.0.0"}
  }
}`
	deps, err := PackageLock(strings.NewReader(doc), "package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, deps, "debug@2.6.9", "express@4.17.1", "react@16.0.0")
}

func TestNPMSpec(t *testing.T) {
	tests := []struct {
		name, spec string
		want       string
		ok         bool
	}{
		{"x", "1.2.3", "x@1.2.3", true},
		{"x", "v1.2.3", "x@1.2.3", true},
		{"x", "1.2.3-beta.1", "x@1.2.3-beta.1", true},
		{"x", "^1.2.3", "x", true},
		{"x", ">=1 <2", "x", true},
		{"x", "*", "x", true},
		{"x", "latest", "x", true},
		{"x", "npm:@scope/y@^2", "@scope/y", true},
		{"x", "user/repo", "", false},
		{"x", "link:../y", "", false},
		{"../evil", "1.0.0", "", false},
	}
	for _, tt := range tests {
		ref, ok := npmSpec(tt.name, tt.spec)
		if ok != tt.ok || (ok && ref.String() != tt.want) {
			t.Errorf("npmSpec(%q, %q) = %v, %v; want %q, %v", tt.name, tt.spec, ref, ok, tt.want, tt.ok)
		}
	}
}

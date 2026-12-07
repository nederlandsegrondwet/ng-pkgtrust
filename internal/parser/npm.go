package parser

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const nodeModules = "node_modules/"

var exactSemver = regexp.MustCompile(`^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)

type manifest struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// PackageJSON reads the direct dependencies of a package.json. Exact versions
// are kept; ranges resolve to the latest release when checked.
func PackageJSON(r io.Reader, file string) ([]pkg.Dependency, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var deps []pkg.Dependency
	for _, section := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies} {
		names := make([]string, 0, len(section))
		for name := range section {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if ref, ok := npmSpec(name, section[name]); ok {
				deps = append(deps, pkg.Dependency{Ref: ref, File: file, Line: lineOf(data, `"`+name+`"`)})
			}
		}
	}
	return Dedupe(deps), nil
}

// npmSpec turns a dependency entry into a registry reference. Git, file,
// link, workspace and URL specs are not registry packages and are skipped.
func npmSpec(name, spec string) (pkg.Ref, bool) {
	spec = strings.TrimSpace(spec)
	if alias, ok := strings.CutPrefix(spec, "npm:"); ok {
		i := strings.LastIndex(alias, "@")
		if i <= 0 {
			name, spec = alias, ""
		} else {
			name, spec = alias[:i], alias[i+1:]
		}
	}
	if strings.ContainsAny(spec, ":/") || pkg.ValidateName(pkg.NPM, name) != nil {
		return pkg.Ref{}, false
	}
	ref := pkg.Ref{Ecosystem: pkg.NPM, Name: name}
	if m := exactSemver.FindStringSubmatch(spec); m != nil {
		ref.Version = m[1]
	}
	return ref, true
}

type lockfile struct {
	Packages     map[string]lockPackage `json:"packages"`
	Dependencies map[string]lockDep     `json:"dependencies"`
}

type lockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Link    bool   `json:"link"`
}

type lockDep struct {
	Version      string             `json:"version"`
	Dependencies map[string]lockDep `json:"dependencies"`
}

// PackageLock reads every installed package from a package-lock.json
// (lockfile versions 1, 2 and 3).
func PackageLock(r io.Reader, file string) ([]pkg.Dependency, error) {
	var lock lockfile
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var deps []pkg.Dependency
	if len(lock.Packages) > 0 {
		for key, p := range lock.Packages {
			if ref, ok := lockEntry(key, p); ok {
				deps = append(deps, pkg.Dependency{Ref: ref, File: file})
			}
		}
	} else {
		deps = lockV1(lock.Dependencies, file, deps)
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
	return Dedupe(deps), nil
}

func lockEntry(key string, p lockPackage) (pkg.Ref, bool) {
	i := strings.LastIndex(key, nodeModules)
	if i < 0 || p.Link {
		return pkg.Ref{}, false
	}
	name := key[i+len(nodeModules):]
	if p.Name != "" {
		name = p.Name
	}
	if pkg.ValidateName(pkg.NPM, name) != nil || pkg.ValidateVersion(p.Version) != nil || p.Version == "" {
		return pkg.Ref{}, false
	}
	return pkg.Ref{Ecosystem: pkg.NPM, Name: name, Version: p.Version}, true
}

func lockV1(entries map[string]lockDep, file string, deps []pkg.Dependency) []pkg.Dependency {
	for name, d := range entries {
		if ref, ok := npmSpec(name, d.Version); ok && ref.Version != "" {
			deps = append(deps, pkg.Dependency{Ref: ref, File: file})
		}
		deps = lockV1(d.Dependencies, file, deps)
	}
	return deps
}

// lineOf returns the 1-based line of the first occurrence of needle, or 0.
func lineOf(data []byte, needle string) int {
	i := bytes.Index(data, []byte(needle))
	if i < 0 {
		return 0
	}
	return bytes.Count(data[:i], []byte("\n")) + 1
}

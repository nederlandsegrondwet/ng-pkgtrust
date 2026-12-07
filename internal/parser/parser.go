// Package parser reads dependency files.
package parser

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const maxFileSize = 64 << 20

// Known dependency file names.
const (
	PackageLockFile = "package-lock.json"
	PackageJSONFile = "package.json"
	RequirementsTxt = "requirements.txt"
)

// Discover returns the dependency files to read for a path that is either a
// dependency file or a directory containing them. It returns the directory
// that file names are relative to.
func Discover(target string) (dir string, files []string, err error) {
	info, err := os.Stat(target)
	if err != nil {
		return "", nil, fmt.Errorf("scan %s: %w", target, err)
	}
	if !info.IsDir() {
		dir, name := filepath.Split(target)
		if !Supported(name) {
			return "", nil, fmt.Errorf("scan %s: unsupported file (want %s, %s or requirements*.txt)", target, PackageLockFile, PackageJSONFile)
		}
		return cmp.Or(dir, "."), []string{name}, nil
	}

	entries, err := os.ReadDir(target)
	if err != nil {
		return "", nil, fmt.Errorf("scan %s: %w", target, err)
	}
	hasLock := false
	for _, e := range entries {
		hasLock = hasLock || e.Name() == PackageLockFile
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !Supported(name) || (hasLock && name == PackageJSONFile) {
			continue
		}
		files = append(files, name)
	}
	if len(files) == 0 {
		return "", nil, fmt.Errorf("scan %s: no %s, %s or requirements*.txt found", target, PackageLockFile, PackageJSONFile)
	}
	return target, files, nil
}

// Supported reports whether name is a dependency file pkgtrust can read.
func Supported(name string) bool {
	return name == PackageLockFile || name == PackageJSONFile || isRequirements(name)
}

func isRequirements(name string) bool {
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// Parse reads dependencies from file inside root. display is the path shown
// to users and recorded in results.
func Parse(root *os.Root, file, display string) ([]pkg.Dependency, error) {
	switch {
	case path.Base(file) == PackageLockFile:
		return withFile(root, file, func(r io.Reader) ([]pkg.Dependency, error) { return PackageLock(r, display) })
	case path.Base(file) == PackageJSONFile:
		return withFile(root, file, func(r io.Reader) ([]pkg.Dependency, error) { return PackageJSON(r, display) })
	case isRequirements(path.Base(file)):
		return Requirements(root, file, display)
	}
	return nil, fmt.Errorf("%s: unsupported dependency file", display)
}

// open opens a regular file inside root, refusing anything that escapes it.
func open(root *os.Root, name string) (io.ReadCloser, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", name, errNotRegular)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, maxFileSize), f}, nil
}

var errNotRegular = errors.New("not a regular file")

func withFile(root *os.Root, name string, parse func(io.Reader) ([]pkg.Dependency, error)) ([]pkg.Dependency, error) {
	f, err := open(root, name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	defer f.Close()
	return parse(f)
}

// Dedupe removes repeated dependencies, keeping the first occurrence.
func Dedupe(deps []pkg.Dependency) []pkg.Dependency {
	seen := make(map[pkg.Ref]bool, len(deps))
	out := deps[:0:0]
	for _, d := range deps {
		key := d.Ref
		key.Name = pkg.Normalize(d.Ecosystem, d.Name)
		if !seen[key] {
			seen[key] = true
			out = append(out, d)
		}
	}
	return out
}

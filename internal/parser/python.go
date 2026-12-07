package parser

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const maxIncludeDepth = 10

var (
	requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$`)
	pinned      = regexp.MustCompile(`^===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)$`)
	includeFlag = regexp.MustCompile(`^(?:-r|--requirement)(?:\s+|=)?(\S+)$`)
)

// Requirements reads a pip requirements file inside root, following -r
// includes as long as they stay inside root.
func Requirements(root *os.Root, file, display string) ([]pkg.Dependency, error) {
	r := requirementsReader{root: root, seen: map[string]bool{}}
	if err := r.read(path.Clean(file), display, 0); err != nil {
		return nil, err
	}
	return Dedupe(r.deps), nil
}

type requirementsReader struct {
	root *os.Root
	seen map[string]bool
	deps []pkg.Dependency
}

func (r *requirementsReader) read(file, display string, depth int) error {
	if depth > maxIncludeDepth {
		return fmt.Errorf("%s: includes nested deeper than %d levels", display, maxIncludeDepth)
	}
	if r.seen[file] {
		return nil
	}
	r.seen[file] = true

	f, err := open(r.root, file)
	if err != nil {
		return fmt.Errorf("open %s: %w", display, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var pending strings.Builder
	start := 0
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if pending.Len() == 0 {
			start = n
		}
		if cont, ok := strings.CutSuffix(line, `\`); ok {
			pending.WriteString(cont + " ")
			continue
		}
		pending.WriteString(line)
		if err := r.line(pending.String(), file, display, start, depth); err != nil {
			return err
		}
		pending.Reset()
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", display, err)
	}
	return nil
}

func (r *requirementsReader) line(text, file, display string, n, depth int) error {
	text = stripComment(text)
	if text == "" {
		return nil
	}
	if strings.HasPrefix(text, "-") {
		m := includeFlag.FindStringSubmatch(text)
		if m == nil {
			return nil
		}
		inc := path.Join(path.Dir(file), m[1])
		return r.read(inc, path.Join(path.Dir(display), m[1]), depth+1)
	}
	if ref, ok := parseRequirement(text); ok {
		r.deps = append(r.deps, pkg.Dependency{Ref: ref, File: display, Line: n})
	}
	return nil
}

// parseRequirement reads one PEP 508 requirement. Only exact pins (== or ===)
// keep a version; direct URL and local path references are skipped.
func parseRequirement(text string) (pkg.Ref, bool) {
	text, _, _ = strings.Cut(text, ";")
	if i := strings.Index(text, " --"); i >= 0 {
		text = text[:i]
	}
	m := requirement.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return pkg.Ref{}, false
	}
	name, spec := m[1], strings.TrimSpace(m[3])
	if strings.HasPrefix(spec, "@") || strings.Contains(spec, "://") {
		return pkg.Ref{}, false
	}
	if pkg.ValidateName(pkg.PyPI, name) != nil {
		return pkg.Ref{}, false
	}
	ref := pkg.Ref{Ecosystem: pkg.PyPI, Name: name}
	if p := pinned.FindStringSubmatch(spec); p != nil && pkg.ValidateVersion(p[1]) == nil {
		ref.Version = p[1]
	}
	return ref, true
}

func stripComment(s string) string {
	if strings.HasPrefix(strings.TrimSpace(s), "#") {
		return ""
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "\t#"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

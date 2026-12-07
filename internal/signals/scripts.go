package signals

import (
	"fmt"
	"sort"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const maxCommandLen = 60

// CheckScripts flags code that runs automatically at install time: npm
// lifecycle hooks, or PyPI releases that ship only a source distribution.
func CheckScripts(p *pkg.Package) Result {
	switch p.Ecosystem {
	case pkg.NPM:
		return npmScripts(p.Current.InstallScripts)
	case pkg.PyPI:
		return pypiBuild(p.Current)
	}
	return skip(Scripts, "not supported for this ecosystem")
}

func npmScripts(hooks map[string]string) Result {
	if len(hooks) == 0 {
		return ok(Scripts, "no install scripts")
	}
	names := make([]string, 0, len(hooks))
	for name := range hooks {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, fmt.Sprintf("%s: %s", name, truncate(hooks[name], maxCommandLen)))
	}
	return flag(Scripts, 1.0, "runs "+strings.Join(parts, ", "))
}

func pypiBuild(v pkg.VersionInfo) Result {
	switch {
	case !v.HasFiles:
		return skip(Scripts, "release has no files")
	case v.SourceOnly:
		return flag(Scripts, 0.5, "no wheel published; installing runs the package's build code")
	default:
		return ok(Scripts, "wheel available; no install-time code")
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

package signals

import (
	"fmt"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// minHistory is how many earlier releases a package needs before a
// first-time publisher is considered unusual.
const minHistory = 3

// CheckMaintainers flags single-maintainer packages and maintainer changes
// between the previous and current release.
func CheckMaintainers(p *pkg.Package) Result {
	if len(p.Owners) == 0 && p.Organization != "" {
		return worst(Maintainers, changes(p), ok(Maintainers, "owned by organization "+p.Organization))
	}
	current := p.Owners
	if len(current) == 0 {
		current = p.Current.Maintainers
	}
	if len(current) == 0 {
		if p.Ecosystem == pkg.PyPI {
			return skip(Maintainers, "maintainer list not available")
		}
		return flag(Maintainers, 0.3, "no maintainers listed")
	}

	findings := changes(p)
	if len(current) == 1 {
		findings = append(findings, flag(Maintainers, 0.3, fmt.Sprintf("single maintainer (%s)", current[0])))
	}
	return worst(Maintainers, findings, ok(Maintainers, plural(len(current), "maintainer")))
}

// changes reports who joined or published since the previous release.
func changes(p *pkg.Package) []Result {
	var findings []Result
	if f, ok := maintainerChange(p); ok {
		findings = append(findings, f)
	}
	if f, ok := newPublisher(p); ok {
		findings = append(findings, f)
	}
	return findings
}

func maintainerChange(p *pkg.Package) (Result, bool) {
	if p.Previous == nil || len(p.Previous.Maintainers) == 0 || len(p.Current.Maintainers) == 0 {
		return Result{}, false
	}
	before := toSet(p.Previous.Maintainers)
	var added []string
	kept := 0
	for _, m := range p.Current.Maintainers {
		if before[strings.ToLower(m)] {
			kept++
		} else {
			added = append(added, m)
		}
	}
	switch {
	case len(added) == 0:
		return Result{}, false
	case kept == 0:
		return flag(Maintainers, 1.0, fmt.Sprintf("all maintainers replaced since %s (now: %s)", p.Previous.Version, strings.Join(added, ", "))), true
	default:
		return flag(Maintainers, 0.5, fmt.Sprintf("new maintainer since %s: %s", p.Previous.Version, strings.Join(added, ", "))), true
	}
}

func newPublisher(p *pkg.Package) (Result, bool) {
	cur := p.Current
	if cur.Publisher == "" || cur.TrustedPublisher || cur.Published.IsZero() {
		return Result{}, false
	}
	earlier := 0
	for _, r := range p.Releases {
		if !r.Time.Before(cur.Published) {
			continue
		}
		earlier++
		if strings.EqualFold(r.Publisher, cur.Publisher) {
			return Result{}, false
		}
	}
	if earlier < minHistory {
		return Result{}, false
	}
	return flag(Maintainers, 0.7, fmt.Sprintf("%s was published by %s, who never published an earlier version", cur.Version, cur.Publisher)), true
}

func toSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, s := range items {
		set[strings.ToLower(s)] = true
	}
	return set
}

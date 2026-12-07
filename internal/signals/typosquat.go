package signals

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// Popular holds the well-known package names typosquats imitate.
type Popular struct {
	names map[pkg.Ecosystem][]string
	set   map[pkg.Ecosystem]map[string]bool
}

// ParsePopular reads lines of the form "npm:express"; # starts a comment.
func ParsePopular(text string) (*Popular, error) {
	p := &Popular{names: map[pkg.Ecosystem][]string{}, set: map[pkg.Ecosystem]map[string]bool{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	for line := 1; sc.Scan(); line++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		ecoText, name, found := strings.Cut(s, ":")
		eco, err := pkg.ParseEcosystem(ecoText)
		if !found || err != nil || pkg.ValidateName(eco, name) != nil {
			return nil, fmt.Errorf("popular list line %d: invalid entry %q", line, s)
		}
		n := pkg.Normalize(eco, name)
		if p.set[eco] == nil {
			p.set[eco] = map[string]bool{}
		}
		if !p.set[eco][n] {
			p.set[eco][n] = true
			p.names[eco] = append(p.names[eco], n)
		}
	}
	return p, sc.Err()
}

// Contains reports whether name is on the popular list.
func (p *Popular) Contains(eco pkg.Ecosystem, name string) bool {
	return p != nil && p.set[eco][pkg.Normalize(eco, name)]
}

// Match is the popular name a candidate most resembles.
type Match struct {
	Target    string
	Distance  int
	Separator bool
}

// Closest returns the popular package name most similar to name.
func (p *Popular) Closest(eco pkg.Ecosystem, name string) (Match, bool) {
	if p == nil {
		return Match{}, false
	}
	n := pkg.Normalize(eco, name)
	if p.set[eco][n] {
		return Match{}, false
	}
	bare := stripSeparators(n)
	best := Match{Distance: 3}
	for _, target := range p.names[eco] {
		if bare == stripSeparators(target) {
			return Match{Target: target, Distance: 1, Separator: true}, true
		}
		if abs(len(target)-len(n)) >= best.Distance {
			continue
		}
		if d := distance(n, target, best.Distance-1); d < best.Distance && withinThreshold(n, d) {
			best = Match{Target: target, Distance: d}
		}
	}
	return best, best.Target != ""
}

// Check is the typosquat signal.
func (p *Popular) Check(eco pkg.Ecosystem, name string) Result {
	if p.Contains(eco, name) {
		return ok(Typosquat, "is a well-known package")
	}
	m, found := p.Closest(eco, name)
	switch {
	case !found:
		return ok(Typosquat, "not similar to any popular package")
	case m.Separator:
		return flag(Typosquat, 0.9, fmt.Sprintf("differs from popular package %q only by separators", m.Target))
	case m.Distance == 1:
		return flag(Typosquat, 0.9, fmt.Sprintf("1 typo away from popular package %q", m.Target))
	default:
		return flag(Typosquat, 0.6, fmt.Sprintf("%d typos away from popular package %q", m.Distance, m.Target))
	}
}

// withinThreshold limits matches on short names, which collide by chance.
func withinThreshold(name string, d int) bool {
	n := len([]rune(name))
	switch d {
	case 1:
		return n >= 4
	case 2:
		return n >= 9
	}
	return false
}

func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, s)
}

// distance is the optimal string alignment (restricted Damerau-Levenshtein)
// distance between a and b. It returns limit+1 once the distance exceeds limit.
func distance(a, b string, limit int) int {
	s, t := []rune(a), []rune(b)
	if abs(len(s)-len(t)) > limit {
		return limit + 1
	}
	prev2 := make([]int, len(t)+1)
	prev := make([]int, len(t)+1)
	cur := make([]int, len(t)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(s); i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= len(t); j++ {
			cost := 1
			if s[i-1] == t[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && s[i-1] == t[j-2] && s[i-2] == t[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
			rowMin = min(rowMin, cur[j])
		}
		if rowMin > limit {
			return limit + 1
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return min(prev[len(t)], limit+1)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

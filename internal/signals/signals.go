// Package signals evaluates individual supply-chain risk signals.
package signals

import (
	"fmt"
	"strings"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// Signal names, also used as keys for weights.
const (
	Age             = "age"
	Maintainers     = "maintainers"
	Scripts         = "scripts"
	Typosquat       = "typosquat"
	Repository      = "repository"
	Vulnerabilities = "vulnerabilities"
	Popularity      = "popularity"
)

// Names lists every signal in display order.
var Names = []string{Vulnerabilities, Typosquat, Scripts, Maintainers, Age, Repository, Popularity}

// Descriptions explain each signal in one sentence.
var Descriptions = map[string]string{
	Vulnerabilities: "Known vulnerabilities or malware reported to OSV.dev for this version.",
	Typosquat:       "Name is one or two typos away from a popular package.",
	Scripts:         "Code runs automatically at install time.",
	Maintainers:     "Few maintainers, or maintainers changed since the previous release.",
	Age:             "Package is brand new, or released after a long period of inactivity.",
	Repository:      "Source repository link is missing, invalid or unreachable.",
	Popularity:      "Very few downloads, which matters most for look-alike names.",
}

// Result is the outcome of one signal.
type Result struct {
	Name string `json:"name"`
	// Severity ranges from 0 (no risk) to 1 (maximum risk for this signal).
	Severity float64 `json:"severity"`
	Reason   string  `json:"reason"`
	// Skipped means there was not enough data to evaluate the signal.
	Skipped bool `json:"skipped,omitempty"`
	// Critical forces the overall rating to HIGH regardless of weights.
	Critical bool `json:"critical,omitempty"`
}

func ok(name, reason string) Result { return Result{Name: name, Reason: reason} }

func skip(name, reason string) Result { return Result{Name: name, Reason: reason, Skipped: true} }

func flag(name string, severity float64, reason string) Result {
	return Result{Name: name, Severity: severity, Reason: reason}
}

// worst merges findings of one signal, keeping the highest severity and all reasons.
func worst(name string, findings []Result, fallback Result) Result {
	if len(findings) == 0 {
		return fallback
	}
	out := Result{Name: name}
	reasons := make([]string, 0, len(findings))
	for _, f := range findings {
		out.Severity = max(out.Severity, f.Severity)
		out.Critical = out.Critical || f.Critical
		reasons = append(reasons, f.Reason)
	}
	out.Reason = strings.Join(reasons, "; ")
	return out
}

// Evaluator runs every signal against a package.
type Evaluator struct {
	Now     time.Time
	Popular *Popular
}

// Evaluate returns one Result per signal, in the order of Names.
func (e Evaluator) Evaluate(p *pkg.Package) []Result {
	return []Result{
		CheckVulnerabilities(p),
		e.Popular.Check(p.Ecosystem, p.Name),
		CheckScripts(p),
		CheckMaintainers(p),
		CheckAge(p, e.Now),
		CheckRepository(p),
		CheckPopularity(p),
	}
}

func days(d time.Duration) int { return int(d.Hours() / 24) }

func plural(n int, word string) string {
	switch {
	case n == 1:
		return fmt.Sprintf("%d %s", n, word)
	case strings.HasSuffix(word, "y") && !strings.HasSuffix(word, "ay"):
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(word, "y"))
	default:
		return fmt.Sprintf("%d %ss", n, word)
	}
}

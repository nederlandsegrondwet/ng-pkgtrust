// Package score combines signal results into a 0-100 trust score.
package score

import (
	"math"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

// Rating is the overall risk level.
type Rating string

// Ratings from safest to riskiest.
const (
	Low    Rating = "LOW"
	Medium Rating = "MEDIUM"
	High   Rating = "HIGH"
)

const (
	// typosquatCap is the highest score a likely typosquat can reach.
	typosquatCap = 40
	// popularDampening scales typosquat severity for widely used packages,
	// which are rarely squats even when their names look alike.
	popularDampening = 0.25
	// seriousVulns is the vulnerability severity (HIGH or worse) that keeps
	// a package out of the LOW rating.
	seriousVulns = 0.8
)

// Signal is a signal result with its weight and the points it cost.
type Signal struct {
	signals.Result
	Weight float64 `json:"weight"`
	Impact float64 `json:"impact"`
}

// Assessment is the final verdict for one package.
type Assessment struct {
	Score   int      `json:"score"`
	Rating  Rating   `json:"rating"`
	Signals []Signal `json:"signals"`
}

// Compute scores results: 100 minus the weighted share of severities,
// adjusted by rules for signals that are more telling in combination.
// A signal with weight 0 is disabled, including its overrides.
func Compute(results []signals.Result, weights config.Weights, t config.Thresholds) Assessment {
	adjusted := results
	if weights[signals.Typosquat] > 0 {
		adjusted = combine(results)
	}
	total := weights.Total()

	out := Assessment{Signals: make([]Signal, 0, len(adjusted))}
	penalty, critical := 0.0, false
	for _, r := range adjusted {
		w := weights[r.Name]
		impact := 0.0
		if total > 0 {
			impact = 100 * w * r.Severity / total
		}
		penalty += impact
		critical = critical || (r.Critical && w > 0)
		out.Signals = append(out.Signals, Signal{Result: r, Weight: w, Impact: round1(impact)})
	}

	s := int(math.Round(math.Max(0, 100-penalty)))
	if weights[signals.Typosquat] > 0 && likelySquat(adjusted) {
		s = min(s, typosquatCap)
	}
	if v := find(adjusted, signals.Vulnerabilities); v != nil && v.Severity >= seriousVulns && weights[v.Name] > 0 {
		s = min(s, t.Low-1)
	}
	if critical {
		s = 0
	}
	out.Score = s
	out.Rating = RatingFor(s, t)
	return out
}

// RatingFor maps a score to a rating.
func RatingFor(s int, t config.Thresholds) Rating {
	switch {
	case s >= t.Low:
		return Low
	case s >= t.Medium:
		return Medium
	default:
		return High
	}
}

// combine applies the cross-signal rules: an unpopular package that looks
// like a popular one is far more suspicious than either fact alone, and a
// popular package that merely resembles another one is not.
func combine(results []signals.Result) []signals.Result {
	out := make([]signals.Result, len(results))
	copy(out, results)
	typo, pop := find(out, signals.Typosquat), find(out, signals.Popularity)
	if typo == nil || pop == nil || typo.Severity == 0 {
		return out
	}
	switch {
	case !pop.Skipped && pop.Severity == 0:
		typo.Severity *= popularDampening
		typo.Reason += " (dampened: widely used itself)"
	case pop.Severity > 0:
		pop.Severity = math.Min(1, 2*pop.Severity)
	}
	return out
}

func likelySquat(results []signals.Result) bool {
	typo, pop := find(results, signals.Typosquat), find(results, signals.Popularity)
	return typo != nil && pop != nil && typo.Severity >= 0.9 && pop.Severity >= 0.6
}

func find(results []signals.Result, name string) *signals.Result {
	for i := range results {
		if results[i].Name == name {
			return &results[i]
		}
	}
	return nil
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

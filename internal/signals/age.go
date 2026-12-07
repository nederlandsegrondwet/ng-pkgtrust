package signals

import (
	"fmt"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const (
	day           = 24 * time.Hour
	dormantPeriod = 365 * day
	recentRelease = 90 * day
)

var ageBands = []struct {
	under    time.Duration
	severity float64
}{
	{7 * day, 1.0},
	{30 * day, 0.7},
	{90 * day, 0.3},
}

// CheckAge flags brand-new packages and releases that follow a long silence.
func CheckAge(p *pkg.Package, now time.Time) Result {
	created := p.Created
	if created.IsZero() && len(p.Releases) > 0 {
		created = p.Releases[0].Time
	}
	if created.IsZero() {
		return skip(Age, "publish dates unavailable")
	}

	var findings []Result
	age := now.Sub(created)
	for _, band := range ageBands {
		if age < band.under {
			findings = append(findings, flag(Age, band.severity, fmt.Sprintf("first published %s ago", plural(max(days(age), 0), "day"))))
			break
		}
	}
	if f, ok := dormantRelease(p, now); ok {
		findings = append(findings, f)
	}
	return worst(Age, findings, ok(Age, fmt.Sprintf("published %s ago", humanAge(age))))
}

func dormantRelease(p *pkg.Package, now time.Time) (Result, bool) {
	if p.Previous == nil || p.Current.Published.IsZero() || p.Previous.Published.IsZero() {
		return Result{}, false
	}
	gap := p.Current.Published.Sub(p.Previous.Published)
	if gap < dormantPeriod || now.Sub(p.Current.Published) > recentRelease {
		return Result{}, false
	}
	return flag(Age, 0.6, fmt.Sprintf("%s released after %s of inactivity", p.Current.Version, humanAge(gap))), true
}

func humanAge(d time.Duration) string {
	n := days(d)
	switch {
	case n >= 730:
		return plural(n/365, "year")
	case n >= 60:
		return plural(n/30, "month")
	default:
		return plural(max(n, 0), "day")
	}
}

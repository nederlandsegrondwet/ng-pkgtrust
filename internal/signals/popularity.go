package signals

import (
	"fmt"
	"strconv"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

var popularityBands = []struct {
	under    int64
	severity float64
}{
	{100, 1.0},
	{1_000, 0.6},
	{10_000, 0.2},
}

// CheckPopularity flags packages that almost nobody downloads.
func CheckPopularity(p *pkg.Package) Result {
	if p.Downloads < 0 {
		return skip(Popularity, "download count unavailable")
	}
	reason := FormatCount(p.Downloads) + " downloads last week"
	for _, band := range popularityBands {
		if p.Downloads < band.under {
			return flag(Popularity, band.severity, "only "+reason)
		}
	}
	return ok(Popularity, reason)
}

// FormatCount renders n compactly, such as 950, 12.3k or 4.1M.
func FormatCount(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return strconv.FormatInt(n, 10)
	}
}

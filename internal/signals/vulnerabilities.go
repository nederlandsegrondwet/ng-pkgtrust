package signals

import (
	"fmt"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

const (
	maxListedIDs = 3
	// extraAdvisory and maxExtra raise severity a little for each additional
	// advisory, never enough to lift MODERATE issues to the HIGH band.
	extraAdvisory = 0.05
	maxExtra      = 0.2
)

var severityWeight = map[string]float64{
	pkg.SeverityCritical: 1.0,
	pkg.SeverityHigh:     0.8,
	pkg.SeverityModerate: 0.5,
	pkg.SeverityLow:      0.2,
	pkg.SeverityUnknown:  0.5,
}

var severityRank = map[string]int{
	pkg.SeverityLow:      1,
	pkg.SeverityUnknown:  2,
	pkg.SeverityModerate: 3,
	pkg.SeverityHigh:     4,
	pkg.SeverityCritical: 5,
}

// CheckVulnerabilities scores known advisories. Malware is always critical.
func CheckVulnerabilities(p *pkg.Package) Result {
	if p.VulnsUnavailable {
		return skip(Vulnerabilities, "advisory database unavailable")
	}
	if len(p.Vulns) == 0 {
		return ok(Vulnerabilities, "no known advisories")
	}
	var malware []string
	highest := pkg.SeverityLow
	ids := make([]string, 0, len(p.Vulns))
	for _, v := range p.Vulns {
		if v.Malicious {
			malware = append(malware, v.ID)
		}
		if severityRank[v.Severity] > severityRank[highest] {
			highest = v.Severity
		}
		ids = append(ids, v.ID)
	}
	if len(malware) > 0 {
		r := flag(Vulnerabilities, 1.0, "known malicious package ("+listIDs(malware)+")")
		r.Critical = true
		return r
	}
	extra := min(maxExtra, extraAdvisory*float64(len(p.Vulns)-1))
	severity := min(1.0, severityWeight[highest]+extra)
	return flag(Vulnerabilities, severity, fmt.Sprintf("%s, highest %s: %s", plural(len(p.Vulns), "advisory"), highest, listIDs(ids)))
}

func listIDs(ids []string) string {
	if len(ids) <= maxListedIDs {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:maxListedIDs], ", "), len(ids)-maxListedIDs)
}

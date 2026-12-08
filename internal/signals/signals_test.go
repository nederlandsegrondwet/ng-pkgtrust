package signals

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/data"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return now.Add(-d) }

type want struct {
	severity float64
	skipped  bool
	critical bool
	reason   string
}

func check(t *testing.T, got Result, w want) {
	t.Helper()
	if math.Abs(got.Severity-w.severity) > 1e-9 || got.Skipped != w.skipped || got.Critical != w.critical {
		t.Errorf("got severity=%v skipped=%v critical=%v (%q); want severity=%v skipped=%v critical=%v",
			got.Severity, got.Skipped, got.Critical, got.Reason, w.severity, w.skipped, w.critical)
	}
	if !strings.Contains(got.Reason, w.reason) {
		t.Errorf("reason %q does not contain %q", got.Reason, w.reason)
	}
}

func TestCheckAge(t *testing.T) {
	tests := []struct {
		name string
		pkg  pkg.Package
		want want
	}{
		{"no dates", pkg.Package{}, want{skipped: true, reason: "unavailable"}},
		{"two days old", pkg.Package{Created: ago(2 * day)}, want{severity: 1, reason: "2 days ago"}},
		{"three weeks old", pkg.Package{Created: ago(21 * day)}, want{severity: 0.7, reason: "21 days"}},
		{"two months old", pkg.Package{Created: ago(60 * day)}, want{severity: 0.3}},
		{"mature", pkg.Package{Created: ago(5 * 365 * day)}, want{reason: "5 years"}},
		{"falls back to first release", pkg.Package{Releases: []pkg.Release{{Time: ago(3 * day)}}}, want{severity: 1}},
		{
			"revived after two years",
			pkg.Package{
				Created:  ago(6 * 365 * day),
				Current:  pkg.VersionInfo{Version: "2.0.0", Published: ago(5 * day)},
				Previous: &pkg.VersionInfo{Version: "1.0.0", Published: ago(800 * day)},
			},
			want{severity: 0.6, reason: "inactivity"},
		},
		{
			"old revival is not flagged",
			pkg.Package{
				Created:  ago(6 * 365 * day),
				Current:  pkg.VersionInfo{Published: ago(200 * day)},
				Previous: &pkg.VersionInfo{Published: ago(1000 * day)},
			},
			want{reason: "6 years"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { check(t, CheckAge(&tt.pkg, now), tt.want) })
	}
}

func TestCheckMaintainers(t *testing.T) {
	history := []pkg.Release{
		{Version: "1.0.0", Time: ago(400 * day), Publisher: "alice"},
		{Version: "1.1.0", Time: ago(300 * day), Publisher: "alice"},
		{Version: "1.2.0", Time: ago(200 * day), Publisher: "bob"},
		{Version: "1.3.0", Time: ago(1 * day), Publisher: "mallory"},
	}
	tests := []struct {
		name string
		pkg  pkg.Package
		want want
	}{
		{"none on npm", pkg.Package{Ecosystem: pkg.NPM}, want{severity: 0.3, reason: "no maintainers"}},
		{"none on pypi", pkg.Package{Ecosystem: pkg.PyPI}, want{skipped: true}},
		{"organization owned", pkg.Package{Ecosystem: pkg.PyPI, Organization: "pallets", Current: pkg.VersionInfo{Maintainers: []string{"contact@x"}}}, want{reason: "owned by organization pallets"}},
		{
			"organization owned with replaced maintainers",
			pkg.Package{
				Organization: "pallets",
				Current:      pkg.VersionInfo{Maintainers: []string{"eve@x"}},
				Previous:     &pkg.VersionInfo{Version: "1.0", Maintainers: []string{"contact@x"}},
			},
			want{severity: 1, reason: "all maintainers replaced"},
		},
		{"single", pkg.Package{Current: pkg.VersionInfo{Maintainers: []string{"alice"}}}, want{severity: 0.3, reason: "single maintainer (alice)"}},
		{"owners", pkg.Package{Owners: []string{"a", "b"}, Current: pkg.VersionInfo{Maintainers: []string{"a"}}}, want{reason: "2 maintainers"}},
		{"version maintainers fallback", pkg.Package{Current: pkg.VersionInfo{Maintainers: []string{"a", "b", "c"}}}, want{reason: "3 maintainers"}},
		{
			"stable team",
			pkg.Package{
				Current:  pkg.VersionInfo{Maintainers: []string{"alice", "bob"}},
				Previous: &pkg.VersionInfo{Maintainers: []string{"Alice", "bob"}},
			},
			want{reason: "2 maintainers"},
		},
		{
			"maintainer added",
			pkg.Package{
				Current:  pkg.VersionInfo{Maintainers: []string{"alice", "carol"}},
				Previous: &pkg.VersionInfo{Version: "1.0.0", Maintainers: []string{"alice"}},
			},
			want{severity: 0.5, reason: "new maintainer since 1.0.0: carol"},
		},
		{
			"all replaced",
			pkg.Package{
				Current:  pkg.VersionInfo{Maintainers: []string{"mallory", "eve"}},
				Previous: &pkg.VersionInfo{Version: "1.0.0", Maintainers: []string{"alice"}},
			},
			want{severity: 1, reason: "all maintainers replaced"},
		},
		{
			"first-time publisher",
			pkg.Package{
				Releases: history,
				Current:  pkg.VersionInfo{Version: "1.3.0", Published: ago(1 * day), Publisher: "mallory", Maintainers: []string{"alice", "bob"}},
			},
			want{severity: 0.7, reason: "never published"},
		},
		{
			"trusted publishing is not flagged",
			pkg.Package{
				Releases: history,
				Current:  pkg.VersionInfo{Published: ago(1 * day), Publisher: "GitHub Actions", TrustedPublisher: true, Maintainers: []string{"alice", "bob"}},
			},
			want{reason: "2 maintainers"},
		},
		{
			"returning publisher",
			pkg.Package{
				Releases: history,
				Current:  pkg.VersionInfo{Published: ago(1 * day), Publisher: "bob", Maintainers: []string{"alice", "bob"}},
			},
			want{reason: "2 maintainers"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { check(t, CheckMaintainers(&tt.pkg), tt.want) })
	}
}

func TestCheckScripts(t *testing.T) {
	long := strings.Repeat("x", 200)
	tests := []struct {
		name string
		pkg  pkg.Package
		want want
	}{
		{"npm none", pkg.Package{Ecosystem: pkg.NPM}, want{reason: "no install scripts"}},
		{"npm postinstall", pkg.Package{Ecosystem: pkg.NPM, Current: pkg.VersionInfo{InstallScripts: map[string]string{"postinstall": "node install.js"}}}, want{severity: 1, reason: "postinstall: node install.js"}},
		{"npm long command truncated", pkg.Package{Ecosystem: pkg.NPM, Current: pkg.VersionInfo{InstallScripts: map[string]string{"preinstall": long}}}, want{severity: 1, reason: "…"}},
		{"pypi wheel", pkg.Package{Ecosystem: pkg.PyPI, Current: pkg.VersionInfo{HasFiles: true}}, want{reason: "wheel available"}},
		{"pypi sdist only", pkg.Package{Ecosystem: pkg.PyPI, Current: pkg.VersionInfo{HasFiles: true, SourceOnly: true}}, want{severity: 0.5, reason: "no wheel"}},
		{"pypi no files", pkg.Package{Ecosystem: pkg.PyPI}, want{skipped: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { check(t, CheckScripts(&tt.pkg), tt.want) })
	}
}

func TestTyposquat(t *testing.T) {
	popular, err := ParsePopular(data.Popular)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		eco  pkg.Ecosystem
		name string
		want want
	}{
		{pkg.NPM, "express", want{reason: "well-known"}},
		{pkg.NPM, "expresss", want{severity: 0.9, reason: `"express"`}},
		{pkg.NPM, "lodahs", want{severity: 0.9, reason: `"lodash"`}},
		{pkg.NPM, "react_dom", want{severity: 0.9, reason: "separators"}},
		{pkg.NPM, "crossenv", want{severity: 0.9, reason: `"cross-env"`}},
		{pkg.NPM, "typescirpt", want{severity: 0.9, reason: `"typescript"`}},
		{pkg.NPM, "webpack-dev-servr", want{severity: 0.9, reason: `"webpack-dev-server"`}},
		{pkg.NPM, "my-internal-thing", want{reason: "not similar"}},
		{pkg.NPM, "express-js", want{severity: 0.6, reason: `popular package "express" with "-js" added`}},
		{pkg.NPM, "node-lodash", want{severity: 0.6, reason: `"lodash" with "node-" added`}},
		{pkg.NPM, "node-fetch", want{reason: "well-known"}},
		{pkg.NPM, "msjs", want{reason: "not similar"}},
		{pkg.NPM, "qz", want{reason: "not similar"}},
		{pkg.PyPI, "reqeusts", want{severity: 0.9, reason: `"requests"`}},
		{pkg.PyPI, "Requests", want{reason: "well-known"}},
		{pkg.PyPI, "python_dateutil", want{reason: "well-known"}},
		{pkg.PyPI, "nunpy", want{severity: 0.9, reason: `"numpy"`}},
		{pkg.PyPI, "requests-python", want{severity: 0.6, reason: `"requests" with "-python" added`}},
		{pkg.PyPI, "Python_Requests", want{severity: 0.6, reason: `"requests" with "python-" added`}},
		{pkg.PyPI, "pysix", want{reason: "not similar"}},
		{pkg.PyPI, "beautifulsoop", want{severity: 0.6, reason: `2 typos away from popular package "beautifulsoup4"`}},
	}
	for _, tt := range tests {
		t.Run(string(tt.eco)+"/"+tt.name, func(t *testing.T) { check(t, popular.Check(tt.eco, tt.name), tt.want) })
	}
}

func TestParsePopularRejectsBadLines(t *testing.T) {
	for _, text := range []string{"express", "cargo:serde", "npm:../x"} {
		if _, err := ParsePopular(text); err == nil {
			t.Errorf("ParsePopular(%q): expected error", text)
		}
	}
}

func TestDistance(t *testing.T) {
	tests := []struct {
		a, b  string
		limit int
		want  int
	}{
		{"express", "express", 2, 0},
		{"express", "expresss", 2, 1},
		{"requests", "reqeusts", 2, 1},
		{"lodash", "lodahs", 2, 1},
		{"kitten", "sitting", 5, 3},
		{"abc", "xyz", 1, 2},
		{"a", "abcdef", 2, 3},
		{"", "ab", 3, 2},
		{"naïve", "naive", 2, 1},
	}
	for _, tt := range tests {
		if got := distance(tt.a, tt.b, tt.limit); got != tt.want {
			t.Errorf("distance(%q, %q, %d) = %d, want %d", tt.a, tt.b, tt.limit, got, tt.want)
		}
	}
}

func TestCheckRepository(t *testing.T) {
	tests := []struct {
		name string
		pkg  pkg.Package
		want want
	}{
		{"missing", pkg.Package{}, want{severity: 1, reason: "no source repository"}},
		{"garbage", pkg.Package{Repository: "see website"}, want{severity: 0.8, reason: "not a usable URL"}},
		{"unverified", pkg.Package{Repository: "git+https://gitlab.com/a/b.git"}, want{reason: "not verified"}},
		{"ok", pkg.Package{Repository: "github:a/b", RepoStatus: pkg.RepoOK}, want{reason: "https://github.com/a/b"}},
		{"not found", pkg.Package{Repository: "github:a/b", RepoStatus: pkg.RepoNotFound}, want{severity: 1, reason: "does not exist"}},
		{"archived", pkg.Package{Repository: "github:a/b", RepoStatus: pkg.RepoArchived}, want{severity: 0.3, reason: "archived"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { check(t, CheckRepository(&tt.pkg), tt.want) })
	}
}

func TestCheckVulnerabilities(t *testing.T) {
	high := pkg.Vuln{ID: "GHSA-1", Severity: pkg.SeverityHigh}
	low := pkg.Vuln{ID: "GHSA-2", Severity: pkg.SeverityLow}
	unknown := pkg.Vuln{ID: "PYSEC-1", Severity: pkg.SeverityUnknown}
	mal := pkg.Vuln{ID: "MAL-1", Severity: pkg.SeverityCritical, Malicious: true}
	tests := []struct {
		name  string
		vulns []pkg.Vuln
		want  want
	}{
		{"none", nil, want{reason: "no known advisories"}},
		{"one low", []pkg.Vuln{low}, want{severity: 0.2, reason: "1 advisory, highest LOW"}},
		{"unknown counts as moderate", []pkg.Vuln{unknown}, want{severity: 0.5}},
		{"high plus low", []pkg.Vuln{low, high}, want{severity: 0.85, reason: "highest HIGH"}},
		{"many moderate stay below high", []pkg.Vuln{unknown, unknown, unknown, unknown, unknown, unknown, unknown}, want{severity: 0.7}},
		{"many capped", []pkg.Vuln{high, high, high, high, high}, want{severity: 1, reason: "5 advisories, highest HIGH"}},
		{"lists first three", []pkg.Vuln{low, low, low, low}, want{severity: 0.35, reason: "and 1 more"}},
		{"malware", []pkg.Vuln{low, mal}, want{severity: 1, critical: true, reason: "malicious package (MAL-1)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { check(t, CheckVulnerabilities(&pkg.Package{Vulns: tt.vulns}), tt.want) })
	}
}

func TestCheckPopularity(t *testing.T) {
	tests := []struct {
		downloads int64
		want      want
	}{
		{pkg.UnknownDownloads, want{skipped: true}},
		{0, want{severity: 1, reason: "only 0 downloads"}},
		{99, want{severity: 1}},
		{500, want{severity: 0.6}},
		{5_000, want{severity: 0.2, reason: "only 5.0k"}},
		{250_000, want{reason: "250.0k downloads"}},
		{222_762_303, want{reason: "222.8M"}},
	}
	for _, tt := range tests {
		check(t, CheckPopularity(&pkg.Package{Downloads: tt.downloads}), tt.want)
	}
}

func TestEvaluateReturnsAllSignalsInOrder(t *testing.T) {
	results := Evaluator{Now: now}.Evaluate(&pkg.Package{Ecosystem: pkg.NPM, Name: "x"})
	if len(results) != len(Names) {
		t.Fatalf("got %d results, want %d", len(results), len(Names))
	}
	for i, r := range results {
		if r.Name != Names[i] {
			t.Errorf("result %d = %q, want %q", i, r.Name, Names[i])
		}
	}
}

func BenchmarkTyposquatCheck(b *testing.B) {
	popular, err := ParsePopular(data.Popular)
	if err != nil {
		b.Fatal(err)
	}
	names := []string{"expresss", "my-internal-thing", "react-dom", "reqeusts", "express-js"}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		popular.Check(pkg.NPM, names[i%len(names)])
	}
}

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

const evilReason = "runs postinstall: \x1b[2J\x1b]8;;http://evil\x07click\x1b]8;;\x07 \u202enoisy\u202c curl x|sh"

func sample() []audit.Result {
	cfg := config.Default()
	squat := &pkg.Package{Ecosystem: pkg.NPM, Name: "expresss", Current: pkg.VersionInfo{Version: "0.0.1\x1b[31m"}}
	results := []signals.Result{
		{Name: signals.Typosquat, Severity: 0.9, Reason: `1 typo away from popular package "express"`},
		{Name: signals.Scripts, Severity: 1, Reason: evilReason},
		{Name: signals.Popularity, Severity: 1, Reason: "only 12 downloads last week"},
		{Name: signals.Age, Reason: "published 3 years ago"},
	}
	return []audit.Result{
		{
			Dependency: pkg.Dependency{Ref: pkg.Ref{Ecosystem: pkg.NPM, Name: "expresss"}, File: "package.json", Line: 4},
			Package:    squat,
			Assessment: score.Compute(results, cfg.Weights, cfg.Thresholds),
		},
		{
			Dependency: pkg.Dependency{Ref: pkg.Ref{Ecosystem: pkg.PyPI, Name: "reqeusts"}, File: "requirements.txt", Line: 2},
			Err:        errors.New("pypi package \"reqeusts\" does not exist"),
			Hint:       `did you mean "requests"?`,
		},
	}
}

func TestClean(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"\x1b[31mred\x1b[0m", "red"},
		{"\x1b]8;;http://x\x07link\x1b]8;;\x07", "link"},
		{"\x1b]0;title\x1b\\text", "text"},
		{"bell\x07 null\x00 del\x7f", "bell null del"},
		{"line\nbreak\ttab", "line break tab"},
		{"\u202egnp.exe", "gnp.exe"},
		{"naïve ✓", "naïve ✓"},
	}
	for _, tt := range tests {
		if got := Clean(tt.in); got != tt.want {
			t.Errorf("Clean(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseFormat(t *testing.T) {
	for _, s := range []string{"table", "JSON", "sarif"} {
		if _, err := ParseFormat(s); err != nil {
			t.Errorf("ParseFormat(%q): %v", s, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("expected error for xml")
	}
}

func assertSafe(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\u001b", "\u202e", "\\u202e", "\x07"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%s", bad, out)
		}
	}
}

func TestTable(t *testing.T) {
	var single, many bytes.Buffer
	if err := Table(&single, sample()[:1], Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Table(&many, sample(), Options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"expresss", "Score 40/100", "HIGH RISK", "typosquat", "-18"} {
		if !strings.Contains(single.String(), want) {
			t.Errorf("detail view missing %q:\n%s", want, single.String())
		}
	}
	for _, want := range []string{"reqeusts", "ERROR", "did you mean", "2 packages: 0 low, 0 medium, 1 high risk, 1 failed"} {
		if !strings.Contains(many.String(), want) {
			t.Errorf("summary view missing %q:\n%s", want, many.String())
		}
	}
	assertSafe(t, single.String()+many.String())
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample(), Options{Version: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	assertSafe(t, buf.String())
	var doc struct {
		Version string `json:"version"`
		Summary struct {
			Total, High, Failed int
		} `json:"summary"`
		Results []struct {
			Name    string `json:"name"`
			Score   *int   `json:"score"`
			Rating  string `json:"rating"`
			Error   string `json:"error"`
			Hint    string `json:"hint"`
			Signals []struct {
				Name   string  `json:"name"`
				Impact float64 `json:"impact"`
				Weight float64 `json:"weight"`
			} `json:"signals"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "1.2.3" || doc.Summary.Total != 2 || doc.Summary.High != 1 || doc.Summary.Failed != 1 {
		t.Errorf("header = %+v", doc)
	}
	r := doc.Results[0]
	if r.Score == nil || *r.Score != 40 || r.Rating != "HIGH" || len(r.Signals) != 4 || r.Signals[0].Weight != 20 {
		t.Errorf("result = %+v", r)
	}
	if e := doc.Results[1]; e.Score != nil || e.Error == "" || e.Hint == "" {
		t.Errorf("error result = %+v", e)
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample(), Options{Version: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	assertSafe(t, buf.String())
	var doc sarifLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("doc = %+v", doc)
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != len(signals.Names)+1 {
		t.Errorf("got %d rules", len(run.Tool.Driver.Rules))
	}
	// typosquat, scripts and popularity cost points; age did not; plus one lookup error.
	if len(run.Results) != 4 {
		t.Fatalf("got %d results: %+v", len(run.Results), run.Results)
	}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not match %s", r.RuleIndex, r.RuleID)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.Region == nil {
			t.Errorf("%s has no location", r.RuleID)
		}
	}
	if first := run.Results[0]; first.RuleID != "pkgtrust/typosquat" || first.Level != "error" ||
		first.Locations[0].PhysicalLocation.ArtifactLocation.URI != "package.json" || first.Locations[0].PhysicalLocation.Region.StartLine != 4 {
		t.Errorf("first result = %+v", first)
	}
}

func TestSARIFWithoutFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, nil, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("results must be an empty array, not null:\n%s", buf.String())
	}
}

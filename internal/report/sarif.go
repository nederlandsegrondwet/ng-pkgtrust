package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	infoURI      = "https://github.com/nederlandsegrondwet/ng-pkgtrust"
	lookupRule   = "lookup"
)

// securitySeverity ranks rules for GitHub code scanning (0.0-10.0).
var securitySeverity = map[string]string{
	signals.Vulnerabilities: "8.0",
	signals.Typosquat:       "8.0",
	signals.Scripts:         "5.0",
	signals.Maintainers:     "5.0",
	signals.Age:             "4.0",
	signals.Repository:      "4.0",
	signals.Popularity:      "3.0",
	lookupRule:              "1.0",
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	HelpURI          string         `json:"helpUri"`
	Properties       map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// SARIF writes results as a SARIF 2.1.0 log for GitHub code scanning. Each
// signal that cost points becomes one result.
func SARIF(w io.Writer, results []audit.Result, opts Options) error {
	ruleIDs := append(append([]string{}, signals.Names...), lookupRule)
	index := make(map[string]int, len(ruleIDs))
	rules := make([]sarifRule, len(ruleIDs))
	for i, id := range ruleIDs {
		index[id] = i
		rules[i] = rule(id)
	}

	out := make([]sarifResult, 0)
	for _, r := range results {
		loc := location(r)
		if r.Err != nil {
			msg := fmt.Sprintf("%s could not be checked: %s", Clean(r.Dependency.String()), Clean(r.Err.Error()))
			if r.Hint != "" {
				msg += " (" + Clean(r.Hint) + ")"
			}
			out = append(out, sarifResult{RuleID: "pkgtrust/" + lookupRule, RuleIndex: index[lookupRule], Level: "warning", Message: sarifText{msg}, Locations: loc})
			continue
		}
		for _, s := range r.Assessment.Signals {
			if s.Impact <= 0 {
				continue
			}
			out = append(out, sarifResult{
				RuleID:    "pkgtrust/" + s.Name,
				RuleIndex: index[s.Name],
				Level:     level(s),
				Message:   sarifText{message(r, s)},
				Locations: loc,
				Properties: map[string]any{
					"package": Clean(r.Package.Name),
					"version": Clean(r.Package.Current.Version),
					"score":   r.Assessment.Score,
					"rating":  r.Assessment.Rating,
				},
			})
		}
	}

	doc := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "pkgtrust", Version: opts.Version, InformationURI: infoURI, Rules: rules}},
			Results: out,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func rule(id string) sarifRule {
	desc := signals.Descriptions[id]
	if id == lookupRule {
		desc = "Package or version could not be found or fetched."
	}
	return sarifRule{
		ID:               "pkgtrust/" + id,
		Name:             id,
		ShortDescription: sarifText{desc},
		HelpURI:          infoURI + "/blob/master/docs/signals.md#" + id,
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain"},
			"security-severity": securitySeverity[id],
		},
	}
}

func location(r audit.Result) []sarifLocation {
	if r.Dependency.File == "" {
		return nil
	}
	loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: Clean(r.Dependency.File)}}}
	if r.Dependency.Line > 0 {
		loc.PhysicalLocation.Region = &sarifRegion{StartLine: r.Dependency.Line}
	}
	return []sarifLocation{loc}
}

func level(s score.Signal) string {
	switch {
	case s.Critical || s.Severity >= 0.7:
		return "error"
	case s.Severity >= 0.4:
		return "warning"
	default:
		return "note"
	}
}

func message(r audit.Result, s score.Signal) string {
	return fmt.Sprintf("%s@%s: %s (score %d/100, %s risk)",
		Clean(r.Package.Name), Clean(r.Package.Current.Version), Clean(s.Reason), r.Assessment.Score, r.Assessment.Rating)
}

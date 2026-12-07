package report

import (
	"encoding/json"
	"io"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
)

type jsonReport struct {
	Tool    string       `json:"tool"`
	Version string       `json:"version"`
	Summary jsonSummary  `json:"summary"`
	Results []jsonResult `json:"results"`
}

type jsonSummary struct {
	Total  int `json:"total"`
	Low    int `json:"low"`
	Medium int `json:"medium"`
	High   int `json:"high"`
	Failed int `json:"failed"`
}

type jsonResult struct {
	Ecosystem string         `json:"ecosystem"`
	Name      string         `json:"name"`
	Version   string         `json:"version,omitempty"`
	File      string         `json:"file,omitempty"`
	Line      int            `json:"line,omitempty"`
	Score     *int           `json:"score,omitempty"`
	Rating    score.Rating   `json:"rating,omitempty"`
	Signals   []score.Signal `json:"signals,omitempty"`
	Error     string         `json:"error,omitempty"`
	Hint      string         `json:"hint,omitempty"`
}

// JSON writes results as a single JSON document.
func JSON(w io.Writer, results []audit.Result, opts Options) error {
	doc := jsonReport{Tool: "pkgtrust", Version: opts.Version, Results: make([]jsonResult, 0, len(results))}
	doc.Summary.Total = len(results)
	for _, r := range results {
		doc.Results = append(doc.Results, toJSON(r))
		switch {
		case r.Err != nil:
			doc.Summary.Failed++
		case r.Assessment.Rating == score.Low:
			doc.Summary.Low++
		case r.Assessment.Rating == score.Medium:
			doc.Summary.Medium++
		default:
			doc.Summary.High++
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func toJSON(r audit.Result) jsonResult {
	d := r.Dependency
	out := jsonResult{
		Ecosystem: string(d.Ecosystem),
		Name:      Clean(d.Name),
		Version:   Clean(d.Version),
		File:      Clean(d.File),
		Line:      d.Line,
	}
	if r.Err != nil {
		out.Error = Clean(r.Err.Error())
		out.Hint = Clean(r.Hint)
		return out
	}
	a := r.Assessment
	out.Version = Clean(r.Package.Current.Version)
	out.Score = &a.Score
	out.Rating = a.Rating
	out.Signals = make([]score.Signal, len(a.Signals))
	for i, s := range a.Signals {
		s.Reason = Clean(s.Reason)
		out.Signals[i] = s
	}
	return out
}

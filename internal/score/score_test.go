package score

import (
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

var thresholds = config.Default().Thresholds

func results(overrides ...signals.Result) []signals.Result {
	out := make([]signals.Result, 0, len(signals.Names))
	for _, name := range signals.Names {
		r := signals.Result{Name: name}
		for _, o := range overrides {
			if o.Name == name {
				r = o
			}
		}
		out = append(out, r)
	}
	return out
}

func sev(name string, s float64) signals.Result { return signals.Result{Name: name, Severity: s} }

func TestCompute(t *testing.T) {
	tests := []struct {
		name    string
		results []signals.Result
		weights config.Weights
		score   int
		rating  Rating
	}{
		{"clean", results(), nil, 100, Low},
		{"install script only", results(sev(signals.Scripts, 1)), nil, 85, Low},
		{"brand new single maintainer", results(sev(signals.Age, 1), sev(signals.Maintainers, 0.3), sev(signals.Repository, 1)), nil, 76, Low},
		{"high vulns alone are never low risk", results(sev(signals.Vulnerabilities, 0.8)), nil, 74, Medium},
		{"critical vulns and no repo", results(sev(signals.Vulnerabilities, 1), sev(signals.Repository, 1), sev(signals.Age, 0.7)), nil, 58, Medium},
		{"everything bad", results(sev(signals.Vulnerabilities, 1), sev(signals.Scripts, 1), sev(signals.Maintainers, 1), sev(signals.Age, 1), sev(signals.Repository, 1)), nil, 28, High},
		{
			"typosquat with low downloads is capped",
			results(sev(signals.Typosquat, 0.9), sev(signals.Popularity, 0.6)),
			nil, 40, High,
		},
		{
			"typosquat of a popular package is dampened",
			results(sev(signals.Typosquat, 0.9)),
			nil, 96, Low,
		},
		{
			"typosquat with unknown downloads keeps full weight",
			results(sev(signals.Typosquat, 0.9), signals.Result{Name: signals.Popularity, Skipped: true}),
			nil, 82, Low,
		},
		{
			"malware is always zero",
			results(signals.Result{Name: signals.Vulnerabilities, Severity: 1, Critical: true}),
			nil, 0, High,
		},
		{
			"zero weight disables typosquat cap",
			results(sev(signals.Typosquat, 0.9), sev(signals.Popularity, 0.6)),
			config.Weights{signals.Typosquat: 0, signals.Popularity: 10, signals.Age: 90},
			94, Low,
		},
		{
			"zero weight disables malware override",
			results(signals.Result{Name: signals.Vulnerabilities, Severity: 1, Critical: true}),
			config.Weights{signals.Vulnerabilities: 0, signals.Age: 1},
			100, Low,
		},
		{
			"weights are relative",
			results(sev(signals.Age, 1)),
			config.Weights{signals.Age: 1, signals.Scripts: 1},
			50, Medium,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := tt.weights
			if w == nil {
				w = config.DefaultWeights()
			}
			a := Compute(tt.results, w, thresholds)
			if a.Score != tt.score || a.Rating != tt.rating {
				t.Errorf("got %d %s, want %d %s", a.Score, a.Rating, tt.score, tt.rating)
			}
			if len(a.Signals) != len(tt.results) {
				t.Errorf("got %d signals", len(a.Signals))
			}
		})
	}
}

func TestComputeDoesNotMutateInput(t *testing.T) {
	in := results(sev(signals.Typosquat, 0.9), sev(signals.Popularity, 0.6))
	Compute(in, config.DefaultWeights(), thresholds)
	for _, r := range in {
		if r.Name == signals.Popularity && r.Severity != 0.6 {
			t.Fatal("input was modified")
		}
	}
}

func TestRatingFor(t *testing.T) {
	tests := []struct {
		score int
		want  Rating
	}{{100, Low}, {75, Low}, {74, Medium}, {50, Medium}, {49, High}, {0, High}}
	for _, tt := range tests {
		if got := RatingFor(tt.score, thresholds); got != tt.want {
			t.Errorf("RatingFor(%d) = %s, want %s", tt.score, got, tt.want)
		}
	}
}

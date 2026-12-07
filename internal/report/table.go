package report

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/score"
)

const (
	maxFindingLen  = 90
	topFindings    = 2
	findingsInList = 70
)

type styles struct {
	title, dim, header, err lipgloss.Style
	rating                  map[score.Rating]lipgloss.Style
}

func newStyles(w io.Writer, color bool) styles {
	r := lipgloss.NewRenderer(w)
	s := styles{
		title:  r.NewStyle().Bold(true),
		dim:    r.NewStyle(),
		header: r.NewStyle().Bold(true),
		err:    r.NewStyle(),
		rating: map[score.Rating]lipgloss.Style{
			score.Low: r.NewStyle(), score.Medium: r.NewStyle(), score.High: r.NewStyle(),
		},
	}
	if !color {
		s.title, s.header = r.NewStyle(), r.NewStyle()
		return s
	}
	s.dim = r.NewStyle().Foreground(lipgloss.Color("8"))
	s.err = r.NewStyle().Foreground(lipgloss.Color("9"))
	s.rating[score.Low] = r.NewStyle().Foreground(lipgloss.Color("10")).Bold(true)
	s.rating[score.Medium] = r.NewStyle().Foreground(lipgloss.Color("11")).Bold(true)
	s.rating[score.High] = r.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	return s
}

// Table writes a detailed view for a single result, or a summary table for many.
func Table(w io.Writer, results []audit.Result, opts Options) error {
	st := newStyles(w, opts.Color)
	var out string
	if len(results) == 1 {
		out = detail(st, results[0])
	} else {
		out = summary(st, results)
	}
	_, err := io.WriteString(w, out+"\n")
	return err
}

func detail(st styles, r audit.Result) string {
	if r.Err != nil {
		return failure(st, r)
	}
	p, a := r.Package, r.Assessment
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\n", st.title.Render(Clean(p.Name)), Clean(p.Current.Version), st.dim.Render("("+string(p.Ecosystem)+")"))
	fmt.Fprintf(&b, "Score %s  %s\n\n", st.rating[a.Rating].Render(fmt.Sprintf("%d/100", a.Score)), st.rating[a.Rating].Render(string(a.Rating)+" RISK"))

	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(st.dim).
		Headers("SIGNAL", "IMPACT", "FINDING").
		StyleFunc(func(row, col int) lipgloss.Style {
			s := lipgloss.NewStyle().Padding(0, 1)
			if row == table.HeaderRow {
				return st.header.Padding(0, 1)
			}
			if col == 1 {
				s = s.Align(lipgloss.Right)
			}
			return s
		})
	for _, s := range a.Signals {
		t.Row(s.Name, impact(st, s), truncate(Clean(s.Reason), maxFindingLen))
	}
	b.WriteString(t.Render())
	return b.String()
}

func impact(st styles, s score.Signal) string {
	switch {
	case s.Skipped:
		return st.dim.Render("–")
	case s.Impact == 0:
		return st.dim.Render("0")
	case s.Critical || s.Severity >= 0.7:
		return st.rating[score.High].Render(formatImpact(s.Impact))
	default:
		return st.rating[score.Medium].Render(formatImpact(s.Impact))
	}
}

func formatImpact(f float64) string {
	return "-" + strconv.FormatFloat(f, 'f', -1, 64)
}

func failure(st styles, r audit.Result) string {
	msg := fmt.Sprintf("%s %s", st.title.Render(Clean(r.Dependency.String())), st.err.Render("error: "+Clean(r.Err.Error())))
	if r.Hint != "" {
		msg += "\n" + st.rating[score.High].Render("  "+Clean(r.Hint))
	}
	return msg
}

func summary(st styles, results []audit.Result) string {
	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(st.dim).
		Headers("PACKAGE", "VERSION", "SCORE", "RISK", "TOP FINDINGS").
		StyleFunc(func(row, col int) lipgloss.Style {
			s := lipgloss.NewStyle().Padding(0, 1)
			if row == table.HeaderRow {
				return st.header.Padding(0, 1)
			}
			if col == 2 {
				s = s.Align(lipgloss.Right)
			}
			return s
		})
	counts := map[score.Rating]int{}
	errs := 0
	for _, r := range sortForDisplay(results) {
		if r.Err != nil {
			errs++
			finding := Clean(r.Err.Error())
			if r.Hint != "" {
				finding = Clean(r.Hint) + " " + finding
			}
			t.Row(Clean(r.Dependency.Name), Clean(r.Dependency.Version), "", st.err.Render("ERROR"), truncate(finding, findingsInList))
			continue
		}
		a := r.Assessment
		counts[a.Rating]++
		t.Row(Clean(r.Package.Name), Clean(r.Package.Current.Version), strconv.Itoa(a.Score),
			st.rating[a.Rating].Render(string(a.Rating)), truncate(Clean(topReasons(a)), findingsInList))
	}

	line := fmt.Sprintf("%d packages: %d low, %d medium, %d high risk", len(results), counts[score.Low], counts[score.Medium], counts[score.High])
	if errs > 0 {
		line += fmt.Sprintf(", %d failed", errs)
	}
	return t.Render() + "\n" + st.dim.Render(line)
}

// topReasons lists the findings that cost the most points.
func topReasons(a score.Assessment) string {
	ranked := make([]score.Signal, 0, len(a.Signals))
	for _, s := range a.Signals {
		if s.Impact > 0 {
			ranked = append(ranked, s)
		}
	}
	slices.SortStableFunc(ranked, func(a, b score.Signal) int { return cmp.Compare(b.Impact, a.Impact) })
	parts := make([]string, 0, topFindings)
	for i := 0; i < len(ranked) && i < topFindings; i++ {
		parts = append(parts, ranked[i].Reason)
	}
	if len(parts) == 0 {
		return "–"
	}
	return strings.Join(parts, "; ")
}

// sortForDisplay puts errors and the riskiest packages first.
func sortForDisplay(results []audit.Result) []audit.Result {
	out := slices.Clone(results)
	key := func(r audit.Result) int {
		if r.Err != nil {
			return -1
		}
		return r.Assessment.Score
	}
	slices.SortStableFunc(out, func(a, b audit.Result) int { return cmp.Compare(key(a), key(b)) })
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

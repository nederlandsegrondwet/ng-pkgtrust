package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// OSVURL is the public OSV.dev API.
const OSVURL = "https://api.osv.dev"

// osvBatchSize is the most queries OSV accepts in one querybatch call.
const osvBatchSize = 1000

var vulnID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// OSV queries the OSV.dev vulnerability database.
// See https://google.github.io/osv.dev/api/.
type OSV struct {
	client  *Client
	BaseURL string
}

// NewOSV returns an OSV client using the public API.
func NewOSV(c *Client) *OSV {
	return &OSV{client: c, BaseURL: OSVURL}
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

// Batch returns the advisory IDs affecting each ref, in the same order.
func (o *OSV) Batch(ctx context.Context, refs []pkg.Ref) ([][]string, error) {
	out := make([][]string, 0, len(refs))
	for chunk := range slices.Chunk(refs, osvBatchSize) {
		ids, err := o.batch(ctx, chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

func (o *OSV) batch(ctx context.Context, refs []pkg.Ref) ([][]string, error) {
	queries := make([]osvQuery, len(refs))
	for i, r := range refs {
		queries[i] = osvQuery{Package: osvPackage{Name: r.Name, Ecosystem: r.Ecosystem.OSVName()}, Version: r.Version}
	}
	var resp osvBatchResponse
	body := map[string]any{"queries": queries}
	if err := o.client.PostJSON(ctx, o.BaseURL+"/v1/querybatch", body, DefaultLimit, &resp); err != nil {
		return nil, fmt.Errorf("osv querybatch: %w", err)
	}
	if len(resp.Results) != len(refs) {
		return nil, fmt.Errorf("osv querybatch: got %d results for %d queries", len(resp.Results), len(refs))
	}
	out := make([][]string, len(refs))
	for i, r := range resp.Results {
		for _, v := range r.Vulns {
			if vulnID.MatchString(v.ID) {
				out[i] = append(out[i], v.ID)
			}
		}
	}
	return out, nil
}

type osvVuln struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	Aliases          []string        `json:"aliases"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvDatabaseSpecific struct {
	Severity string   `json:"severity"`
	CWEIDs   []string `json:"cwe_ids"`
}

// Vuln fetches the details of one advisory.
func (o *OSV) Vuln(ctx context.Context, id string) (pkg.Vuln, error) {
	if !vulnID.MatchString(id) {
		return pkg.Vuln{}, fmt.Errorf("invalid advisory id %q", id)
	}
	var v osvVuln
	req := Request{Method: http.MethodGet, URL: o.BaseURL + "/v1/vulns/" + id, Limit: DefaultLimit}
	if err := o.client.DoJSON(ctx, req, &v); err != nil {
		return pkg.Vuln{}, fmt.Errorf("osv vuln %s: %w", id, err)
	}
	var db osvDatabaseSpecific
	_ = json.Unmarshal(v.DatabaseSpecific, &db) // the field is free-form per database
	return pkg.Vuln{
		ID:        id,
		Summary:   v.Summary,
		Severity:  normalizeSeverity(db.Severity),
		Malicious: isMalware(id, v.Aliases, db.CWEIDs),
	}, nil
}

// IsMalwareID reports whether an advisory ID comes from the OSV malicious packages feed.
func IsMalwareID(id string) bool {
	return strings.HasPrefix(id, "MAL-")
}

func isMalware(id string, aliases, cwes []string) bool {
	if IsMalwareID(id) || slices.ContainsFunc(aliases, IsMalwareID) {
		return true
	}
	return slices.Contains(cwes, "CWE-506")
}

func normalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return pkg.SeverityCritical
	case "HIGH":
		return pkg.SeverityHigh
	case "MODERATE", "MEDIUM":
		return pkg.SeverityModerate
	case "LOW":
		return pkg.SeverityLow
	default:
		return pkg.SeverityUnknown
	}
}

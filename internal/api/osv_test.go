package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func newTestOSV(t *testing.T) *OSV {
	t.Helper()
	srv := serveFixtures(t, map[string]string{
		"POST /v1/querybatch":               "osv/querybatch.json",
		"GET /v1/vulns/GHSA-35jh-r3h4-6jhm": "osv/GHSA-35jh-r3h4-6jhm.json",
		"GET /v1/vulns/PYSEC-2023-74":       "osv/PYSEC-2023-74.json",
		"GET /v1/vulns/MAL-2025-20690":      "osv/MAL-2025-20690.json",
	})
	o := NewOSV(newTestClient(t))
	o.BaseURL = srv.URL
	return o
}

func TestOSVBatch(t *testing.T) {
	refs := []pkg.Ref{
		{Ecosystem: pkg.NPM, Name: "lodash", Version: "4.17.15"},
		{Ecosystem: pkg.NPM, Name: "express", Version: "5.1.0"},
		{Ecosystem: pkg.PyPI, Name: "requests", Version: "2.19.0"},
	}
	ids, err := newTestOSV(t).Batch(context.Background(), refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 || len(ids[0]) != 5 || len(ids[1]) != 0 || len(ids[2]) != 10 {
		t.Fatalf("ids = %v", ids)
	}
	if ids[0][1] != "GHSA-35jh-r3h4-6jhm" {
		t.Errorf("ids[0][1] = %q", ids[0][1])
	}
}

func TestOSVBatchRequestShape(t *testing.T) {
	var got struct {
		Queries []osvQuery `json:"queries"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer srv.Close()
	o := NewOSV(newTestClient(t))
	o.BaseURL = srv.URL
	if _, err := o.Batch(context.Background(), []pkg.Ref{{Ecosystem: pkg.PyPI, Name: "requests", Version: "2.0"}}); err != nil {
		t.Fatal(err)
	}
	q := got.Queries[0]
	if q.Package.Ecosystem != "PyPI" || q.Package.Name != "requests" || q.Version != "2.0" {
		t.Errorf("query = %+v", q)
	}
}

func TestOSVBatchMismatchedResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()
	o := NewOSV(newTestClient(t))
	o.BaseURL = srv.URL
	if _, err := o.Batch(context.Background(), []pkg.Ref{{Ecosystem: pkg.NPM, Name: "x"}}); err == nil {
		t.Fatal("expected error")
	}
}

func TestOSVVuln(t *testing.T) {
	o := newTestOSV(t)
	tests := []struct {
		id        string
		severity  string
		malicious bool
	}{
		{"GHSA-35jh-r3h4-6jhm", pkg.SeverityHigh, false},
		{"PYSEC-2023-74", pkg.SeverityUnknown, false},
		{"MAL-2025-20690", pkg.SeverityUnknown, true},
	}
	for _, tt := range tests {
		v, err := o.Vuln(context.Background(), tt.id)
		if err != nil {
			t.Fatal(err)
		}
		if v.Severity != tt.severity || v.Malicious != tt.malicious {
			t.Errorf("%s: got %+v", tt.id, v)
		}
	}
}

func TestOSVVulnRejectsBadID(t *testing.T) {
	if _, err := newTestOSV(t).Vuln(context.Background(), "../../etc/passwd"); err == nil {
		t.Fatal("expected error")
	}
}

func TestIsMalware(t *testing.T) {
	tests := []struct {
		id      string
		aliases []string
		cwes    []string
		want    bool
	}{
		{"MAL-2025-1", nil, nil, true},
		{"GHSA-x", []string{"MAL-2025-1"}, nil, true},
		{"GHSA-x", nil, []string{"CWE-506"}, true},
		{"GHSA-x", nil, []string{"CWE-79"}, false},
	}
	for _, tt := range tests {
		if got := isMalware(tt.id, tt.aliases, tt.cwes); got != tt.want {
			t.Errorf("isMalware(%q, %v, %v) = %v", tt.id, tt.aliases, tt.cwes, got)
		}
	}
}

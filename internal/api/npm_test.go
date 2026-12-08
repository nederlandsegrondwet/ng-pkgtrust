package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func newTestNPM(t *testing.T) *NPM {
	t.Helper()
	srv := serveFixtures(t, map[string]string{
		"GET /express":                               "npm/express.json",
		"GET /esbuild":                               "npm/esbuild.json",
		"GET /downloads/point/last-week/express":     "npm/express-downloads.json",
		"GET /downloads/point/last-week/esbuild":     "npm/esbuild-downloads.json",
		"GET /downloads/point/last-week/@types/node": "npm/types-node-downloads.json",
		"GET /this-package-does-not-exist-at-all":    "npm/not-found.json",
	})
	n := NewNPM(newTestClient(t))
	n.RegistryURL, n.DownloadsURL = srv.URL, srv.URL
	return n
}

func TestNPMFetchLatest(t *testing.T) {
	p, err := newTestNPM(t).Fetch(context.Background(), "express", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Current.Version != "5.3.0" || p.Latest != "5.3.0" {
		t.Errorf("version = %q latest = %q", p.Current.Version, p.Latest)
	}
	if p.Created.Year() != 2010 {
		t.Errorf("created = %v", p.Created)
	}
	if len(p.Owners) != 5 || len(p.Current.Maintainers) != 5 {
		t.Errorf("owners = %v, maintainers = %v", p.Owners, p.Current.Maintainers)
	}
	if !p.Current.TrustedPublisher {
		t.Error("expected trusted publisher")
	}
	if p.Repository != "git+https://github.com/expressjs/express.git" {
		t.Errorf("repository = %q", p.Repository)
	}
	if len(p.Current.InstallScripts) != 0 {
		t.Errorf("install scripts = %v", p.Current.InstallScripts)
	}
	if p.Previous == nil || p.Previous.Version != "4.22.3" {
		t.Errorf("previous = %+v", p.Previous)
	}
	if p.Downloads != pkg.UnknownDownloads {
		t.Errorf("Fetch must leave downloads to Downloads, got %d", p.Downloads)
	}
	for i := 1; i < len(p.Releases); i++ {
		if p.Releases[i].Time.Before(p.Releases[i-1].Time) {
			t.Fatal("releases not sorted by time")
		}
	}
}

func TestNPMFetchOldVersionWithoutMaintainers(t *testing.T) {
	p, err := newTestNPM(t).Fetch(context.Background(), "express", "0.14.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Current.Maintainers) != 0 || p.Repository == "" {
		t.Errorf("maintainers = %v repository = %q", p.Current.Maintainers, p.Repository)
	}
}

func TestNPMFetchInstallScript(t *testing.T) {
	p, err := newTestNPM(t).Fetch(context.Background(), "esbuild", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Current.InstallScripts["postinstall"]; got != "node install.js" {
		t.Errorf("postinstall = %q", got)
	}
}

func TestNPMFetchErrors(t *testing.T) {
	n := newTestNPM(t)
	tests := []struct {
		name, version string
		notFound      bool
	}{
		{"this-package-does-not-exist-at-all", "", true},
		{"express", "99.0.0", true},
		{"../../etc/passwd", "", false},
		{"express", "1.0/../../x", false},
	}
	for _, tt := range tests {
		_, err := n.Fetch(context.Background(), tt.name, tt.version)
		if err == nil {
			t.Fatalf("Fetch(%q, %q): expected error", tt.name, tt.version)
		}
		if IsNotFound(err) != tt.notFound {
			t.Errorf("Fetch(%q, %q): IsNotFound = %v, err = %v", tt.name, tt.version, IsNotFound(err), err)
		}
	}
}

func TestPackumentLenientFields(t *testing.T) {
	doc := `{
		"dist-tags": {"latest": "1.0.0"},
		"time": {"created": "2026-01-01T00:00:00Z", "1.0.0": "2026-01-01T00:00:00Z", "unpublished": {"time": "x"}},
		"maintainers": ["Alice <a@example.com>", 42, {"name": "bob"}],
		"versions": {"1.0.0": {
			"repository": "github:a/b",
			"scripts": {"postinstall": "node x.js", "weird": 5},
			"_npmUser": "not-an-object",
			"maintainers": "not-a-list"
		}}
	}`
	var d packument
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatal(err)
	}
	p, err := d.toPackage("x", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Owners; len(got) != 2 || got[0] != "Alice" || got[1] != "bob" {
		t.Errorf("owners = %v", got)
	}
	if p.Repository != "github:a/b" || p.Current.InstallScripts["postinstall"] != "node x.js" {
		t.Errorf("package = %+v", p)
	}
	if p.Ecosystem != pkg.NPM {
		t.Errorf("ecosystem = %q", p.Ecosystem)
	}
}

func TestPackumentUnpublished(t *testing.T) {
	var d packument
	if err := json.Unmarshal([]byte(`{"time":{"unpublished":{"time":"2026-01-01T00:00:00Z"}}}`), &d); err != nil {
		t.Fatal(err)
	}
	if _, err := d.toPackage("gone", ""); !IsNotFound(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestNPMDownloads(t *testing.T) {
	const bulk = `{"express": {"downloads": 224957025, "package": "express"},
		"esbuild": {"downloads": 468365927, "package": "esbuild"},
		"this-package-does-not-exist-at-all": null}`
	fixtures := serveFixtures(t, map[string]string{
		"GET /downloads/point/last-week/@types/node": "npm/types-node-downloads.json",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downloads/point/last-week/express,esbuild,this-package-does-not-exist-at-all" {
			_, _ = w.Write([]byte(bulk))
			return
		}
		http.Redirect(w, r, fixtures.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	n := NewNPM(newTestClient(t))
	n.DownloadsURL = srv.URL
	got := n.Downloads(context.Background(), []string{
		"express", "esbuild", "this-package-does-not-exist-at-all", "@types/node", "../bad",
	})
	want := map[string]int64{"express": 224957025, "esbuild": 468365927, "@types/node": 728721252}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%s = %d, want %d", name, got[name], n)
		}
	}
}

func TestNPMDownloadsSingleUnscoped(t *testing.T) {
	got := newTestNPM(t).Downloads(context.Background(), []string{"express"})
	if got["express"] != 222762303 {
		t.Errorf("got %v", got)
	}
}

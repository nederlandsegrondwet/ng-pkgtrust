package api

import (
	"context"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func newTestPyPI(t *testing.T) *PyPI {
	t.Helper()
	srv := serveFixtures(t, map[string]string{
		"GET /pypi/requests/json":           "pypi/requests.json",
		"GET /pypi/requests/2.34.1/json":    "pypi/requests-2.34.1.json",
		"GET /pypi/requests/0.2.0/json":     "pypi/requests-0.2.0.json",
		"GET /pypi/nope-nope/json":          "pypi/not-found.json",
		"GET /api/packages/requests/recent": "pypi/requests-stats.json",
	})
	p := NewPyPI(newTestClient(t))
	p.BaseURL, p.StatsURL = srv.URL, srv.URL
	return p
}

func TestPyPIFetchLatest(t *testing.T) {
	p, err := newTestPyPI(t).Fetch(context.Background(), "requests", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Current.Version != "2.34.2" || p.Latest != "2.34.2" {
		t.Errorf("version = %q latest = %q", p.Current.Version, p.Latest)
	}
	if p.Created.Year() != 2011 {
		t.Errorf("created = %v", p.Created)
	}
	if len(p.Owners) != 3 || p.Owners[0] != "Lukasa" {
		t.Errorf("owners = %v", p.Owners)
	}
	want := []string{"me@kennethreitz.org", "graffatcolmingov@gmail.com", "nate.prewitt@gmail.com"}
	if got := p.Current.Maintainers; len(got) != len(want) || got[0] != want[0] || got[2] != want[2] {
		t.Errorf("maintainers = %v", got)
	}
	if p.Repository != "https://github.com/psf/requests" {
		t.Errorf("repository = %q", p.Repository)
	}
	if !p.Current.HasFiles || p.Current.SourceOnly {
		t.Errorf("files: has=%v sourceOnly=%v", p.Current.HasFiles, p.Current.SourceOnly)
	}
	if p.Previous == nil || p.Previous.Version != "2.34.1" || len(p.Previous.Maintainers) == 0 {
		t.Errorf("previous = %+v", p.Previous)
	}
	if p.Downloads != pkg.UnknownDownloads {
		t.Errorf("Fetch must leave downloads to Downloads, got %d", p.Downloads)
	}
}

func TestPyPIFetchSourceOnlyRelease(t *testing.T) {
	p, err := newTestPyPI(t).Fetch(context.Background(), "requests", "0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Current.HasFiles || !p.Current.SourceOnly {
		t.Errorf("0.2.0 should be source only: %+v", p.Current)
	}
	if p.Previous != nil {
		t.Errorf("first release with files has no previous, got %+v", p.Previous)
	}
}

func TestPyPIFetchErrors(t *testing.T) {
	p := newTestPyPI(t)
	tests := []struct {
		name, version string
		notFound      bool
	}{
		{"nope-nope", "", true},
		{"requests", "99.0", true},
		{"../admin", "", false},
	}
	for _, tt := range tests {
		_, err := p.Fetch(context.Background(), tt.name, tt.version)
		if err == nil {
			t.Fatalf("Fetch(%q, %q): expected error", tt.name, tt.version)
		}
		if IsNotFound(err) != tt.notFound {
			t.Errorf("Fetch(%q, %q): IsNotFound = %v (%v)", tt.name, tt.version, IsNotFound(err), err)
		}
	}
}

func TestRepositoryURL(t *testing.T) {
	tests := []struct {
		name string
		info pypiInfo
		want string
	}{
		{"source label", pypiInfo{ProjectURLs: map[string]string{"Documentation": "https://docs.x", "Source": "https://github.com/a/b"}}, "https://github.com/a/b"},
		{"homepage on forge", pypiInfo{ProjectURLs: map[string]string{"Homepage": "https://github.com/a/b"}}, "https://github.com/a/b"},
		{"self-hosted source", pypiInfo{ProjectURLs: map[string]string{"Source Code": "https://git.example.org/a/b"}}, "https://git.example.org/a/b"},
		{"legacy home_page", pypiInfo{HomePage: "https://gitlab.com/a/b"}, "https://gitlab.com/a/b"},
		{"docs only", pypiInfo{ProjectURLs: map[string]string{"Docs": "https://docs.x"}, HomePage: "https://example.com"}, ""},
		{"nothing", pypiInfo{}, ""},
	}
	for _, tt := range tests {
		if got := repositoryURL(tt.info); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestContacts(t *testing.T) {
	tests := []struct {
		info pypiInfo
		want []string
	}{
		{pypiInfo{AuthorEmail: "Kenneth Reitz <ME@kennethreitz.org>"}, []string{"me@kennethreitz.org"}},
		{pypiInfo{AuthorEmail: "a@x.org, B <b@x.org>", MaintainerEmail: "c@x.org"}, []string{"a@x.org", "b@x.org", "c@x.org"}},
		{pypiInfo{Author: "Jane", Maintainer: " "}, []string{"Jane"}},
		{pypiInfo{AuthorEmail: "not an email", Author: "Jane"}, []string{"Jane"}},
		{pypiInfo{}, nil},
	}
	for _, tt := range tests {
		got := contacts(tt.info)
		if len(got) != len(tt.want) {
			t.Errorf("contacts(%+v) = %v, want %v", tt.info, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("contacts(%+v) = %v, want %v", tt.info, got, tt.want)
			}
		}
	}
}

func TestPyPIDownloads(t *testing.T) {
	got := newTestPyPI(t).Downloads(context.Background(), []string{"requests", "nope-nope", "-bad"})
	if len(got) != 1 || got["requests"] != 355232693 {
		t.Errorf("got %v", got)
	}
}

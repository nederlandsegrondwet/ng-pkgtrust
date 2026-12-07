package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

func TestGitHubStatus(t *testing.T) {
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/repos/expressjs/express":
			_, _ = w.Write(fixture(t, "github/express.json"))
		case "/repos/old/archived":
			_, _ = w.Write([]byte(`{"archived": true}`))
		case "/repos/limit/hit":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	g := NewGitHub(newTestClient(t), "tok")
	g.BaseURL = srv.URL
	ctx := context.Background()
	tests := []struct {
		repo pkg.Repo
		want pkg.RepoStatus
	}{
		{pkg.Repo{Host: "github.com", Owner: "expressjs", Name: "express"}, pkg.RepoOK},
		{pkg.Repo{Host: "github.com", Owner: "old", Name: "archived"}, pkg.RepoArchived},
		{pkg.Repo{Host: "github.com", Owner: "gone", Name: "away"}, pkg.RepoNotFound},
		{pkg.Repo{Host: "gitlab.com", Owner: "a", Name: "b"}, pkg.RepoUnverified},
		{pkg.Repo{Host: "github.com", Owner: "limit", Name: "hit"}, pkg.RepoUnverified},
		{pkg.Repo{Host: "github.com", Owner: "expressjs", Name: "express"}, pkg.RepoUnverified},
	}
	for _, tt := range tests {
		if got := g.Status(ctx, tt.repo); got != tt.want {
			t.Errorf("Status(%+v) = %q, want %q", tt.repo, got, tt.want)
		}
	}
	if auth.Load() != "Bearer tok" {
		t.Errorf("Authorization = %v", auth.Load())
	}
}

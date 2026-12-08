package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// GitHubURL is the public GitHub REST API.
const GitHubURL = "https://api.github.com"

// GitHub verifies that repository links point at real repositories.
type GitHub struct {
	client  *Client
	token   string
	limited atomic.Bool
	seen    sync.Map // pkg.Repo -> pkg.RepoStatus, so a repo is checked once per run
	BaseURL string
}

// NewGitHub returns a GitHub client. The token is optional and raises the
// rate limit; it is only ever sent in the Authorization header.
func NewGitHub(c *Client, token string) *GitHub {
	return &GitHub{client: c, token: token, BaseURL: GitHubURL}
}

// Status reports whether repo exists and is maintained. Repositories on other
// hosts, and lookups that fail or hit the rate limit, are unverified.
func (g *GitHub) Status(ctx context.Context, repo pkg.Repo) pkg.RepoStatus {
	if repo.Host != "github.com" || g.limited.Load() {
		return pkg.RepoUnverified
	}
	if s, ok := g.seen.Load(repo); ok {
		return s.(pkg.RepoStatus)
	}
	s := g.status(ctx, repo)
	if s != pkg.RepoUnverified {
		g.seen.Store(repo, s)
	}
	return s
}

func (g *GitHub) status(ctx context.Context, repo pkg.Repo) pkg.RepoStatus {
	header := http.Header{
		"Accept":               {"application/vnd.github+json"},
		"X-Github-Api-Version": {"2022-11-28"},
	}
	if g.token != "" {
		header.Set("Authorization", "Bearer "+g.token)
	}
	var resp struct {
		Archived bool `json:"archived"`
		Disabled bool `json:"disabled"`
	}
	path := "/repos/" + url.PathEscape(repo.Owner) + "/" + url.PathEscape(repo.Name)
	err := g.client.DoJSON(ctx, Request{Method: http.MethodGet, URL: g.BaseURL + path, Header: header, Limit: DefaultLimit}, &resp)

	var status *StatusError
	switch {
	case err == nil && (resp.Archived || resp.Disabled):
		return pkg.RepoArchived
	case err == nil:
		return pkg.RepoOK
	case errors.Is(err, ErrNotFound):
		return pkg.RepoNotFound
	case errors.As(err, &status) && (status.Code == http.StatusForbidden || status.Code == http.StatusTooManyRequests):
		g.limited.Store(true)
	}
	return pkg.RepoUnverified
}

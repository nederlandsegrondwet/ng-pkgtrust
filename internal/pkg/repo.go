package pkg

import (
	"net/url"
	"strings"
)

// RepoStatus is the result of verifying a source repository link.
type RepoStatus string

// Repository states.
const (
	RepoUnchecked  RepoStatus = ""
	RepoMissing    RepoStatus = "missing"
	RepoInvalid    RepoStatus = "invalid"
	RepoOK         RepoStatus = "ok"
	RepoNotFound   RepoStatus = "not-found"
	RepoArchived   RepoStatus = "archived"
	RepoUnverified RepoStatus = "unverified"
)

// Repo is a parsed source repository location.
type Repo struct {
	Host  string
	Owner string
	Name  string
}

// URL returns the browsable https URL of the repository.
func (r Repo) URL() string {
	return "https://" + r.Host + "/" + r.Owner + "/" + r.Name
}

var forges = map[string]bool{
	"github.com":    true,
	"gitlab.com":    true,
	"bitbucket.org": true,
	"codeberg.org":  true,
}

var shorthandHosts = map[string]string{
	"github":    "github.com",
	"gitlab":    "gitlab.com",
	"bitbucket": "bitbucket.org",
}

// IsForge reports whether host is a well-known source code host.
func IsForge(host string) bool {
	return forges[strings.ToLower(host)]
}

// ParseRepo extracts host, owner and name from the many forms a repository
// link takes in package metadata, such as "git+https://github.com/a/b.git",
// "git@github.com:a/b.git", "github:a/b" or the npm shorthand "a/b".
func ParseRepo(raw string) (Repo, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Repo{}, false
	}
	if host, rest, ok := strings.Cut(s, ":"); ok && shorthandHosts[host] != "" && !strings.HasPrefix(rest, "//") {
		return repoFromPath(shorthandHosts[host], rest)
	}
	if !strings.Contains(s, ":") && strings.Count(s, "/") == 1 {
		return repoFromPath("github.com", s)
	}
	if strings.HasPrefix(s, "git@") {
		host, path, ok := strings.Cut(strings.TrimPrefix(s, "git@"), ":")
		if !ok {
			return Repo{}, false
		}
		return repoFromPath(host, path)
	}
	s = strings.TrimPrefix(s, "git+")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return Repo{}, false
	}
	switch u.Scheme {
	case "https", "http", "git", "ssh":
	default:
		return Repo{}, false
	}
	return repoFromPath(u.Hostname(), u.Path)
}

func repoFromPath(host, path string) (Repo, bool) {
	path = strings.Trim(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return Repo{}, false
	}
	name := strings.TrimSuffix(parts[1], ".git")
	if name == "" || strings.ContainsAny(parts[0]+name, "?#% ") {
		return Repo{}, false
	}
	return Repo{Host: strings.ToLower(host), Owner: parts[0], Name: name}, true
}

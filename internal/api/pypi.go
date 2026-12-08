package api

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// Default PyPI endpoints.
const (
	PyPIURL      = "https://pypi.org"
	PyPIStatsURL = "https://pypistats.org"
)

// sourceKeys are project_urls labels that usually point at source code.
var sourceKeys = []string{"source", "repository", "code", "github", "gitlab"}

// PyPI reads package metadata from the PyPI JSON API.
// See https://docs.pypi.org/api/json/.
type PyPI struct {
	client   *Client
	BaseURL  string
	StatsURL string
}

// NewPyPI returns a PyPI client using the public index.
func NewPyPI(c *Client) *PyPI {
	return &PyPI{client: c, BaseURL: PyPIURL, StatsURL: PyPIStatsURL}
}

type pypiProject struct {
	Info      pypiInfo              `json:"info"`
	Releases  map[string][]pypiFile `json:"releases"`
	URLs      []pypiFile            `json:"urls"`
	Ownership struct {
		Organization string `json:"organization"`
		Roles        []struct {
			Role string `json:"role"`
			User string `json:"user"`
		} `json:"roles"`
	} `json:"ownership"`
}

type pypiInfo struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Author          string            `json:"author"`
	AuthorEmail     string            `json:"author_email"`
	Maintainer      string            `json:"maintainer"`
	MaintainerEmail string            `json:"maintainer_email"`
	HomePage        string            `json:"home_page"`
	ProjectURLs     map[string]string `json:"project_urls"`
}

type pypiFile struct {
	PackageType string `json:"packagetype"`
	UploadTime  string `json:"upload_time_iso_8601"`
}

// Fetch loads metadata for name at version, or the latest version when empty.
func (p *PyPI) Fetch(ctx context.Context, name, version string) (*pkg.Package, error) {
	if err := pkg.ValidateName(pkg.PyPI, name); err != nil {
		return nil, err
	}
	if err := pkg.ValidateVersion(version); err != nil {
		return nil, err
	}
	project, err := p.project(ctx, name, "")
	if err != nil {
		return nil, err
	}
	if version == "" {
		version = project.Info.Version
	}
	files, ok := project.Releases[version]
	if !ok {
		return nil, fmt.Errorf("pypi package %q version %q %w", name, version, ErrNotFound)
	}
	releases := pypiReleases(project.Releases)
	info := project.Info
	var (
		prev    *pkg.VersionInfo
		infoErr error
		wg      sync.WaitGroup
	)
	wg.Go(func() { prev = p.previous(ctx, name, releases, version, project.Releases) })
	if version != project.Info.Version {
		v, err := p.project(ctx, name, version)
		if err == nil {
			info = v.Info
		}
		infoErr = err
	}
	wg.Wait()
	if infoErr != nil {
		return nil, infoErr
	}

	out := &pkg.Package{
		Ecosystem:    pkg.PyPI,
		Name:         name,
		Latest:       project.Info.Version,
		Releases:     releases,
		Owners:       project.owners(),
		Organization: project.Ownership.Organization,
		Current:      versionInfo(version, info, files),
		Repository:   cmp.Or(repositoryURL(info), repositoryURL(project.Info)),
		Downloads:    pkg.UnknownDownloads,
		Previous:     prev,
	}
	if len(releases) > 0 {
		out.Created = releases[0].Time
	}
	return out, nil
}

func (p *PyPI) project(ctx context.Context, name, version string) (*pypiProject, error) {
	u := p.BaseURL + "/pypi/" + url.PathEscape(name)
	if version != "" {
		u += "/" + url.PathEscape(version)
	}
	var doc pypiProject
	if err := p.client.GetJSON(ctx, u+"/json", PackumentSize, &doc); err != nil {
		return nil, registryError(pkg.PyPI, name, err)
	}
	return &doc, nil
}

func (p *PyPI) previous(ctx context.Context, name string, releases []pkg.Release, version string, all map[string][]pypiFile) *pkg.VersionInfo {
	prev := previousRelease(releases, version)
	if prev == "" || pkg.ValidateVersion(prev) != nil {
		return nil
	}
	doc, err := p.project(ctx, name, prev)
	if err != nil {
		return &pkg.VersionInfo{Version: prev, Published: firstUpload(all[prev])}
	}
	info := versionInfo(prev, doc.Info, all[prev])
	return &info
}

// Downloads returns last week's download counts from pypistats.org, which
// has no bulk endpoint. Names whose count is unavailable are left out.
func (p *PyPI) Downloads(ctx context.Context, names []string) map[string]int64 {
	var mu sync.Mutex
	out := make(map[string]int64, len(names))
	parallel(len(names), statsWorkers, func(i int) {
		if pkg.ValidateName(pkg.PyPI, names[i]) != nil {
			return
		}
		if n := p.weeklyDownloads(ctx, names[i]); n != pkg.UnknownDownloads {
			mu.Lock()
			out[names[i]] = n
			mu.Unlock()
		}
	})
	return out
}

func (p *PyPI) weeklyDownloads(ctx context.Context, name string) int64 {
	var resp struct {
		Data struct {
			LastWeek *int64 `json:"last_week"`
		} `json:"data"`
	}
	u := p.StatsURL + "/api/packages/" + url.PathEscape(pkg.Normalize(pkg.PyPI, name)) + "/recent"
	if err := p.client.GetJSON(ctx, u, DefaultLimit, &resp); err != nil || resp.Data.LastWeek == nil {
		return pkg.UnknownDownloads
	}
	return *resp.Data.LastWeek
}

func (d *pypiProject) owners() []string {
	var out []string
	for _, r := range d.Ownership.Roles {
		if r.User != "" {
			out = append(out, r.User)
		}
	}
	return out
}

func pypiReleases(all map[string][]pypiFile) []pkg.Release {
	out := make([]pkg.Release, 0, len(all))
	for v, files := range all {
		if t := firstUpload(files); !t.IsZero() {
			out = append(out, pkg.Release{Version: v, Time: t})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func firstUpload(files []pypiFile) time.Time {
	var first time.Time
	for _, f := range files {
		t, err := time.Parse(time.RFC3339Nano, f.UploadTime)
		if err == nil && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

func versionInfo(version string, info pypiInfo, files []pypiFile) pkg.VersionInfo {
	wheel := false
	for _, f := range files {
		wheel = wheel || f.PackageType == "bdist_wheel"
	}
	return pkg.VersionInfo{
		Version:     version,
		Published:   firstUpload(files),
		Maintainers: contacts(info),
		HasFiles:    len(files) > 0,
		SourceOnly:  len(files) > 0 && !wheel,
	}
}

// contacts returns the e-mail addresses listed as author and maintainer, or
// their names when no address is given.
func contacts(info pypiInfo) []string {
	var out []string
	for _, field := range []string{info.AuthorEmail, info.MaintainerEmail} {
		for part := range strings.SplitSeq(field, ",") {
			if addr := emailAddress(part); addr != "" {
				out = append(out, addr)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, name := range []string{info.Author, info.Maintainer} {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func emailAddress(s string) string {
	s = strings.TrimSpace(s)
	if start := strings.IndexByte(s, '<'); start >= 0 {
		if end := strings.IndexByte(s[start:], '>'); end > 0 {
			s = s[start+1 : start+end]
		}
	}
	if !strings.Contains(s, "@") {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// repositoryURL picks the link most likely to be the source repository.
func repositoryURL(info pypiInfo) string {
	keys := make([]string, 0, len(info.ProjectURLs))
	for k := range info.ProjectURLs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var onForge, labelled string
	for _, k := range keys {
		u := info.ProjectURLs[k]
		repo, ok := pkg.ParseRepo(u)
		isSource := hasSourceLabel(k)
		switch {
		case ok && pkg.IsForge(repo.Host) && isSource:
			return u
		case ok && pkg.IsForge(repo.Host) && onForge == "":
			onForge = u
		case isSource && labelled == "":
			labelled = u
		}
	}
	if onForge != "" {
		return onForge
	}
	if labelled != "" {
		return labelled
	}
	if repo, ok := pkg.ParseRepo(info.HomePage); ok && pkg.IsForge(repo.Host) {
		return info.HomePage
	}
	return ""
}

func hasSourceLabel(key string) bool {
	key = strings.ToLower(key)
	for _, s := range sourceKeys {
		if strings.Contains(key, s) {
			return true
		}
	}
	return false
}

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// Default npm endpoints.
const (
	NPMRegistryURL  = "https://registry.npmjs.org"
	NPMDownloadsURL = "https://api.npmjs.org"
)

var npmInstallHooks = []string{"preinstall", "install", "postinstall"}

// NPM reads package metadata from the npm registry.
type NPM struct {
	client       *Client
	RegistryURL  string
	DownloadsURL string
}

// NewNPM returns an npm client using the public registry.
func NewNPM(c *Client) *NPM {
	return &NPM{client: c, RegistryURL: NPMRegistryURL, DownloadsURL: NPMDownloadsURL}
}

// Fetch loads metadata for name at version, or the latest version when empty.
func (n *NPM) Fetch(ctx context.Context, name, version string) (*pkg.Package, error) {
	if err := pkg.ValidateName(pkg.NPM, name); err != nil {
		return nil, err
	}
	if err := pkg.ValidateVersion(version); err != nil {
		return nil, err
	}
	var doc packument
	if err := n.client.GetJSON(ctx, n.RegistryURL+"/"+url.PathEscape(name), PackumentSize, &doc); err != nil {
		return nil, registryError(pkg.NPM, name, err)
	}
	p, err := doc.toPackage(name, version)
	if err != nil {
		return nil, err
	}
	p.Downloads = n.weeklyDownloads(ctx, name)
	return p, nil
}

func (n *NPM) weeklyDownloads(ctx context.Context, name string) int64 {
	var resp struct {
		Downloads int64 `json:"downloads"`
	}
	if err := n.client.GetJSON(ctx, n.DownloadsURL+"/downloads/point/last-week/"+name, DefaultLimit, &resp); err != nil {
		return pkg.UnknownDownloads
	}
	return resp.Downloads
}

// packument is the subset of the npm registry document pkgtrust reads.
// See https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md.
type packument struct {
	Name        string                     `json:"name"`
	DistTags    map[string]string          `json:"dist-tags"`
	Versions    map[string]npmVersion      `json:"versions"`
	Time        map[string]json.RawMessage `json:"time"`
	Maintainers people                     `json:"maintainers"`
	Repository  repository                 `json:"repository"`
}

type npmVersion struct {
	Maintainers people     `json:"maintainers"`
	NPMUser     npmUser    `json:"_npmUser"`
	Scripts     scripts    `json:"scripts"`
	Repository  repository `json:"repository"`
}

func (d *packument) toPackage(name, version string) (*pkg.Package, error) {
	if len(d.Versions) == 0 {
		if _, ok := d.Time["unpublished"]; ok {
			return nil, fmt.Errorf("npm package %q was unpublished and %w", name, ErrNotFound)
		}
		return nil, fmt.Errorf("npm package %q has no versions and %w", name, ErrNotFound)
	}
	latest := d.DistTags["latest"]
	if version == "" {
		version = latest
	}
	cur, ok := d.Versions[version]
	if !ok {
		return nil, fmt.Errorf("npm package %q version %q %w", name, version, ErrNotFound)
	}

	times := d.publishTimes()
	releases := make([]pkg.Release, 0, len(d.Versions))
	for v, meta := range d.Versions {
		if t, ok := times[v]; ok {
			releases = append(releases, pkg.Release{Version: v, Time: t, Publisher: meta.NPMUser.Name})
		}
	}
	sort.Slice(releases, func(i, j int) bool { return releases[i].Time.Before(releases[j].Time) })

	p := &pkg.Package{
		Ecosystem:  pkg.NPM,
		Name:       name,
		Latest:     latest,
		Created:    times["created"],
		Releases:   releases,
		Owners:     d.Maintainers.names(),
		Current:    cur.info(version, times[version]),
		Repository: cur.Repository.url(),
	}
	if p.Repository == "" {
		p.Repository = d.Repository.url()
	}
	if prev := previousRelease(releases, version); prev != "" {
		info := d.Versions[prev].info(prev, times[prev])
		p.Previous = &info
	}
	return p, nil
}

func (d *packument) publishTimes() map[string]time.Time {
	out := make(map[string]time.Time, len(d.Time))
	for k, raw := range d.Time {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			out[k] = t
		}
	}
	return out
}

func (v npmVersion) info(version string, published time.Time) pkg.VersionInfo {
	info := pkg.VersionInfo{
		Version:          version,
		Published:        published,
		Maintainers:      v.Maintainers.names(),
		Publisher:        v.NPMUser.Name,
		TrustedPublisher: v.NPMUser.Trusted,
		HasFiles:         true,
	}
	for _, hook := range npmInstallHooks {
		if cmd, ok := v.Scripts[hook]; ok {
			if info.InstallScripts == nil {
				info.InstallScripts = map[string]string{}
			}
			info.InstallScripts[hook] = cmd
		}
	}
	return info
}

// previousRelease returns the version published just before version.
func previousRelease(sorted []pkg.Release, version string) string {
	for i, r := range sorted {
		if r.Version == version && i > 0 {
			return sorted[i-1].Version
		}
	}
	return ""
}

// people decodes a maintainer list leniently: entries may be objects with a
// name, plain "name <email>" strings, or junk that is skipped.
type people []string

func (p *people) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	_ = json.Unmarshal(data, &raw) // anything but a list leaves raw empty
	for _, item := range raw {
		var obj struct {
			Name string `json:"name"`
		}
		var s string
		switch {
		case json.Unmarshal(item, &obj) == nil && obj.Name != "":
			*p = append(*p, obj.Name)
		case json.Unmarshal(item, &s) == nil && s != "":
			*p = append(*p, personName(s))
		}
	}
	return nil
}

func (p people) names() []string { return []string(p) }

func personName(s string) string {
	if i := strings.IndexAny(s, "<("); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// npmUser is the account that published a version.
type npmUser struct {
	Name    string
	Trusted bool
}

func (u *npmUser) UnmarshalJSON(data []byte) error {
	var obj struct {
		Name             string          `json:"name"`
		TrustedPublisher json.RawMessage `json:"trustedPublisher"`
	}
	_ = json.Unmarshal(data, &obj) // anything but an object leaves obj empty
	u.Name = obj.Name
	u.Trusted = len(obj.TrustedPublisher) > 0 && string(obj.TrustedPublisher) != "null"
	return nil
}

// scripts keeps only string-valued entries of a scripts object.
type scripts map[string]string

func (s *scripts) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	_ = json.Unmarshal(data, &raw) // anything but an object leaves raw empty
	*s = make(scripts, len(raw))
	for k, v := range raw {
		if str, ok := v.(string); ok {
			(*s)[k] = str
		}
	}
	return nil
}

// repository accepts either a string or an object with a url field.
type repository string

func (r *repository) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		*r = repository(s)
		return nil
	}
	var obj struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(data, &obj) == nil {
		*r = repository(obj.URL)
	}
	return nil
}

func (r repository) url() string { return string(r) }

// IsNotFound reports whether err means the package or version does not exist.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}

func registryError(eco pkg.Ecosystem, name string, err error) error {
	if IsNotFound(err) {
		return fmt.Errorf("%s package %q %w", eco, name, ErrNotFound)
	}
	return fmt.Errorf("%s %s: %w", eco, name, err)
}

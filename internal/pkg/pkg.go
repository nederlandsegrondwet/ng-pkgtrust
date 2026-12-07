// Package pkg defines the ecosystem-neutral package model that every signal reads.
package pkg

import (
	"fmt"
	"strings"
	"time"
)

// Ecosystem identifies a package registry.
type Ecosystem string

// Supported ecosystems.
const (
	NPM  Ecosystem = "npm"
	PyPI Ecosystem = "pypi"
)

// ParseEcosystem converts user input such as "npm" or "PyPI" into an Ecosystem.
func ParseEcosystem(s string) (Ecosystem, error) {
	switch strings.ToLower(s) {
	case "npm":
		return NPM, nil
	case "pypi", "pip", "python":
		return PyPI, nil
	}
	return "", fmt.Errorf("unsupported ecosystem %q (use npm or pypi)", s)
}

// OSVName returns the ecosystem name used by OSV.dev.
func (e Ecosystem) OSVName() string {
	if e == PyPI {
		return "PyPI"
	}
	return string(e)
}

// Ref points at a package and optionally a specific version.
type Ref struct {
	Ecosystem Ecosystem
	Name      string
	Version   string
}

func (r Ref) String() string {
	if r.Version == "" {
		return r.Name
	}
	return r.Name + "@" + r.Version
}

// Dependency is a package reference found in a dependency file.
type Dependency struct {
	Ref
	File string
	Line int
}

// Release is one published version.
type Release struct {
	Version   string
	Time      time.Time
	Publisher string
}

// VersionInfo holds the metadata of a single version.
type VersionInfo struct {
	Version          string
	Published        time.Time
	Maintainers      []string
	Publisher        string
	TrustedPublisher bool
	InstallScripts   map[string]string
	HasFiles         bool
	SourceOnly       bool
}

// Package is everything pkgtrust knows about a package version.
type Package struct {
	Ecosystem Ecosystem
	Name      string
	Latest    string
	Created   time.Time
	Releases  []Release
	Owners    []string
	// Organization is the PyPI organization that owns the project, if any.
	Organization string
	Current      VersionInfo
	Previous     *VersionInfo
	Repository   string
	RepoStatus   RepoStatus
	Downloads    int64
	Vulns        []Vuln
	// VulnsUnavailable is set when the advisory database could not be queried.
	VulnsUnavailable bool
}

// UnknownDownloads marks a download count that could not be fetched.
const UnknownDownloads int64 = -1

// Ref returns the reference for the evaluated version.
func (p *Package) Ref() Ref {
	return Ref{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Current.Version}
}

// Severity levels for advisories, ordered from lowest to highest.
const (
	SeverityUnknown  = "UNKNOWN"
	SeverityLow      = "LOW"
	SeverityModerate = "MODERATE"
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"
)

// Vuln is a known advisory affecting a package version.
type Vuln struct {
	ID        string
	Summary   string
	Severity  string
	Malicious bool
}

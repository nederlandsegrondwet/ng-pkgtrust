package pkg

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	maxNameLen    = 214
	maxVersionLen = 128
)

var (
	npmName     = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*$`)
	pypiName    = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	versionText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_!-]*$`)
	pypiSeps    = regexp.MustCompile(`[-_.]+`)
)

// ValidateName reports whether name is a valid package name for the ecosystem.
func ValidateName(eco Ecosystem, name string) error {
	if name == "" || len(name) > maxNameLen {
		return fmt.Errorf("invalid %s package name %q: length must be 1-%d", eco, name, maxNameLen)
	}
	var ok bool
	switch eco {
	case NPM:
		ok = npmName.MatchString(name)
	case PyPI:
		ok = pypiName.MatchString(name)
	default:
		return fmt.Errorf("unsupported ecosystem %q", eco)
	}
	if !ok {
		return fmt.Errorf("invalid %s package name %q", eco, name)
	}
	return nil
}

// ValidateVersion reports whether v is safe to use as a version string.
func ValidateVersion(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > maxVersionLen || !versionText.MatchString(v) {
		return fmt.Errorf("invalid version %q", v)
	}
	return nil
}

// Normalize returns the canonical form of a name for comparisons.
func Normalize(eco Ecosystem, name string) string {
	name = strings.ToLower(name)
	if eco == PyPI {
		return pypiSeps.ReplaceAllString(name, "-")
	}
	return name
}

// ParseRef parses "name", "name@version" or "name==version" into a Ref.
func ParseRef(eco Ecosystem, s string) (Ref, error) {
	name, version := s, ""
	if i := strings.Index(s, "=="); i > 0 {
		name, version = s[:i], s[i+2:]
	} else if i := strings.LastIndex(s, "@"); i > 0 {
		name, version = s[:i], s[i+1:]
	}
	if err := ValidateName(eco, name); err != nil {
		return Ref{}, err
	}
	if err := ValidateVersion(version); err != nil {
		return Ref{}, err
	}
	return Ref{Ecosystem: eco, Name: name, Version: version}, nil
}

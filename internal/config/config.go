// Package config holds scoring weights, defaults and environment overrides.
package config

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

// Environment variables read by pkgtrust.
const (
	EnvWeights     = "PKGTRUST_WEIGHTS"
	EnvConcurrency = "PKGTRUST_CONCURRENCY"
	EnvCacheDir    = "PKGTRUST_CACHE_DIR"
	EnvCacheTTL    = "PKGTRUST_CACHE_TTL"
	EnvTimeout     = "PKGTRUST_TIMEOUT"
	EnvGitHubToken = "GITHUB_TOKEN" //nolint:gosec // variable name, not a credential
	EnvNoColor     = "NO_COLOR"
)

// Weights maps a signal name to its relative weight.
type Weights map[string]float64

// DefaultWeights sum to 100, so each weight is the most points a signal can cost.
func DefaultWeights() Weights {
	return Weights{
		signals.Vulnerabilities: 25,
		signals.Typosquat:       20,
		signals.Scripts:         15,
		signals.Maintainers:     12,
		signals.Age:             10,
		signals.Repository:      10,
		signals.Popularity:      8,
	}
}

// Thresholds split scores into risk ratings.
type Thresholds struct {
	Low    int // scores at or above Low are LOW risk
	Medium int // scores at or above Medium are MEDIUM risk
}

// Secret is a string that never prints its value.
type Secret string

func (Secret) String() string { return "[redacted]" }

// GoString hides the value from %#v as well.
func (Secret) GoString() string { return "[redacted]" }

// MarshalText hides the value from encoders.
func (Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// Value returns the secret itself, for use in request headers only.
func (s Secret) Value() string { return string(s) }

// Config is the complete runtime configuration.
type Config struct {
	Weights     Weights
	Thresholds  Thresholds
	Concurrency int
	Timeout     time.Duration
	Retries     int
	CacheDir    string
	CacheTTL    time.Duration
	NoCache     bool
	GitHubToken Secret
}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		Weights:     DefaultWeights(),
		Thresholds:  Thresholds{Low: 75, Medium: 50},
		Concurrency: 8,
		Timeout:     20 * time.Second,
		Retries:     3,
		CacheTTL:    24 * time.Hour,
	}
}

// LoadEnv applies environment overrides using getenv (usually os.Getenv).
func (c *Config) LoadEnv(getenv func(string) string) error {
	if v := getenv(EnvWeights); v != "" {
		if err := c.Weights.Set(v); err != nil {
			return fmt.Errorf("%s: %w", EnvWeights, err)
		}
	}
	if v := getenv(EnvConcurrency); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("%s: %w", EnvConcurrency, err)
		}
		c.Concurrency = n
	}
	if v := getenv(EnvCacheTTL); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%s: %w", EnvCacheTTL, err)
		}
		c.CacheTTL = d
	}
	if v := getenv(EnvTimeout); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%s: %w", EnvTimeout, err)
		}
		c.Timeout = d
	}
	if v := getenv(EnvCacheDir); v != "" {
		c.CacheDir = v
	}
	c.GitHubToken = Secret(strings.TrimSpace(getenv(EnvGitHubToken)))
	return c.Validate()
}

// Validate checks that values are within sensible bounds.
func (c *Config) Validate() error {
	if c.Concurrency < 1 || c.Concurrency > 64 {
		return fmt.Errorf("concurrency must be between 1 and 64, got %d", c.Concurrency)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", c.Timeout)
	}
	if c.CacheTTL < 0 {
		return fmt.Errorf("cache TTL must not be negative, got %s", c.CacheTTL)
	}
	if c.Thresholds.Medium > c.Thresholds.Low {
		return fmt.Errorf("medium threshold %d is above low threshold %d", c.Thresholds.Medium, c.Thresholds.Low)
	}
	if c.Weights.Total() <= 0 {
		return fmt.Errorf("at least one weight must be positive")
	}
	return nil
}

// Set parses overrides such as "typosquat=30,age=5" into w.
func (w Weights) Set(spec string) error {
	updated := maps.Clone(w)
	for part := range strings.SplitSeq(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if !ok {
			return fmt.Errorf("weight %q: expected name=value", part)
		}
		if _, known := w[name]; !known {
			return fmt.Errorf("unknown signal %q (known: %s)", name, strings.Join(signals.Names, ", "))
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || f < 0 || f > 1000 {
			return fmt.Errorf("weight %q: must be a number between 0 and 1000", part)
		}
		updated[name] = f
	}
	maps.Copy(w, updated)
	return nil
}

// Total returns the sum of all weights.
func (w Weights) Total() float64 {
	var sum float64
	for _, v := range w {
		sum += v
	}
	return sum
}

// String renders weights in the same form Set accepts, in display order.
func (w Weights) String() string {
	parts := make([]string, 0, len(w))
	for _, name := range signals.Names {
		parts = append(parts, name+"="+strconv.FormatFloat(w[name], 'f', -1, 64))
	}
	return strings.Join(parts, ",")
}

// Type implements pflag.Value.
func (w Weights) Type() string { return "weights" }

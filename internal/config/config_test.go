package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestDefaultWeightsSumTo100(t *testing.T) {
	if got := DefaultWeights().Total(); got != 100 {
		t.Fatalf("total = %v", got)
	}
}

func TestWeightsSet(t *testing.T) {
	tests := []struct {
		spec    string
		wantErr bool
		check   func(Weights) bool
	}{
		{"typosquat=30", false, func(w Weights) bool { return w["typosquat"] == 30 }},
		{" age = 5 , scripts=0 ", false, func(w Weights) bool { return w["age"] == 5 && w["scripts"] == 0 }},
		{"", false, func(w Weights) bool { return w.Total() == 100 }},
		{"bogus=1", true, nil},
		{"age", true, nil},
		{"age=-1", true, nil},
		{"age=abc", true, nil},
		{"age=5,bogus=1", true, nil},
	}
	for _, tt := range tests {
		w := DefaultWeights()
		err := w.Set(tt.spec)
		if (err != nil) != tt.wantErr {
			t.Fatalf("Set(%q) err = %v", tt.spec, err)
		}
		if tt.wantErr && w.Total() != 100 {
			t.Errorf("Set(%q) modified weights on error", tt.spec)
		}
		if tt.check != nil && !tt.check(w) {
			t.Errorf("Set(%q) = %v", tt.spec, w)
		}
	}
}

func TestLoadEnv(t *testing.T) {
	c := Default()
	err := c.LoadEnv(env(map[string]string{
		EnvWeights:     "age=1",
		EnvConcurrency: "4",
		EnvCacheTTL:    "1h",
		EnvTimeout:     "5s",
		EnvCacheDir:    "/tmp/x",
		EnvGitHubToken: " ghp_secret ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Weights["age"] != 1 || c.Concurrency != 4 || c.CacheTTL != time.Hour || c.Timeout != 5*time.Second || c.CacheDir != "/tmp/x" {
		t.Errorf("config = %+v", c)
	}
	if c.GitHubToken.Value() != "ghp_secret" {
		t.Errorf("token not loaded")
	}
}

func TestLoadEnvErrors(t *testing.T) {
	for _, vars := range []map[string]string{
		{EnvConcurrency: "zero"},
		{EnvConcurrency: "0"},
		{EnvConcurrency: "1000"},
		{EnvCacheTTL: "forever"},
		{EnvTimeout: "-1s"},
		{EnvWeights: "nope=1"},
		{EnvWeights: "age=0,maintainers=0,scripts=0,typosquat=0,repository=0,vulnerabilities=0,popularity=0"},
	} {
		c := Default()
		if err := c.LoadEnv(env(vars)); err == nil {
			t.Errorf("LoadEnv(%v): expected error", vars)
		}
	}
}

func TestSecretNeverPrints(t *testing.T) {
	c := Default()
	c.GitHubToken = "ghp_secret"
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%v", c.GitHubToken)} {
		if strings.Contains(s, "ghp_secret") {
			t.Fatalf("secret leaked: %s", s)
		}
	}
}

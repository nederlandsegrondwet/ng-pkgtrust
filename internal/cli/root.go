// Package cli implements the pkgtrust command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/nederlandsegrondwet/ng-pkgtrust/data"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/api"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/audit"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/cache"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/config"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/report"
	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/signals"
)

// RepoURL is the project home, sent in the User-Agent.
const RepoURL = "https://github.com/nederlandsegrondwet/ng-pkgtrust"

// Exit codes.
const (
	ExitOK             = 0
	ExitBelowThreshold = 1
	ExitError          = 2
)

var errBelowThreshold = errors.New("below threshold")

// Env is everything the CLI takes from the process.
type Env struct {
	Version string
	Stdout  io.Writer
	Stderr  io.Writer
	Getenv  func(string) string
	Now     func() time.Time
	// Registries overrides the real registries, for tests.
	Registries map[pkg.Ecosystem]audit.Registry
	// Advisories overrides the real advisory database, for tests.
	Advisories audit.Advisories
	// Repos overrides repository verification, for tests.
	Repos audit.Repos
}

type options struct {
	cfg       config.Config
	format    string
	failUnder int
}

// Execute runs the CLI with args and returns the process exit code.
func Execute(ctx context.Context, env Env, args []string) int {
	cfg := config.Default()
	if err := cfg.LoadEnv(env.Getenv); err != nil {
		fmt.Fprintln(env.Stderr, "pkgtrust: "+report.Clean(err.Error()))
		return ExitError
	}
	opts := &options{cfg: cfg, format: string(report.FormatTable)}
	root := newRootCmd(env, opts)
	root.SetArgs(args)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)

	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, errBelowThreshold):
		return ExitBelowThreshold
	default:
		fmt.Fprintln(env.Stderr, "pkgtrust: "+report.Clean(err.Error()))
		return ExitError
	}
}

func newRootCmd(env Env, o *options) *cobra.Command {
	root := &cobra.Command{
		Use:           "pkgtrust",
		Short:         "Check how trustworthy a package is before you install it",
		Long:          "pkgtrust scores npm and PyPI packages on supply-chain risk signals that CVE scanners miss:\ntyposquatting, maintainer changes, install scripts, brand-new packages and missing source repos.",
		Version:       env.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			if _, err := report.ParseFormat(o.format); err != nil {
				return err
			}
			if o.failUnder < 0 || o.failUnder > 100 {
				return fmt.Errorf("--fail-under must be between 0 and 100, got %d", o.failUnder)
			}
			return o.cfg.Validate()
		},
	}
	f := root.PersistentFlags()
	f.StringVarP(&o.format, "format", "f", o.format, "output format: table, json or sarif")
	f.IntVar(&o.failUnder, "fail-under", 0, "exit with code 1 if any package scores below this (0-100)")
	f.BoolVar(&o.cfg.NoCache, "no-cache", false, "do not read or write the response cache")
	f.IntVar(&o.cfg.Concurrency, "concurrency", o.cfg.Concurrency, "number of packages fetched in parallel")
	f.DurationVar(&o.cfg.Timeout, "timeout", o.cfg.Timeout, "timeout for each HTTP request")
	f.DurationVar(&o.cfg.CacheTTL, "cache-ttl", o.cfg.CacheTTL, "how long cached responses stay valid")
	f.Var(o.cfg.Weights, "weights", "override signal weights, e.g. typosquat=30,age=5")

	root.AddCommand(newCheckCmd(env, o), newScanCmd(env, o))
	return root
}

// run audits deps, prints the report and maps the outcome to an error.
func (o *options) run(ctx context.Context, env Env, deps []pkg.Dependency) error {
	a, err := o.auditor(env)
	if err != nil {
		return err
	}
	results := a.Run(ctx, deps)
	format, _ := report.ParseFormat(o.format)
	opts := report.Options{Version: env.Version, Color: report.ColorEnabled(env.Stdout, env.Getenv)}
	if err := report.Write(env.Stdout, format, results, opts); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return o.outcome(env, results)
}

func (o *options) outcome(env Env, results []audit.Result) error {
	failed, lowest := 0, 100
	for _, r := range results {
		if r.Err != nil {
			failed++
			continue
		}
		lowest = min(lowest, r.Assessment.Score)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d packages could not be checked", failed, len(results))
	}
	if lowest < o.failUnder {
		fmt.Fprintf(env.Stderr, "pkgtrust: lowest score %d is below --fail-under %d\n", lowest, o.failUnder)
		return errBelowThreshold
	}
	return nil
}

func (o *options) auditor(env Env) (*audit.Auditor, error) {
	popular, err := signals.ParsePopular(data.Popular)
	if err != nil {
		return nil, err
	}
	a := &audit.Auditor{
		Registries: env.Registries,
		Advisories: env.Advisories,
		Repos:      env.Repos,
		Evaluator:  signals.Evaluator{Now: env.Now(), Popular: popular},
		Weights:    o.cfg.Weights,
		Thresholds: o.cfg.Thresholds,
		Workers:    o.cfg.Concurrency,
	}
	if a.Registries != nil {
		return a, nil
	}

	client, err := o.client(env.Version)
	if err != nil {
		return nil, err
	}
	a.Registries = map[pkg.Ecosystem]audit.Registry{
		pkg.NPM:  api.NewNPM(client),
		pkg.PyPI: api.NewPyPI(client),
	}
	a.Advisories = api.NewOSV(client)
	a.Repos = api.NewGitHub(client, o.cfg.GitHubToken.Value())
	return a, nil
}

func (o *options) client(version string) (*api.Client, error) {
	opts := api.Options{
		UserAgent: fmt.Sprintf("pkgtrust/%s (+%s)", version, RepoURL),
		Timeout:   o.cfg.Timeout,
		Retries:   o.cfg.Retries,
	}
	if !o.cfg.NoCache && o.cfg.CacheTTL > 0 {
		dir := o.cfg.CacheDir
		if dir == "" {
			d, err := cache.DefaultDir()
			if err != nil {
				return nil, err
			}
			dir = d
		}
		c, err := cache.New(dir, o.cfg.CacheTTL)
		if err != nil {
			return nil, err
		}
		opts.Cache = c
	}
	return api.NewClient(opts), nil
}

<div align="center">

<img src="docs/assets/logo.png" alt="pkgtrust logo" width="120">

# pkgtrust

**Check how trustworthy a package is before you install it.**

[![CI](https://img.shields.io/github/actions/workflow/status/nederlandsegrondwet/ng-pkgtrust/ci.yml?branch=master&label=CI)](https://github.com/nederlandsegrondwet/ng-pkgtrust/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/nederlandsegrondwet/ng-pkgtrust)](go.mod)
[![Release](https://img.shields.io/github/v/release/nederlandsegrondwet/ng-pkgtrust)](https://github.com/nederlandsegrondwet/ng-pkgtrust/releases/latest)
[![License](https://img.shields.io/github/license/nederlandsegrondwet/ng-pkgtrust)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/nederlandsegrondwet/ng-pkgtrust)](https://goreportcard.com/report/github.com/nederlandsegrondwet/ng-pkgtrust)

[![Stack](https://skillicons.dev/icons?i=go,githubactions,linux,apple,windows)](https://skillicons.dev)

<img src="docs/assets/demo.gif" alt="pkgtrust demo" width="760">

</div>

## Table of contents

- [Why pkgtrust](#why-pkgtrust)
- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [How scoring works](#how-scoring-works)
- [Use in CI](#use-in-ci)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing) · [Security](#security) · [License](#license)

## Why pkgtrust

Supply-chain attacks rarely start with a known CVE. They start with a
typosquatted name, a hijacked maintainer account or a `postinstall` script
in a package published yesterday. CVE scanners only report what has already
been disclosed, so pkgtrust looks at the warning signs that come *before*
an advisory exists.

## Features

- Scores **npm** and **PyPI** packages from 0 to 100, rated LOW, MEDIUM or HIGH risk
- Seven signals: typosquatting, maintainer changes, install scripts, package age, source repo, downloads and known vulnerabilities (including malware from OSV.dev)
- Scans `package-lock.json`, `package.json` and `requirements*.txt`
- Table, JSON and SARIF output for GitHub code scanning
- `--fail-under` to block risky dependencies in CI
- Reads metadata only: never downloads, installs or runs the package
- Single static binary, on-disk cache, bounded concurrency, retries with backoff

## Installation

**Go**

```sh
go install github.com/nederlandsegrondwet/ng-pkgtrust/cmd/pkgtrust@latest
```

**Release binaries**

Download an archive for Linux, macOS or Windows from the
[releases page](https://github.com/nederlandsegrondwet/ng-pkgtrust/releases/latest) and put
`pkgtrust` on your `PATH`.

**Homebrew** (coming soon)

```sh
brew install nederlandsegrondwet/tap/pkgtrust
```

## Quick start

```sh
pkgtrust check npm express
pkgtrust check pypi requests==2.31.0
pkgtrust scan .
pkgtrust scan ./requirements.txt --format json
pkgtrust scan . --fail-under 60
```

A typosquat of `express`:

```text
$ pkgtrust check npm expresss
expresss 0.0.0 (npm)
Score 40/100  HIGH RISK

╭─────────────────┬────────┬────────────────────────────────────────────╮
│ SIGNAL          │ IMPACT │ FINDING                                    │
├─────────────────┼────────┼────────────────────────────────────────────┤
│ vulnerabilities │      0 │ no known advisories                        │
│ typosquat       │    -18 │ 1 typo away from popular package "express" │
│ scripts         │      0 │ no install scripts                         │
│ maintainers     │   -3.6 │ single maintainer (davidribyrne)           │
│ age             │      0 │ published 10 years ago                     │
│ repository      │    -10 │ no source repository linked                │
│ popularity      │     -8 │ only 812 downloads last week               │
╰─────────────────┴────────┴────────────────────────────────────────────╯
```

A name that does not exist still gets a hint:

```text
$ pkgtrust check pypi reqeusts
reqeusts error: pypi package "reqeusts" does not exist
  did you mean "requests"?
```

Scanning a project:

```text
$ pkgtrust scan .
╭──────────┬─────────┬───────┬────────┬────────────────────────────────────────────────────────────────────────╮
│ PACKAGE  │ VERSION │ SCORE │ RISK   │ TOP FINDINGS                                                           │
├──────────┼─────────┼───────┼────────┼────────────────────────────────────────────────────────────────────────┤
│ expresss │ 0.0.0   │    40 │ HIGH   │ 1 typo away from popular package "express"; no source repository link… │
│ esbuild  │ 0.20.0  │    69 │ MEDIUM │ runs postinstall: node install.js; 1 advisory, highest MODERATE: GHSA… │
│ lodash   │ 4.17.15 │    71 │ MEDIUM │ 5 advisories, highest HIGH: GHSA-29mw-wpgm-hmr9, GHSA-35jh-r3h4-6jhm,… │
│ requests │ 2.31.0  │    83 │ LOW    │ 6 advisories, highest MODERATE: GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-v… │
│ express  │ 5.3.0   │   100 │ LOW    │ –                                                                      │
│ flask    │ 3.1.3   │   100 │ LOW    │ –                                                                      │
╰──────────┴─────────┴───────┴────────┴────────────────────────────────────────────────────────────────────────╯
6 packages: 3 low, 2 medium, 1 high risk
```

## How scoring works

Each signal returns a severity from 0 to 1. The score is
`100 − weighted sum of severities`, adjusted by a few combination rules.

| Signal | Weight | Flags |
|---|---:|---|
| vulnerabilities | 25 | OSV.dev advisories; known malware scores 0 |
| typosquat | 20 | 1–2 typos from a popular package |
| scripts | 15 | npm install hooks, PyPI releases without wheels |
| maintainers | 12 | single maintainer, maintainers replaced, first-time publisher |
| age | 10 | brand-new package, release after a year of silence |
| repository | 10 | missing, invalid, deleted or archived repo |
| popularity | 8 | very few weekly downloads |

| Score | Rating |
|---|---|
| 75–100 | LOW |
| 50–74 | MEDIUM |
| 0–49 | HIGH |

A look-alike name with few downloads is capped at 40, and a HIGH or
CRITICAL advisory keeps a package out of LOW. See
[docs/scoring.md](docs/scoring.md) and [docs/signals.md](docs/signals.md)
for every threshold.

## Use in CI

```yaml
name: Dependency trust

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  pkgtrust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: stable
      - run: go install github.com/nederlandsegrondwet/ng-pkgtrust/cmd/pkgtrust@latest
      - name: Scan dependencies
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: pkgtrust scan . --format sarif --fail-under 50 > pkgtrust.sarif
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: pkgtrust.sarif
```

Exit codes: `0` ok, `1` a package scored below `--fail-under`, `2` error
(including packages that could not be found).

## Configuration

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--format`, `-f` | | `table` | `table`, `json` or `sarif` |
| `--fail-under` | | `0` | exit 1 if any score is below this |
| `--weights` | `PKGTRUST_WEIGHTS` | see above | e.g. `typosquat=30,age=5`; `0` disables a signal |
| `--concurrency` | `PKGTRUST_CONCURRENCY` | `8` | packages fetched in parallel (1–64) |
| `--timeout` | `PKGTRUST_TIMEOUT` | `20s` | per HTTP request |
| `--cache-ttl` | `PKGTRUST_CACHE_TTL` | `24h` | how long responses are cached |
| `--no-cache` | | `false` | skip the cache |
| | `PKGTRUST_CACHE_DIR` | see below | cache location |
| | `GITHUB_TOKEN` | | raises the GitHub API rate limit for repo checks |
| | `NO_COLOR` | | disables colour |

Flags override environment variables. `GITHUB_TOKEN` is only sent to
`api.github.com` and is never printed, logged or cached.

**Cache location:** `~/.cache/pkgtrust` on Linux,
`~/Library/Caches/pkgtrust` on macOS, `%LocalAppData%\pkgtrust` on Windows.

## Project structure

```text
cmd/pkgtrust/      entry point
internal/api/      HTTP client, npm, PyPI, OSV and GitHub clients
internal/audit/    worker pool that fetches, evaluates and scores packages
internal/cache/    on-disk response cache with TTL
internal/cli/      check and scan commands, flags, exit codes
internal/config/   weights, defaults and environment variables
internal/parser/   package.json, package-lock.json and requirements.txt
internal/pkg/      shared package model and name validation
internal/report/   table, JSON and SARIF output
internal/score/    combines signals into a score and rating
internal/signals/  one file per risk signal
data/              popular package list for the typosquat check
testdata/          recorded API responses used by tests
docs/              signal and scoring reference
```

## Limitations

- pkgtrust uses **heuristics, not a guarantee**. A high score does not prove a package is safe, and a low score does not prove it is malicious.
- False positives happen: native modules legitimately use install scripts, small libraries often have one maintainer, and some real packages have names close to popular ones.
- Only GitHub repository links are verified over the network.
- Version ranges in `package.json` and unpinned requirements are checked against the latest release. Use a lockfile or pinned versions for exact results.
- PyPI has no per-release maintainer data, so maintainer changes are inferred from the author and maintainer metadata.

## Roadmap

- [ ] More ecosystems: crates.io, Go modules, RubyGems
- [ ] `pyproject.toml`, `poetry.lock`, `yarn.lock` and `pnpm-lock.yaml`
- [ ] deps.dev and OpenSSF Scorecard signals
- [ ] npm provenance and PyPI attestation checks
- [ ] Config file and per-package allowlist
- [ ] Homebrew tap and a ready-made GitHub Action
- [ ] Automatic refresh of the popular package list

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=nederlandsegrondwet/ng-pkgtrust&type=Date)](https://star-history.com/#nederlandsegrondwet/ng-pkgtrust&Date)

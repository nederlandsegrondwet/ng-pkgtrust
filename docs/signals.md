# Risk signals

Each signal looks at one kind of supply-chain risk and returns a **severity**
from 0 (no concern) to 1 (strongest concern), plus a one-line reason. A
signal that lacks the data to decide is **skipped** and costs nothing.
[Scoring](scoring.md) turns severities into the final score.

pkgtrust only reads registry metadata. It never downloads, installs or runs
the package being checked.

| Signal | Data source |
|---|---|
| [vulnerabilities](#vulnerabilities) | OSV.dev `querybatch` and `vulns/{id}` |
| [typosquat](#typosquat) | embedded `data/popular.txt` |
| [scripts](#scripts) | npm `versions[v].scripts`, PyPI release files |
| [maintainers](#maintainers) | npm `maintainers` and `_npmUser`, PyPI `ownership` and author fields |
| [age](#age) | npm `time`, PyPI upload times |
| [repository](#repository) | npm `repository`, PyPI `project_urls`, GitHub REST API |
| [popularity](#popularity) | api.npmjs.org downloads, pypistats.org |

---

## vulnerabilities

Known advisories for the exact version, from [OSV.dev](https://osv.dev).

| Finding | Severity |
|---|---|
| Malicious package (`MAL-` advisory or CWE-506) | 1.0, **critical**: the score is forced to 0 |
| Highest advisory CRITICAL | 1.0 |
| Highest advisory HIGH | 0.8 |
| Highest advisory MODERATE, or no severity given | 0.5 |
| Highest advisory LOW | 0.2 |
| Each additional advisory | +0.05, at most +0.2 |

A HIGH or CRITICAL advisory also keeps the package out of the LOW rating.

## typosquat

Compares the normalised name (lower case; PyPI also folds `-`, `_` and `.`)
with about 1,000 popular npm and PyPI packages using the optimal string
alignment form of Damerau-Levenshtein distance, so a swapped pair of letters
counts as a single typo.

| Finding | Severity |
|---|---|
| Same as a popular name except for separators (`react_dom`) | 0.9 |
| 1 typo away, name at least 4 characters (`expresss`, `reqeusts`) | 0.9 |
| 2 typos away, name at least 9 characters | 0.6 |
| Popular name plus a common affix (`express-js`, `node-lodash`, `requests-python`) | 0.6 |

Short names are only compared at distance 1 because they collide by chance,
and affix matches need a popular name of at least 4 characters.
Packages that are popular themselves are not flagged; see the combination
rules in [scoring](scoring.md#combination-rules).

When a package does not exist at all, pkgtrust still runs this check and
suggests the name you probably meant.

## scripts

Code that runs automatically when the package is installed.

| Finding | Severity |
|---|---|
| npm `preinstall`, `install` or `postinstall` script | 1.0 |
| PyPI release with only a source distribution (no wheel), so the build backend runs on install | 0.5 |

Many legitimate packages, such as native modules, use install scripts. The
finding shows the exact command so you can judge it.

## maintainers

| Finding | Severity |
|---|---|
| All maintainers of the previous release are gone | 1.0 |
| Release published by an account that never published an earlier version (needs 3+ earlier releases; skipped for trusted publishing) | 0.7 |
| A new maintainer appeared since the previous release | 0.5 |
| Only one maintainer | 0.3 |
| No maintainers listed (npm) | 0.3 |

PyPI does not publish per-release maintainers, so pkgtrust uses the project's
owners for the count and compares the author and maintainer e-mail fields
between releases to detect changes. Projects owned by a PyPI organization
are not flagged as single-maintainer.

## age

| Finding | Severity |
|---|---|
| First published less than 7 days ago | 1.0 |
| Less than 30 days ago | 0.7 |
| Less than 90 days ago | 0.3 |
| Released in the last 90 days after more than a year without releases | 0.6 |

## repository

| Finding | Severity |
|---|---|
| No repository link | 1.0 |
| GitHub repository returns 404 (deleted, renamed away or private) | 1.0 |
| Link is not a usable URL | 0.8 |
| GitHub repository is archived | 0.3 |

Only GitHub links are verified over the network, and only through the
GitHub API. Links to other hosts are reported as "not verified" and cost
nothing. Unauthenticated GitHub requests are limited to 60 per hour; set
`GITHUB_TOKEN` to raise the limit. When the limit is hit, the remaining
repositories are left unverified.

## popularity

Weekly downloads from api.npmjs.org (npm) or pypistats.org (PyPI). npm
counts are fetched in bulk, up to 128 packages per request, while metadata
is still loading.

| Weekly downloads | Severity |
|---|---|
| Fewer than 100 | 1.0 |
| Fewer than 1,000 | 0.6 |
| Fewer than 10,000 | 0.2 |

Low downloads alone are common for niche packages, so this signal has the
lowest weight. It matters most next to a look-alike name.

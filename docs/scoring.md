# Scoring

Every package gets a **trust score from 0 to 100**. Higher is safer.

## Formula

```
score = 100 − 100 × Σ(weightᵢ × severityᵢ) / Σ(weightᵢ)
```

Severities come from the [signals](signals.md). With the default weights,
which add up to 100, each weight is simply the most points that signal can
cost.

| Signal | Default weight |
|---|---:|
| vulnerabilities | 25 |
| typosquat | 20 |
| scripts | 15 |
| maintainers | 12 |
| age | 10 |
| repository | 10 |
| popularity | 8 |

Weights are relative, so they do not need to add up to 100. A weight of 0
disables a signal entirely, including the rules below that involve it.

## Combination rules

Some signals mean much more together than apart.

1. **Look-alike name with few downloads.** When the typosquat signal fires,
   the popularity severity is doubled (up to 1.0).
2. **Likely typosquat cap.** A typosquat severity of 0.9 or more combined
   with a popularity severity of 0.6 or more caps the score at **40**.
3. **Popular look-alikes.** When a package that resembles a popular name is
   itself widely used (10,000+ weekly downloads), its typosquat severity is
   multiplied by 0.25. Plenty of real packages have similar names.

## Overrides

- **Malware.** A known malicious package (an OSV `MAL-` advisory or
  CWE-506) always scores **0**.
- **Serious vulnerabilities.** A HIGH or CRITICAL advisory caps the score
  just below the LOW threshold, so the package is rated MEDIUM at best.

## Ratings

| Score | Rating |
|---|---|
| 75 – 100 | LOW risk |
| 50 – 74 | MEDIUM risk |
| 0 – 49 | HIGH risk |

## Examples

| Package | What fired | Score |
|---|---|---|
| `express` | nothing | 100 LOW |
| `esbuild` | postinstall script (−15), single maintainer (−3.6) | 81 LOW |
| `lodash@4.17.15` | 5 advisories, highest HIGH | 71 MEDIUM (capped) |
| `expresss` | 1 typo from `express`, 812 downloads, no repo | 40 HIGH (capped) |
| `lodahs` | known malware | 0 HIGH |

## Changing the weights

```sh
pkgtrust check npm left-pad --weights typosquat=30,popularity=0
PKGTRUST_WEIGHTS="scripts=5" pkgtrust scan .
```

The flag takes precedence over the environment variable.

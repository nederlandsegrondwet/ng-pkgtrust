# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through GitHub:
[Security → Report a vulnerability](https://github.com/nederlandsegrondwet/ng-pkgtrust/security/advisories/new).

Include what you found, how to reproduce it and the version you used
(`pkgtrust --version`). You can expect a first reply within 7 days. Once a
fix is released, the advisory will be published and you will be credited
unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

pkgtrust handles untrusted data from package registries. These are
especially relevant:

- Terminal escape sequences or control characters from registry data
  reaching your terminal
- Reading files outside the scanned directory, for example through `-r`
  includes or symlinks
- Leaking `GITHUB_TOKEN` through output, logs or the cache
- Crashes or excessive memory use caused by malformed or oversized responses

A package that pkgtrust scores incorrectly is a false positive or false
negative, not a vulnerability. Please open a normal issue for those.

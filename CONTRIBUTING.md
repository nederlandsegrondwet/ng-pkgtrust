# Contributing

Thanks for helping make package installs safer.

## Getting started

You need Go (see `go.mod` for the version) and
[golangci-lint](https://golangci-lint.run) v2.

```sh
git clone https://github.com/nederlandsegrondwet/ng-pkgtrust
cd ng-pkgtrust
make all        # lint, test and build
./bin/pkgtrust check npm express
```

## Before you open a pull request

- `make lint` and `make test` pass.
- New behaviour has table-driven tests next to the code (`foo_test.go`
  beside `foo.go`).
- Tests never touch the network. Use `httptest` with a recorded response in
  `testdata/`, trimmed to the fields that matter.
- Only use API fields that are documented or that you have seen in a real
  response. Record that response as a fixture.

## Adding a signal

1. Add the signal in `internal/signals/<name>.go`, returning a `Result` with
   a severity from 0 to 1 and a short reason.
2. Register its name in `signals.Names`, `signals.Descriptions` and
   `Evaluator.Evaluate`.
3. Give it a default weight in `internal/config/config.go`.
4. Document it in `docs/signals.md` and update the table in `README.md`.

## Updating the popular package list

`data/popular.txt` holds the names typosquats imitate, most popular first.
Add new names only if they really are widely used, and note the source in
the pull request.

## Style

- Standard library first. Ask in an issue before adding a dependency.
- Wrap errors with context: `fmt.Errorf("fetch %s: %w", name, err)`.
- Keep comments short. Exported identifiers get a doc comment.

## Commit messages

Use the imperative mood ("Add PyPI organization check"). Prefixes like
`fix:` or `docs:` are welcome but not required.

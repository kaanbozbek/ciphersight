# Contributing

Thanks for helping. CipherSight is Apache-2.0; by contributing you agree your contribution is licensed under it
(inbound = outbound, DCO sign-off welcome: `git commit -s`).

## Before you start

* Open an issue for larger changes (new analyzers, schema or API changes) so we can agree on the design.
* Use **synthetic** test data only: no real organisation names, hostnames, keys, tokens or proprietary code.
* Never add network calls, telemetry, or anything that executes scanned repository content.

## Workflow

```bash
make lint test        # must pass
make rules-test       # every rule's inline positive/negative tests
make e2e              # if you touched the UI or API
```

* **Rules**: follow [docs/rule-authoring.md](docs/rule-authoring.md); every rule needs positive and negative
  tests; bump the rule-pack version in `rules/rulepack.yaml`; update [docs/coverage.md](docs/coverage.md).
* **Severity / PQC changes** go through `internal/catalog` with a test and a reference in `rules/references.yaml`
  (record the reference status: final / draft / guidance).
* **API changes** update `internal/api/openapi.yaml` (a test checks route parity) and `web/src/api/types.ts`.
* **UI changes**: check light/dark themes, keyboard navigation and 1440/768/390 px widths; no buttons that do nothing.
* **Golden files**: `go test ./internal/report -update`, then review the diff.
* Add a line to `CHANGELOG.md` under *Unreleased*.

## Code style

`gofmt`/`go vet` for Go, ESLint + TypeScript strict for the UI, small packages with explicit interfaces, errors
wrapped with context, logs on stderr only. GitHub Actions in workflows should be pinned to commit SHAs before a
public release (Dependabot keeps them current).

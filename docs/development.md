# Development

Requirements: Go 1.26+ (go.mod pins toolchain go1.27.4, fetched automatically), Node 20.19+ (22 or 24 recommended), `git`. Optional: Docker, Python Playwright for screenshots.

```bash
make dev        # API with demo data on :8080 + Vite dev server on :5173 (proxying /api)
make test       # go test ./... (unit, integration on temp git repos, rule self-tests, schema validation) + web typecheck
make lint       # gofmt, go vet, eslint, tsc
make build      # web/dist + static binary bin/ciphersight with the UI embedded
make e2e        # Playwright against a fresh demo server (needs `npx playwright install chromium` once)
make demo       # build and serve the synthetic demo on 127.0.0.1:8080
make bench      # measured scan time/memory (docs/benchmarks.md)
```

Layout: see PLAN.md §3. Key test files:

| Test | Covers |
|---|---|
| `internal/engine/rulepack_test.go` | every rule's inline positive/negative tests |
| `internal/app/app_test.go` | fixture acceptance, history lifecycle (introduced/removed/reintroduced/observed, renames), diff gate, no-code-execution canaries, private-key leakage, symlink/oversize/archive/ref injection |
| `internal/app/coverage_test.go` | elliptic-curve/national/pairing coverage matrix |
| `internal/report/report_test.go` | JSON/SARIF/CBOM golden files and schema validation, HTML escaping (`go test ./internal/report -update` refreshes goldens) |
| `internal/api/api_test.go` | API lifecycle, cancellation, workspace guards, security middleware, token auth, rate limit, OpenAPI parity |
| `web/e2e/flow.spec.ts` | add repo → scan → dashboard → finding drawer → timeline → HTML/JSON export; security headers |

Screenshots: start `ciphersight serve --demo --addr 127.0.0.1:8099 …` and run
`scripts/screenshots.py http://127.0.0.1:8099 docs/screenshots` (fails on console errors or horizontal overflow
at 1440/768/390 px).

i18n: UI strings go through `web/src/i18n/index.ts` (English catalogue; add a locale by adding a catalogue).
Reports and API messages are English.

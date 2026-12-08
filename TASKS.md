# CipherSight — Task Tracker

Legend: `[x]` done & verified (tests run) · `[~]` partial (see note) · `[ ]` not started

Last verification (2026-12-06): `make lint` ✓ · `go test -count=1 ./...` 13/13 packages ✓ ·
`go test -race` (api, store, scanner) ✓ · `ciphersight rules test` 182/182 ✓ · Playwright E2E 2/2 ✓ ·
screenshots 1440/768/390 light+dark: no console errors, no overflow ✓.

## M0 — Skeleton
- [x] Repository layout, Go module, PLAN.md, TASKS.md
- [x] ADRs 0001–0009 (`docs/adr/`)

## M1 — Detection engine
- [x] Domain models (three independent risk axes, lifecycle, coverage)
- [x] Algorithm catalog + normalisation (curves, OIDs, JOSE, PKCS#11, SSH, KMS, libsodium, BouncyCastle, CryptoKit, legacy PQC names)
- [x] Rule schema, loader, validation, mandatory inline positive/negative tests
- [x] Analyzers: Go AST, lexical (all languages in docs/coverage.md), structural YAML, X.509/PEM/DER with ASN.1 fallback, SSH config/keys, OpenPGP keys
- [x] Redaction (creation + egress; literal masking for key/IV rules on the whole line)
- [x] Risk context engine (scope, usage, MAC presence, confidence caps)
- [x] Scanner sources: filesystem walker, git snapshot; limits; coverage of unsupported items
- [x] CLI `scan` JSON/text

## M2 — Git intelligence, policy, reports
- [x] Safe git runner, first-parent history walk, blob cache, rename tracking
- [x] Lifecycle: new/existing/resolved/reintroduced/suppressed
- [x] base/head diff + policy regressions (new findings only)
- [x] Policy engine + exceptions with expiry (file + audited UI exceptions)
- [x] Migration intelligence (classical / PQC tracks, prerequisites, tests, impact = unknown)
- [x] JSON + self-contained HTML report
- [x] CLI: `scan --history`, `diff`, exit codes 0/1/2

## M3 — Persistence & API
- [x] SQLite store + migrations
- [x] Job queue, cancellation, timeouts, retention
- [x] REST API + error schema + pagination + filters
- [x] Security middleware (host/origin, body limits, rate limit, token auth, bind guard)
- [x] OpenAPI contract (route parity test)

## M4 — Web UI
- [x] Shell: sticky sidebar / mobile drawer, breadcrumb, global repo selector, theme (light/dark/system)
- [x] Overview, Repositories (+ new scan), Findings (+ drawer + exception), Inventory
- [x] Git Timeline, Migration Planner, Policies, Reports, Settings

## M5 — Delivery
- [x] Demo generator + `make demo`
- [~] Dockerfile, docker-compose.yml, .env.example — written and YAML-validated; **image not built here (no Docker daemon in the build environment)**; CI job `docker` builds and smoke-tests it
- [x] Makefile targets dev/test/lint/build/demo/bench/e2e
- [~] GitHub Actions CI + PR gate (+ example for other repos) — YAML-validated and the gate command verified locally; workflows have not run on GitHub yet
- [x] README, SECURITY, CONTRIBUTING, CHANGELOG, LICENSE, NOTICE, THIRD_PARTY_NOTICES, issue/PR templates
- [x] Playwright E2E + screenshots (`docs/screenshots/`, `scripts/screenshots.py`)
- [x] Benchmark + docs/benchmarks.md (measured numbers only)

## M5b — Coverage expansion (user request)
- [x] Spreadsheet terms (ECDSA, ECIES, ECMQV, EdDSA/Ed25519/Ed448, X25519/X448, P-192…P-521, secp*, secp256k1, Brainpool, SM2, GOST, BLS12-381, BN254) × Java/Python/.NET/C-C++/JS/config — `internal/app/coverage_test.go`
- [x] Additional languages: .NET, C/C++, Rust, PHP, Ruby, Swift, Android, shell/CI
- [x] Protocol/format surfaces: SSH, JOSE/JWT/JWK, OIDs, PKCS#11, OpenPGP, WireGuard, TLS groups (hybrid ML-KEM), middleware TLS, Kubernetes encryption at rest + control-plane TLS, OpenShift TLS profiles, cloud KMS
- [x] Hygiene: weak PRNG near secrets, hardcoded keys, constant IVs, DB clients without TLS verification
- [x] docs/coverage.md matrix + limitations

## M6 — P1
- [x] SARIF 2.1.0 export + schema validation
- [x] CycloneDX CBOM (1.6) export + schema validation
- [x] Read-only remote Git import (HTTPS allowlist, SSRF guard, pinned DNS, no redirects, size/time limits, credentials file) — API, UI, CLI; tests against a local TLS git-http-backend
- [ ] GitLab / Bitbucket CI examples
- [ ] Streaming history walk for very large finding counts (see docs/benchmarks.md)

## Before public release
- [~] Name selected: CipherSight. Formal trademark clearance remains pending (docs/naming.md).
- [ ] Security review of API auth for non-loopback deployments
- [x] Pin GitHub Actions to commit SHAs (verified inputs at those SHAs); `persist-credentials: false`
- [ ] First green CI run on GitHub
- [~] Container: Go 1.27.4 / Alpine 3.24, govulncheck + npm audit clean, non-root smoke test passes (`scripts/smoke-nonroot.sh`); Trivy image scan + SBOM wired into CI — actual `docker build` still requires a Docker daemon
- [ ] Re-verify standards status (docs/standards-status.md)
- [ ] Replace `OWNER` placeholders in docs/examples and issue template links
- [ ] Remote import: delete clone directory when a remote repository is removed (no repository DELETE endpoint yet)

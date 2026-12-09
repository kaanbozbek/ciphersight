# CipherSight — Implementation Plan

> Name/trademark clearance is a release blocker (see TASKS.md → "Before public release").

## 1. Problem & scope

CipherSight is an open-source, self-hosted, offline-first **Cryptographic Discovery & Post-Quantum Readiness** platform.
It discovers cryptographic assets in Git repositories, flags legacy/insecure usage *with context*, assesses
post-quantum (PQC) exposure on a separate axis, tracks crypto drift through Git history and produces an actionable
migration backlog.

Out of scope: generic CVE scanning, exploitation, secret management, automatic code changes.

## 2. Architecture decisions (summary — details in `docs/adr/`)

| # | Decision | Why |
|---|----------|-----|
| ADR-0001 | Single Go engine shared by CLI, HTTP API and background worker (one binary, `ciphersight`) | One code path for detection; no drift between CLI and UI results |
| ADR-0002 | SQLite via pure-Go `modernc.org/sqlite`; `store.Store` interface for a future PostgreSQL backend | No CGO, static non-root container, zero external services |
| ADR-0003 | Git access through the `git` CLI in read-only plumbing mode (`ls-tree`, `cat-file --batch`, `rev-list --first-parent`, `diff-tree -M`) with hooks/fsmonitor/filters disabled | Never checks out or executes repo content; mature rename detection; no extra dependency |
| ADR-0004 | Detection layering: Go AST (high confidence) → structural YAML/K8s + X.509 parsers (high) → language-aware lexical rules with comment stripping (medium) → bare regex fallback (low). Tree-sitter deferred | Tree-sitter needs CGO; honest per-language confidence instead |
| ADR-0005 | Three independent risk axes: classical severity, PQC status, confidence. Algorithm catalog computes defaults; context (scope/usage/params) and policy adjust | Prevents "RSA-2048 = critical" and "P-384 = quantum-safe" style errors |
| ADR-0006 | Evidence redaction at finding creation **and** at every egress (API, exports, logs) | Defence in depth; raw key/token never persisted |
| ADR-0007 | Loopback bind by default; non-loopback bind refused without API token (explicit container opt-in documented) | Local-first security model |
| ADR-0008 | No archive extraction (zip/jar/tar) in MVP | Removes decompression-bomb class entirely; reported in coverage |
| ADR-0009 | Coverage expansion as rule-pack data (+ SSH/OpenPGP/X.509-ASN.1 structural parsing, literal masking for secret-bearing rules) | Broad language/scheme coverage without new CGO dependencies; see docs/coverage.md |

## 3. Components

```
cmd/ciphersight        CLI (scan, diff, serve, rules, demo, version)
cmd/server            thin wrapper → `ciphersight serve`
internal/domain       shared models (Finding, Scan, Repository, HistoryEvent, Policy, Coverage)
internal/catalog      algorithm normalisation + classical/PQC assessment (P-256 ≠ secp256k1)
internal/rules        YAML rule schema, loader, validation, inline positive/negative tests
internal/analyzers    goast, lexical(code), k8s/yaml, x509/pem, config (nginx/haproxy/openssl/tf)
internal/redact       evidence masking (PEM keys, tokens, high-entropy strings, credentials)
internal/risk         context engine (scope, usage, key size, confidence)
internal/scanner      sources (filesystem walker, git snapshot), limits, coverage, normaliser, fingerprint
internal/gitintel     safe git runner, first-parent history walk, blob cache, rename tracking, diff
internal/policy       policy YAML, constraints, exceptions with expiry, gate evaluation
internal/migration    migration intelligence (classical + PQC tracks, prerequisites, tests, refs)
internal/store        Store interface + SQLite implementation + SQL migrations
internal/jobs         scan queue, worker pool, timeouts, cancellation, retention
internal/api          REST /api/v1, security middleware, OpenAPI, SPA hosting
internal/report       JSON (canonical), self-contained HTML, SARIF 2.1.0 (P1), CycloneDX CBOM (P1)
internal/demo         synthetic demo repository generator (clearly labelled)
web/                  React + TypeScript + Vite + Tailwind + Recharts SPA
```

## 4. Data model

* **Repository**: id, name, provider (`local`), sanitized origin, local path (canonical), default ref.
* **Scan**: id, repo_id, ref, commit_sha, mode (`current|history`), status (`queued|running|completed|failed|cancelled`),
  progress, phase, counts, duration, rulepack_version, timestamps, coverage, options, policy result.
* **Finding** (stable across scans per repo): id, identity key, fingerprint, rule_id, algorithm, primitive, operation,
  key_bits, path/line/commit, evidence_redacted, confidence, severity, pqc_status, scope, usage, lifecycle_status
  (`new|existing|resolved|reintroduced|suppressed`), first_seen/last_seen (+ `first_seen_kind` = introduced|observed),
  recommendation, references, rationale, policy violations.
* **Asset (inventory)**: derived aggregation of active findings by algorithm/primitive/key size/operation.
* **HistoryEvent**: `introduced|observed|removed|reintroduced`, commit, timestamp, finding_id, path.
* **Policy**: id, version, scope, constraints, exceptions (reason + expiry) — YAML; UI-created exceptions are stored
  in the DB with an audit log.
* **MigrationItem**: group key (repo × operation × algorithm × track), status, owner, notes.

Fingerprint = SHA-256(rule_id ‖ normalised evidence ‖ occurrence index of that evidence in the file).
Identity key = path ‖ fingerprint; renames detected by `git diff-tree -M` remap identity (lineage preserved).

## 5. Threat model (summary — full version in `docs/threat-model.md`)

Assets: scanned source code, findings DB, exports, API. Adversaries: malicious repository content, a malicious web page
in the user's browser (CSRF/DNS rebinding), an unauthenticated network peer.

| Threat | Control |
|---|---|
| Repo content executes code (hooks, filters, fsmonitor, LFS, submodules) | git plumbing only, `-c core.hooksPath=/dev/null -c core.fsmonitor=false`, no checkout, no submodule fetch, no build/import of repo code |
| Path traversal / symlink escape | workspace allowlist, `EvalSymlinks` canonicalisation, symlinks never followed, tree paths validated |
| Decompression bombs / huge files | archives not extracted, per-file/total byte and file-count limits, binary detection |
| Secret leakage | redaction at creation + egress, private keys never stored, K8s Secret values never read into findings |
| XSS via repo content | React escaping, HTML report escapes all untrusted text, strict CSP |
| CSRF / DNS rebinding | Host allowlist, Origin check, JSON-only mutations, no CORS |
| Network exposure | loopback bind default; public bind requires API token; Docker maps to 127.0.0.1 |
| Resource exhaustion | request body limits, rate limit, scan queue limit, timeouts, cancellation |

## 6. Milestones

| M | Content | Exit criteria |
|---|---------|---------------|
| M0 | Skeleton, PLAN/TASKS/ADRs | builds |
| M1 | Domain, catalog, rules + analyzers, redaction, risk, scanner, CLI `scan` (json/text) | rule self-tests pass; fixture scan correct |
| M2 | gitintel history + diff, lifecycle, policy engine, JSON/HTML report, CLI complete, exit codes | integration tests on temp git repos |
| M3 | SQLite store + migrations, jobs, API, security middleware, OpenAPI | API lifecycle + security tests |
| M4 | Web UI (all P0 pages) wired to API | builds, lint, manual + screenshot check |
| M5 | Demo generator, Docker, Makefile, CI, docs, Playwright E2E, benchmark | `make demo`, E2E green |
| M6 (P1) | SARIF 2.1.0, CycloneDX CBOM with schema validation, PR gate workflow | validator tests |

P2 (GitLab/Bitbucket, live K8s drift, enterprise auth, central scheduling) is not started in this iteration.

## 7. Acceptance criteria (P0)

1. Real local repository scan (git snapshot and plain directory).
2. Demo + fixtures yield at least: a legacy algorithm, a PQC-migration finding, a safe usage, an `unknown` example.
3. Current vs history scans differ visibly (history events: observed/introduced/removed/reintroduced).
4. UI is API-backed (no hard-coded numbers outside demo data generated by real scans).
5. JSON + HTML exports work and contain no secrets.
6. Security negative tests: traversal, symlink, HTML injection, oversized file, redaction, public bind without token.
7. Documented one-command local demo.

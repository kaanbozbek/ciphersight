# CipherSight

**CipherSight finds the cryptography in your repositories, tells you what is weak today and what is exposed to
quantum computers, and helps you plan the migration. It is self-hosted and offline-first, and it never
executes or uploads your code.**

![Overview](docs/screenshots/desktop-light-overview.png)

## The problem

Moving to post-quantum cryptography starts with an inventory. Most organisations do not know where RSA, ECDSA,
legacy ciphers, hard-coded TLS settings or committed keys live. They also do not know which findings matter now
and which only matter for the PQC transition. Generic SAST tools blur that line: they call RSA-2048 "critical",
P-384 "secure", or an ML-KEM import "quantum-safe".

CipherSight keeps three separate answers for every finding:

| Axis | Values | Question it answers |
|---|---|---|
| Classical severity | critical · high · medium · low · info · unknown | Is this weak **today**, in this context? |
| PQC status | vulnerable · resistant_candidate · not_applicable · unknown | Is this primitive exposed to a cryptographically relevant quantum computer? |
| Confidence | high · medium · low | How sure is the detection? |

## Quick start

### Binary (Go 1.26+ with the 1.27.4 toolchain fetched automatically, Node 22+, git)

```bash
make build                       # UI + static binary in bin/ciphersight
make demo                        # synthetic demo repository, http://127.0.0.1:8080
```

### Windows (PowerShell)

From the source directory:

```powershell
npm.cmd --prefix web ci
npm.cmd --prefix web run build
go build -o bin/ciphersight.exe ./cmd/ciphersight
node scripts/serve-windows.mjs
```

The launcher reads the local .env settings for the workspace, API token and port. Open the loopback URL printed by the server. The native build stores results in .ciphersight-data by default. Docker uses its configured data volume.

### Container

```bash
cp .env.example .env             # set CIPHERSIGHT_API_TOKEN (recommended) and CIPHERSIGHT_REPOS_DIR
docker compose up --build        # UI on http://127.0.0.1:8080 (published on loopback only)
```

The container runs as UID 65532 with a read-only root filesystem and mounts repositories read-only at
`/repos`. It refuses to listen on `0.0.0.0` unless one of two settings is present: an API token, or the
explicit `CIPHERSIGHT_ALLOW_INSECURE_PUBLIC_BIND=true` opt-in (acceptable only because compose publishes the
port on 127.0.0.1).

### CLI

```bash
ciphersight scan ./repo --format json > report.json                    # current snapshot (HEAD)
ciphersight scan ./repo --history --max-commits 100                    # + first-parent history timeline
ciphersight scan ./repo --policy policies/default.yaml --format html --output report.html
ciphersight diff ./repo --base main --head HEAD --policy default        # PR gate: new findings only
ciphersight scan https://github.com/org/repo --format sarif             # read-only HTTPS clone, then scan
ciphersight serve --workspace ~/src                                     # UI/API on 127.0.0.1:8080
ciphersight serve --remote-hosts github.com,git.internal.example        # + remote import in the UI/API
ciphersight rules list | ciphersight rules test | ciphersight demo init DIR | ciphersight version
```

Formats: `text`, `json` (`ciphersight.report/v1`), `html` (self-contained, no CDN), `sarif` (2.1.0) and `cbom`
(CycloneDX 1.6). Exit codes: `0` pass, `1` policy fail, `2` error. Logs go to stderr and machine output to
stdout or `--output`.

Example PR-gate output on the demo repository after adding an MD5-based signer on a branch:

```
CipherSight diff main (57ed84abe4e1) → HEAD (917efd1b8eea)
new: 1  removed: 0  unchanged: 27  renamed paths: 0
policy default: FAIL (1 regressions, gate scope: new findings only)
  REGRESSION high MD5 services/gateway/sign.go:5 — classical severity high >= high
```

The GitHub Actions gate (with SARIF upload) is in [.github/workflows/ciphersight-pr-gate.yml](.github/workflows/ciphersight-pr-gate.yml).
A copy for other repositories is in [docs/examples/github-pr-gate.yml](docs/examples/github-pr-gate.yml).

## Screens

Every figure on these pages comes from the API; there is no sample data in the UI. The screenshots use the
synthetic demo repository (`CIPHERSIGHT_DEMO=true`).

| | |
|---|---|
| ![Overview, dark theme](docs/screenshots/desktop-dark-overview.png) **Overview** (dark theme): posture banner, priority queue, trend, coverage by repository and recent scans | ![Repositories](docs/screenshots/desktop-light-repositories.png) **Repositories**: local or remote repositories, scan modes and scan history |
| ![Findings](docs/screenshots/desktop-dark-findings.png) **Findings**: severity, PQC status and confidence as separate filters | ![Finding detail](docs/screenshots/desktop-light-finding-drawer.png) **Finding detail**: evidence, rationale, recommendation and exceptions |
| ![Crypto inventory](docs/screenshots/desktop-light-inventory.png) **Crypto inventory**: every algorithm, primitive and key size in one place | ![Git timeline](docs/screenshots/desktop-light-timeline.png) **Git timeline**: introduced, removed and reintroduced events, base/head diff |
| ![Migration planner](docs/screenshots/desktop-light-migration.png) **Migration planner**: classical remediation and PQC migration as separate tracks | ![Risk matrix](docs/screenshots/desktop-light-risk-matrix.png) **Risk matrix**: repositories ranked by a transparent composite score |
| ![Policies](docs/screenshots/desktop-light-policies.png) **Policies**: built-in and organisation policies with expiring exceptions | ![Reports](docs/screenshots/desktop-light-reports.png) **Reports**: HTML, JSON, SARIF and CycloneDX CBOM exports |

Settings shows the read-only server configuration ([screenshot](docs/screenshots/desktop-light-settings.png)).
The layout works at 1440, 768 and 390 px: [mobile overview](docs/screenshots/mobile-light-overview.png),
[mobile findings](docs/screenshots/mobile-light-findings.png), [tablet findings](docs/screenshots/tablet-light-findings.png).
Every page also has a dark theme (`desktop-dark-*.png` in [docs/screenshots](docs/screenshots/)).

To refresh the screenshots, start a demo server and run `python scripts/screenshots.py http://127.0.0.1:8080`
(needs Python Playwright). The script fails on console errors or horizontal overflow.

## What it detects

The rule pack `2026.12.1` has 182 rules, each with positive and negative tests. Detection comes in four layers:

- **Go AST** (high confidence).
- **Structural parsers** (high confidence):
  - Kubernetes, cert-manager, OpenShift, Istio and Ansible YAML.
  - X.509 certificates, CSRs and keys, with an ASN.1 fallback for Brainpool, SM2, GOST, Ed448 and X448.
  - OpenSSH configuration and keys.
  - OpenPGP keys.
- **Lexical rules with constant resolution** (medium confidence):
  - Languages: Java/Kotlin, Python, JS/TS, C#, C/C++, Rust, PHP, Ruby and Swift.
  - Android, shell/CI and Dockerfiles.
  - Server and middleware configuration: nginx, Apache, HAProxy, OpenSSL, Postfix, Kafka, Redis, MySQL, PostgreSQL, Envoy, OpenVPN, IPsec and `java.security`.
  - Terraform/KMS.
- **Low-confidence fallback** for other languages.

What it reports:

- **Algorithms and parameters:**
  - Hashes, MACs, ciphers and modes.
  - RSA/DSA/DH sizes and EC curves: P-192…P-521, secp256k1, Brainpool, SM2, GOST, Ed25519/Ed448, X25519/X448, BLS12-381, BN254.
  - Password KDFs.
  - TLS versions, cipher strings and key-exchange groups, including X25519MLKEM768.
  - SSH KEX, host-key, cipher and MAC settings.
  - JOSE/JWT algorithms, OIDs, PKCS#11 mechanisms.
  - libsodium, BouncyCastle and PQC libraries (ML-KEM, ML-DSA, SLH-DSA, X-Wing).
- **Misuse:**
  - Certificate-verification bypasses, `alg: none`.
  - Committed private keys (X.509, SSH, WireGuard, OpenPGP).
  - Hardcoded symmetric keys and constant IVs. Their values are masked and never stored.
  - Non-cryptographic PRNGs near secrets.
  - Database clients without TLS verification.
  - Kubernetes Secrets without encryption at rest.
- **Git intelligence:**
  - HEAD snapshot, or limited first-parent history with introduced/observed/removed/reintroduced events and rename tracking.
  - Base/head diff, with a policy gate on new findings only.

The per-language matrix and the limitations are in [docs/coverage.md](docs/coverage.md).

## Architecture

```
 CLI ─┐
 API ─┼─► app.Service ─► scanner (FS / Git tree source, limits, excludes)
Worker┘        │              └─► engine ─► analyzers (Go AST · YAML · X.509/SSH/PGP · SSH config · lexical)
               │                              └─► catalog (normalise + assess) ─► risk (context) ─► redact
               ├─► gitintel (read-only plumbing: ls-tree, cat-file, log, diff-tree)
               ├─► policy (constraints, expiring exceptions, gates)
               ├─► report (JSON · HTML · SARIF · CycloneDX CBOM)
               └─► store (SQLite, migrations) ◄─ jobs (queue, timeout, cancel, retention)
 React + TypeScript + Vite + Tailwind + Recharts UI embedded via go:embed
```

Decisions are recorded as ADRs in [docs/adr/](docs/adr/):

- one Go engine;
- SQLite behind an interface;
- read-only Git plumbing;
- layered detection;
- independent risk axes;
- redaction everywhere;
- loopback-first;
- no archive extraction;
- the coverage expansion.

## Writing rules and policies

Rules are YAML with inline tests; see [docs/rule-authoring.md](docs/rule-authoring.md). Policies are an
organisation's own decisions, separate from the catalog: minimum key sizes, forbidden algorithms, curves, and
expiring exceptions that require a reason. See [docs/policies.md](docs/policies.md). Configuration and
environment variables are covered in [docs/configuration.md](docs/configuration.md).

## Security model

- **No execution of repository content.** CipherSight uses Git plumbing only, with hooks, fsmonitor, filters, LFS smudge and submodules disabled.
- **Path protection.** Paths are canonicalised against a workspace allowlist. Symlinks are not followed, and size, file and time limits apply. Archives are not extracted.
- **Redaction.** It applies at creation and again on every export.
- **Local-first networking.** CipherSight binds loopback by default, and a public bind requires a token. It checks the Host header (DNS rebinding) and Origin (CSRF), accepts JSON-only bodies, enforces size and rate limits, sets a strict CSP and sends no CORS headers.
- **No outbound traffic by default.** There is no telemetry, no external AI and no source upload. The opt-in remote import fetches only from allowlisted HTTPS hosts, with an SSRF guard ([docs/remote-import.md](docs/remote-import.md)).

See [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md), which maps each control to its test.
Scan only repositories you are authorised to analyse.

## Limitations

- **Heuristic detection.** There is no inter-procedural data flow; values built at runtime are reported as `unknown`, never guessed.
- **Out of scope:**
  - binaries, archives, LFS objects and submodules (they are listed in coverage);
  - encrypted keys and keystores;
  - live endpoints.
- **Single node, single token.** There are no user accounts or RBAC yet; put CipherSight behind an authenticating TLS proxy for shared use.
- **Indicative benchmarks.** [docs/benchmarks.md](docs/benchmarks.md) has measured numbers: 3,600 finding-dense files in 1.8 s and 330 MB peak RSS. History mode on large finding counts is the slowest path.
- **Standards change.** Reference status (final/draft) was last verified on 2026-12-06; see [docs/standards-status.md](docs/standards-status.md).

## Roadmap

- **P1:** GitLab/Bitbucket CI examples, streaming history for very large repositories, tree-sitter analyzers
  for Java/Python/JS. (Read-only remote Git import is done.)
- **P2:** SSO/RBAC, PostgreSQL store, live Kubernetes/TLS endpoint inventory and drift, ticket export,
  rule-pack signing and updates.

## Development

`make dev`, `make test`, `make lint`, `make e2e`, `make bench`; see [docs/development.md](docs/development.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0 (see [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

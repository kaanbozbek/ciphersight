# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow SemVer. The rule pack is versioned separately (CalVer, `rules/rulepack.yaml`).

## [Unreleased] — 0.1.0 (first preview)

### Added
- Single `ciphersight` binary: `scan`, `diff`, `serve`, `rules list|test`, `demo init`, `version`; exit codes 0/1/2.
- Detection engine with Go AST, structural (Kubernetes/cert-manager/OpenShift/Istio/Ansible YAML, X.509 with
  ASN.1 fallback for Brainpool/SM2/GOST/Ed448/X448, SSH config and keys, OpenPGP keys) and lexical analyzers;
  rule pack `2026.12.1` with 182 rules across Go, Java, Python, JS/TS, .NET, C/C++, Rust, PHP, Ruby, Swift,
  Android, shell/CI, Kubernetes/OpenShift and configuration.
- Crypto-hygiene rules: non-cryptographic PRNG near secrets, hardcoded symmetric keys and constant IVs (values
  masked), database/search/messaging clients without TLS verification.
- Independent risk axes: classical severity, PQC status, confidence; context engine (scope, usage, MAC presence).
- Git intelligence: current snapshot, limited first-parent history with introduced/observed/removed/reintroduced
  events and rename tracking, base/head diff with new-only policy gate.
- Policies with constraints and expiring exceptions (file-based and audited UI exceptions).
- Exports: canonical JSON (`ciphersight.report/v1`), self-contained HTML, SARIF 2.1.0 and CycloneDX 1.6 CBOM
  (schema-validated, golden-tested).
- SQLite store with migrations, async scan jobs with cancellation, timeouts and retention; REST API with
  OpenAPI contract and security middleware.
- Web UI: Overview, Repositories, Findings (+ detail drawer, exceptions), Crypto Inventory, Git Timeline,
  Migration Planner, Policies, Reports, Settings; light/dark/system themes; responsive to 390 px.
- Synthetic demo repository, Dockerfile, docker-compose (loopback-only), Makefile, CI and PR-gate workflows,
  Playwright E2E, benchmark script.

- Read-only remote Git import over HTTPS (P1): host allowlist, SSRF guard with pinned DNS, no redirects,
  bare hardened clones, size/time limits, optional credentials file (never stored); API, UI and CLI
  (`ciphersight scan https://…`).
- Security and supply chain: Go 1.27.4 toolchain, Alpine 3.24 base, GitHub Actions pinned to commit SHAs,
  Trivy image scan + image SBOM, govulncheck and npm audit in CI, non-root smoke test script.

### Not yet available
- GitLab/Bitbucket CI examples, live Kubernetes drift, SSO/RBAC (P2).

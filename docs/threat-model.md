# Threat model

Scope: the `ciphersight` binary (CLI, API, worker, embedded UI), its SQLite database and its exports, deployed
locally or in a container by one operator who is authorised to scan the repositories they add.

## Assets

| Asset | Why it matters |
|---|---|
| Scanned source code and Git history | May contain secrets, internal hostnames, proprietary logic |
| Findings database (`<data-dir>/ciphersight.db`) | Locations of weak cryptography are attack-relevant |
| Exports (HTML/JSON/SARIF/CBOM) | Leave the trust boundary (tickets, CI artefacts, e-mail) |
| API / UI | Can register paths and start scans |

## Adversaries and entry points

1. **Malicious repository content**: a repository crafted to execute code, escape the workspace, exhaust
   resources or inject script into reports.
2. **Malicious web page in the operator's browser**: CSRF and DNS rebinding against `127.0.0.1:8080`.
3. **Network peer**: anyone who can reach the listening port if it is exposed.
4. **Over-sharing operator**: exports forwarded more widely than intended.

## Threats and controls

| # | Threat | Control | Verified by |
|---|---|---|---|
| T1 | Code execution via hooks, `core.fsmonitor`, filters, LFS smudge, submodules, `diff.external`, credential helpers | Git plumbing only, hardened `-c` options and environment (ADR-0003); no checkout, no build, no import of repo code | `TestRepoCodeAndGitConfigNeverExecuted` (fsmonitor/filter/hook canaries) |
| T2 | Ref/argument injection (`--upload-pack=…`, `$(…)`, ranges) | Ref allowlist, `--end-of-options` | `TestValidateRef`, `TestSymlinkOversizeArchiveAndTraversal` |
| T3 | Path traversal, symlink escape, adding `/etc` | Workspace allowlist, `EvalSymlinks` canonicalisation, `O_NOFOLLOW`, Git tree paths validated, symlinks never followed | `internal/api` workspace guard tests, scanner tests |
| T4 | Decompression bombs, huge or many files | No archive extraction (ADR-0008); per-file, total-byte and file-count limits; binary detection; scan timeout and cancellation | scanner and app tests |
| T5 | Secret leakage into DB/exports/logs | Redaction at creation and egress (ADR-0006); private keys parsed then zeroed; K8s Secret data never copied | `TestPrivateKeyNeverInOutputs`, redact tests |
| T6 | XSS via file names, evidence or commit messages | React escaping; HTML report escapes all untrusted text and ships a CSP without inline scripts | report HTML-injection test |
| T7 | CSRF / DNS rebinding | Host allowlist (421), Origin/Sec-Fetch-Site check on unsafe methods, JSON-only bodies, no CORS | API security middleware tests, Playwright security test |
| T8 | Unauthenticated network access | Loopback default; non-loopback refused without token (ADR-0007); constant-time token check; Docker publishes on 127.0.0.1 | `server` bind tests, CI container smoke test |
| T9 | API abuse / DoS | Body size limit, rate limit, bounded queue, worker pool, timeouts, retention | API tests |
| T10 | Supply chain of CipherSight itself | Pinned dependency versions, `go.sum`/`package-lock.json`, Dependabot, minimal runtime image, non-root user, read-only rootfs | CI |
| T12 | SSRF, protocol smuggling, credential leakage or code execution via remote import | Disabled by default; https only, host allowlist, all resolved addresses must be public, pinned resolution, no redirects, hardened bare clone, size/time limits, credentials only from a read-only file via environment (docs/remote-import.md) | `internal/remote` tests, `TestRemoteImportEndToEnd`, `TestScanRemoteURL` |
| T11 | Data exfiltration by the tool | No telemetry, no external AI, no source upload; the only outbound traffic is the opt-in remote import (fetch only, allowlisted hosts) | code review; container works without egress |

## Residual risks

* No multi-user authentication or RBAC: one bearer token grants full API access. Put CipherSight behind an
  authenticating reverse proxy with TLS for any shared deployment.
* Exports are only as confidential as where they are stored; they contain file paths and redacted snippets.
* The `git` binary itself is trusted; keep it patched (the container uses Alpine packages).
* Detection is heuristic (see docs/coverage.md); absence of findings is not proof of absence of cryptography.

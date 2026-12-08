# Security policy

## Reporting a vulnerability in CipherSight

Please report vulnerabilities **privately** through GitHub Security Advisories ("Report a vulnerability" on the
repository's Security tab). Do not open a public issue, and do not include real source code, keys or internal
hostnames in the report — a synthetic reproduction is enough.

We aim to acknowledge reports within 5 working days and to agree on a disclosure date within 90 days.
Supported versions: the latest release and `main`.

## Security model (summary)

CipherSight analyses untrusted repositories. Its design goals are:

* **No execution of repository content** — Git is used only in read-only plumbing mode with hooks, fsmonitor,
  filters, LFS smudge, submodule fetches and credential helpers disabled; nothing is built or imported.
* **Local-first** — binds `127.0.0.1` by default; a non-loopback bind is refused without an API token;
  no telemetry, no external AI calls, no source upload, no outbound network at runtime.
* **No secret retention** — evidence is redacted at creation and on every export; private keys are parsed in
  memory only to read the algorithm and are never stored.
* **Same-origin API** — Host allowlist, Origin checks for state-changing requests, JSON-only bodies, request
  size and rate limits, strict CSP, no CORS.
* **Least privilege in containers** — non-root UID 65532, read-only root filesystem, repositories mounted
  read-only, all capabilities dropped, port published on 127.0.0.1.

The full threat model with controls and their tests is in [docs/threat-model.md](docs/threat-model.md).

## Out of scope

* Findings *produced by* CipherSight about your code (those are your vulnerabilities, not ours).
* Deployments that expose the API publicly without a token, TLS and an authenticating proxy.
* Denial of service by an operator who controls the scan limits.

## Responsible use

Scan only repositories you are authorised to analyse. CipherSight is a discovery and planning tool; it does
not exploit, attack or modify anything.

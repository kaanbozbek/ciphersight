# ADR-0007: Loopback by default; public bind requires authentication

Status: accepted (2026-12)

## Context
The UI exposes source-derived information. A local web server is also reachable by malicious web pages in
the user's browser (CSRF, DNS rebinding).

## Decision
`serve` binds `127.0.0.1:8080` by default. A non-loopback address is refused unless an API token is set, or
`--allow-insecure-public-bind` is given explicitly (only for containers whose port is published on 127.0.0.1).
Middleware enforces a Host allowlist (421 on mismatch), Origin/Sec-Fetch-Site checks for state-changing
requests, JSON-only bodies, body size limits, a rate limit, no CORS, and strict security headers (CSP without
inline scripts, frame-ancestors none, nosniff, no-referrer). Token comparison is constant-time.

## Consequences
+ Safe default for single-user laptops and CI; the container cannot be started publicly by accident.
− No user accounts or RBAC in the MVP; a shared deployment needs a reverse proxy with TLS and the token (P2: SSO).

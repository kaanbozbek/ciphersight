# ADR-0006: Redaction at creation and at every egress

Status: accepted (2026-12)

## Context
Crypto findings sit next to secrets: private keys, tokens, passwords, connection strings.

## Decision
`internal/redact` masks evidence when a finding is created (PEM private keys, secret assignments, bearer/basic
credentials, JWTs, cloud/API key formats, URL credentials, long hex/base64 blobs) and the report builder
re-applies redaction before JSON/HTML/SARIF/CBOM output. Private key bytes are parsed only to read algorithm and
size, then zeroed; Kubernetes Secret values are never copied into findings. Evidence is truncated to 200 characters.

## Consequences
+ Tests assert that a committed private key never appears in the DB, API responses or any export.
− Some evidence is less readable (masked literals); the location is always given so users can open the file.

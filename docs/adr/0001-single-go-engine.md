# ADR-0001: One Go engine for CLI, API and worker

Status: accepted (2026-12)

## Context
CipherSight results must be identical whether a scan runs from the CLI in CI, from the web UI, or from a
background job. Two code paths (e.g. a CLI in one language and a server in another) drift over time.

## Decision
A single Go module and a single binary, `ciphersight`, with sub-commands `scan`, `diff`, `serve`, `rules`,
`demo`, `version`. `internal/app.Service` owns target opening, scanning, history walks, policy evaluation and
diffing; the CLI, the HTTP API (`internal/api`) and the job worker (`internal/jobs`) call the same service.
The React UI is built into `web/dist` and embedded with `go:embed`.

## Consequences
+ One detection pipeline, one rule pack, one set of tests; a static binary without runtime dependencies other than `git`.
+ Air-gapped installation is a single file copy.
− UI developers need the Go toolchain for the full stack (`make dev` runs both).

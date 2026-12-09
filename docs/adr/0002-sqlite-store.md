# ADR-0002: SQLite (pure Go) behind a Store interface

Status: accepted (2026-12)

## Context
The product is self-hosted, offline-first and single-node in its MVP. It must run as a non-root static
container without external services, and a future multi-user deployment may need PostgreSQL.

## Decision
`internal/store.Store` is the only persistence interface. The implementation uses `modernc.org/sqlite`
(pure Go, no CGO) with WAL mode, versioned SQL migrations embedded from `internal/store/migrations/`,
foreign keys on, and a single writer connection. Sort/filter parameters are whitelisted; all SQL is parameterised.

## Consequences
+ `CGO_ENABLED=0` static build; database is one file under `--data-dir`.
+ A PostgreSQL implementation can be added without touching API or engine code.
− Single-node only; concurrent scans serialise their writes (acceptable at MVP scale, see docs/benchmarks.md).

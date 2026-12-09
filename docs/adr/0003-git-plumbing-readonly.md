# ADR-0003: Read-only Git access through plumbing commands

Status: accepted (2026-12)

## Context
Scanned repositories are untrusted input. Checking them out, running porcelain commands or using a Git
library that honours repository configuration can execute code: hooks, `core.fsmonitor`, clean/smudge
filters, LFS smudge, submodule fetches.

## Decision
CipherSight invokes the system `git` binary only with plumbing commands: `rev-parse --end-of-options`,
`ls-tree`, `cat-file --batch`, `log --first-parent`, `diff-tree -M`. Every invocation sets
`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.allow=never -c safe.directory=<repo>` and the
environment `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_LFS_SKIP_SMUDGE=1`,
`GIT_TERMINAL_PROMPT=0` (plus `credential.helper=`, `core.sshCommand=/bin/false`, `diff.external=`). No working
tree is written; blobs are read from the object store. Refs are validated against a character allowlist (no
leading `-`, no whitespace/control characters, no `..` ranges, no `@{-n}`) and passed after `--end-of-options`. Submodules are reported as
unsupported coverage, never fetched.

## Consequences
+ Repository content is never executed (covered by `TestRepoCodeAndGitConfigNeverExecuted`).
+ Rename detection and first-parent semantics come from Git itself.
− Requires a `git` binary (included in the container). LFS objects are reported as pointers, not scanned.

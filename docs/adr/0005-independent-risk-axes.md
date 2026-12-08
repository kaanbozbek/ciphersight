# ADR-0005: Three independent risk axes

Status: accepted (2026-12)

## Context
Collapsing everything into one score produces wrong conclusions: "RSA-2048 is critical", "P-384 is
quantum-safe", "the app uses ML-KEM so it is post-quantum".

## Decision
Every finding has three independent fields:
1. **Classical severity** (`critical|high|medium|low|info|unknown`) — today's cryptanalytic risk in context.
2. **PQC status** (`vulnerable|resistant_candidate|not_applicable|unknown`) — exposure to a cryptographically
   relevant quantum computer, about this primitive only.
3. **Confidence** (`high|medium|low`) — how sure the detection is.

`internal/catalog` computes baseline values per algorithm/parameter; `internal/risk` adjusts severity for
context (test/docs/example scope → info, vendor → capped, low confidence → capped, password vs checksum usage,
CBC with a MAC in the same file → low); policies decide gating. Unknown parameters stay `unknown`, never guessed.

## Consequences
+ RSA-2048 is `low` (still allowed, below the 3072-bit level recommended for new keys) + `vulnerable`, never "critical"; RSA-3072 is `info` + `vulnerable`; MD5 for a cache key is `low`; MD5 for passwords is `high`; P-384 is `info` + `vulnerable` (not quantum-safe).
+ A resistant-candidate primitive never marks a repository as "quantum-safe" in UI or reports.
− Users must read two columns; the UI explains the axes on every page that shows them.

# Standards status

CipherSight cites standards for context; organisational policy decides gating (docs/policies.md). Status was
verified by web search on **2026-12-06** and is recorded in `rules/references.yaml`. Re-verify before relying
on it; the UI shows each reference's status next to the link.

| Reference | Status | How CipherSight uses it |
|---|---|---|
| FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) | Final (Aug 2024) | PQC primitives are `resistant_candidate`; legacy Kyber/Dilithium/SPHINCS+ names are normalised and flagged as pre-standard |
| NIST IR 8547 — Transition to PQC Standards | Final | Context for PQC exposure and migration planning; CipherSight does not hard-code deprecation dates into severity |
| NIST SP 800-131A Rev. 2 | Final | Baseline for classical key-length/algorithm guidance |
| NIST SP 800-131A Rev. 3 | **Initial public draft** (Oct 2024), not final | Cited as draft only; no gate depends on it |
| NIST SP 800-186 (elliptic curves), FIPS 186-5 | Final | Curve naming and P-224/P-192 status |
| NIST SP 800-52 Rev. 2 (TLS) | Final | TLS version guidance |
| NIST SP 800-57 Part 1 Rev. 5 | Final | Security-strength comparisons |
| RFC 8996 (deprecate TLS 1.0/1.1), RFC 7465 (RC4), RFC 7568 (SSLv3) | Final | Protocol severity |
| RFC 9142 (SSH KEX), RFC 8332 (rsa-sha2 in SSH) | Final | SSH algorithm guidance |
| RFC 7518 (JWA), RFC 8725 (JWT BCP) | Final | JOSE algorithm and `alg: none` handling |
| draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768) | Internet-Draft | Hybrid groups recognised; status shown as draft |
| CycloneDX 1.6 | Final; 1.7 is the latest release | CBOM export targets 1.6 (validated against the official 1.6 schema) |
| SARIF 2.1.0 (OASIS) | Final | SARIF export, schema-validated |
| OWASP cheat sheets (password storage, cryptographic storage, TLS, secrets) | Guidance | Remediation text |

Classical severity is an engineering assessment of present-day risk in context; it is not a compliance verdict.

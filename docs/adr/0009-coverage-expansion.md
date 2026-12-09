# ADR-0009: Broader language, protocol and scheme coverage through data-driven rules

Status: accepted (2026-12)

## Context
After P0, the coverage review asked for elliptic-curve, national and pairing-friendly schemes (ECDSA, ECIES,
ECMQV, EdDSA/Ed448, X25519/X448, P-192…P-521, secp256k1, Brainpool, SM2, GOST R 34.10, BLS12-381, BN254)
across Java, Python, .NET, C/C++, JavaScript and configuration, plus further surfaces that commonly hold
cryptographic decisions.

## Decision
* Keep the four-layer architecture (ADR-0004). Add coverage as **rule-pack data** wherever possible:
  `dotnet`, `c`, `rust`, `scripting` (PHP/Ruby), `shell` (openssl/ssh-keygen/keytool/TLS bypass flags),
  `ssh`, `crosslang` (JOSE/JWT, OIDs, PKCS#11, JWK, libsodium/NaCl, BouncyCastle, national/pairing and PQC
  libraries) rule files, and new config rules (TLS groups incl. hybrid ML-KEM, `java.security`,
  middleware TLS settings, OpenVPN/IPsec, cloud KMS key specs).
* Extend the catalog with families `ecies`, `ecmqv`, `sm2`, `sm3`, `gost`, `gost-hash`, `gost-cipher`,
  `bls`, `bn254`, `pqc-other`, and alias tables (OIDs, JOSE, PKCS#11, SSH names, cloud KMS specs,
  libsodium, BouncyCastle class names).
* Add one structural analyzer (OpenSSH configuration) and SSH public-key parsing; Istio checks were added to
  the existing YAML analyzer.
* Library-import evidence (e.g. `from gmssl import sm2`, Go imports of BLS/BN254 packages) is reported with
  `algorithm_only` semantics: classical severity `info` unless parameters are known, PQC status from the scheme.
* A coverage-matrix test (`internal/app/coverage_test.go`) pins detection of every scheme per language on a
  synthetic fixture.

* A second round added Swift/CryptoKit, iOS ATS and Android rules (`mobile`), crypto-hygiene rules
  (`hygiene`: weak PRNG near secrets, hardcoded keys, constant IVs, DB clients without TLS verification) and
  infrastructure rules (`infra`: Kubernetes encryption at rest and TLS flags, OpenShift TLS profiles,
  WireGuard, OpenPGP keys). Rules whose match is itself secret set `mask_literals`; the engine then masks
  literals in the evidence of every finding on that line. Identifier-to-constant resolution is disabled for
  data formats (YAML/JSON/XML/config), where a key that shares the captured name is not a constant.

## Consequences
+ 182 rules (rule pack 2026.12.1), each with positive and negative inline tests.
+ Classical severity remains conservative: secp256k1, Brainpool, SM2 and BLS12-381 are not "weak"; P-192 is
  `high`; BN254 is `medium` (reduced security after exTNFS); GOST R 34.10-2001 is `medium` (superseded).
− Library-level evidence cannot prove which operation runs; confidence is `medium` and findings say so.
− No mainstream Python library implements ECMQV; that matrix cell is "not applicable", documented in docs/coverage.md.

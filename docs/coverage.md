# Detection coverage

This page lists what CipherSight detects today, at which confidence, and what it does not detect. The
**elliptic-curve / national / pairing matrix** below is pinned by `internal/app/coverage_test.go` on the
synthetic fixture `testdata/fixtures/curve-coverage/`. Every rule also has inline positive and negative tests
(`ciphersight rules test`: 182 rules at rule pack `2026.12.1`).

Legend: **✓** detected by a dedicated rule (most cells are also asserted by the coverage-matrix test) · **◐** detected through a generic mechanism (OID, algorithm
name, library import) without a dedicated API rule · **—** no mainstream API exists for this combination ·
**✗** known gap.

## Elliptic-curve, national and pairing-curve schemes

| Term | Java | Python | .NET | C / C++ | JavaScript | Config / files |
|---|---|---|---|---|---|---|
| ECDSA | ✓ `Signature`/`KeyPairGenerator`, `ECGenParameterSpec` | ✓ `ec.ECDSA`, python-ecdsa | ✓ `ECDsa.Create` | ✓ `EC_KEY`, `ECDSA_sign`, EVP | ✓ `generateKeyPair('ec')`, WebCrypto, elliptic, jsrsasign | ✓ X.509, SSH host keys, JWT `ES*`, OIDs |
| ECIES | ✓ `Cipher("ECIES")`, BC `IESEngine` | ✓ eciespy | ✓ BC `IESEngine` | ✓ wolfSSL `wc_ecc_encrypt`, Crypto++ `ECIES` | ✓ eciesjs, eccrypto | — |
| ECMQV | ✓ `KeyAgreement("ECMQV")`, BC | — | ✓ BC `ECMQVBasicAgreement` | ✓ Crypto++ `ECMQV` (not in OpenSSL) | — | — |
| EdDSA / Ed25519 | ✓ | ✓ pyca, PyNaCl | ✓ BC `Ed25519Signer` | ✓ `EVP_PKEY_ED25519`, libsodium | ✓ Node, @noble, tweetnacl | ✓ X.509, SSH, JWK, JWT `EdDSA` |
| Ed448 | ✓ | ✓ | ✓ BC `Ed448Signer` | ✓ | ✓ | ✓ X.509 (structural), JWK |
| X25519 / Curve25519 | ✓ | ✓ | ✓ BC `X25519Agreement` | ✓ EVP, libsodium `crypto_box`/`crypto_kx` | ✓ | ✓ TLS groups, SSH `curve25519-sha256` |
| X448 / Curve448 | ✓ | ✓ | ✓ BC | ✓ | ✓ | ✓ TLS groups, PKIX keys (structural) |
| P-192 … P-521, secp*r1, prime256v1, nistp* | ✓ | ✓ | ✓ `ECCurve.NamedCurves`, friendly names | ✓ `NID_*`, `EC_GROUP_new_by_curve_name` | ✓ | ✓ X.509, TLS groups, SSH, JWK, OIDs |
| secp256k1 | ✓ | ✓ | ✓ | ✓ | ✓ elliptic, @noble | ✓ JWK, OIDs |
| brainpoolP224r1 … P512r1 | ✓ BC tables, `ECGenParameterSpec` | ✓ | ✓ | ✓ | ◐ curve names | ✓ X.509 (structural), OIDs |
| SM2 | ✓ BC `SM2Signer` | ✓ gmssl | ✓ BC | ✓ `EVP_PKEY_SM2`, GmSSL `sm2_*` | ✓ sm-crypto | ✓ X.509 (structural), PKIX keys, OIDs |
| GOST R 34.10 (2001 / 2012) | ✓ BC `ECGOST3410Signer` | ✓ pygost | ✓ BC | ✓ `NID_id_GostR3410_*` | ✓ gost-crypto | ✓ OIDs |
| BLS / BLS12-381 | ✓ jblst, Tuweni, Teku | ✓ py_ecc, blspy | ✓ identifiers | ✓ blst, mcl | ✓ @noble/curves, @chainsafe/bls | — |
| BN254 (alt_bn128) | ✓ Besu `altbn128` | ✓ py_ecc `bn128` | ✓ identifiers | ✓ mcl `MCL_BN254` | ✓ @noble/curves/bn254 | — |

Also covered for these schemes: **Go** (`crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, x/crypto
`curve25519`/`nacl`, imports of gmsm, gogost, CIRCL, blst, gnark-crypto), **Rust** (ring, p256/p384/k256,
dalek, bls12_381/arkworks), **PHP/Ruby** (OpenSSL EC keys, libsodium, pairing identifiers), **Swift** (CryptoKit `P256`/`P384`/`P521`, `Curve25519`, `MLKEM768`/`MLDSA65`/X-Wing, `SecKey` types) and **OpenPGP** keys (RSA/DSA/ElGamal/ECDSA/ECDH/EdDSA/X25519/X448/Ed448, Brainpool and secp256k1 curves).

### How these are assessed

* Classical severity: P-192 → `high`; P-224 → `low`; P-256+, secp256k1, Brainpool, SM2, Ed25519/Ed448,
  X25519/X448, BLS12-381 → `info`; BN254 → `medium` (≈100-bit security after exTNFS); GOST R 34.10-2001 →
  `medium` (superseded by 2012). An unknown curve stays `unknown`.
* PQC status: every scheme above is `vulnerable` (Shor's algorithm), independent of classical strength.
  Hybrid key exchange (`X25519MLKEM768`, `mlkem768x25519-sha256`) is `resistant_candidate` for that primitive only.
* Library-import and identifier evidence (`algorithm_only`) says which scheme is present, not which
  operation or parameters run; confidence is `medium`.

## Languages and file types

| Surface | Layer | Confidence | Rule files |
|---|---|---|---|
| Go | AST (imports, aliases, constants, call arguments) | high | `go.rules.yaml` |
| Java / Kotlin / Scala / Groovy | lexical + constant resolution | medium | `java.rules.yaml`, `crosslang.rules.yaml` |
| Python | lexical + constant resolution | medium | `python.rules.yaml`, `crosslang.rules.yaml` |
| JavaScript / TypeScript | lexical | medium | `javascript.rules.yaml`, `crosslang.rules.yaml` |
| C# / .NET | lexical | medium | `dotnet.rules.yaml`, `crosslang.rules.yaml` |
| C / C++ (OpenSSL, BoringSSL, GmSSL, libsodium, PKCS#11, blst, mcl) | lexical + `#define` resolution | medium | `c.rules.yaml`, `crosslang.rules.yaml` |
| Rust | lexical | medium | `rust.rules.yaml` |
| Swift (CryptoKit, CommonCrypto, Security framework), Objective-C via C rules, iOS `Info.plist` (ATS) | lexical | medium | `mobile.rules.yaml` |
| Android (Kotlin/Java Keystore APIs, `network_security_config.xml`, `AndroidManifest.xml`) | lexical | medium/high | `mobile.rules.yaml` |
| PHP, Ruby | lexical | medium | `scripting.rules.yaml` |
| Shell, Dockerfile, Makefile, Jenkinsfile, CI YAML | lexical (`openssl`, `ssh-keygen`, `keytool`, TLS bypass flags/env) | medium | `shell.rules.yaml` |
| nginx, Apache, HAProxy, OpenSSL `.cnf`, Postfix, Kafka, Redis, MySQL, PostgreSQL, Envoy, OpenVPN, IPsec, `java.security`, Spring/Tomcat | lexical config rules (protocol lists, cipher strings, groups, disabled-algorithm lists) | high/medium | `config.rules.yaml` |
| Terraform (tls_private_key, AWS/GCP KMS, Azure Key Vault, TLS policies) | lexical | high | `config.rules.yaml` |
| Kubernetes Ingress/Secret, cert-manager, OpenShift Route, Istio, Ansible | structural YAML | high | `platform.rules.yaml`, `ssh.rules.yaml` |
| X.509 certificates, CSRs, PKIX/PKCS#1 public keys, private keys (PEM/DER), keystores | structural (crypto/x509 with ASN.1 SPKI fallback) | high | `platform.rules.yaml` |
| OpenSSH `sshd_config`/`ssh_config`, `authorized_keys`, `known_hosts`, `*.pub` | structural | high | `ssh.rules.yaml` |
| JOSE/JWT, JWK, OIDs, PKCS#11 mechanisms, libsodium, BouncyCastle, PQC libraries | cross-language lexical | medium | `crosslang.rules.yaml` |
| Crypto hygiene: non-cryptographic PRNG near secrets, hardcoded symmetric keys, constant IVs/nonces, DB/search/messaging clients without TLS verification | cross-language lexical (Go: AST for `math/rand.Read`) | medium | `hygiene.rules.yaml` |
| Kubernetes Secret encryption at rest (`EncryptionConfiguration`), control-plane/etcd TLS flags and cipher suites, OpenShift `tlsSecurityProfile: Old`, WireGuard, OpenPGP keys (armored, algorithm/size from the key packet) | lexical / structural | high | `infra.rules.yaml` |
| Other text files (Swift, Perl, Lua, Dart, Elixir, Erlang, Clojure) | bare-word fallback | low (severity ≤ medium) | `config.rules.yaml` (`CL-GEN-001`) |

## Hygiene findings and secrets

Hardcoded-key and constant-IV rules mask every string literal and byte array in the evidence of **all**
findings on the same line (`mask_literals`), so the key value never reaches the database, API or exports
(`TestSecretLiteralsNeverInEvidence`). WireGuard and OpenPGP private keys are reported from the header/key
name only. The PRNG rule only fires when a secret-like identifier (token, secret, password, nonce, salt, key,
IV, OTP, CSRF, session id) is within three lines, to avoid flagging UI jitter or sampling.

## Not detected (known limitations)

* **No inter-procedural data flow.** An algorithm or key size passed through variables, configuration
  lookups or other files is reported as `unknown`, never guessed.
* **Archives, binaries, Git LFS objects, submodules** are listed in coverage as not analysed (ADR-0008).
* **Encrypted private keys and PKCS#12/JKS keystores** are inventoried but not opened.
* **Compiled dependencies** (JARs, wheels, node_modules excluded by default): use an SBOM/SCA tool alongside.
* **Runtime configuration** (what a live TLS endpoint negotiates, HSM contents, cloud KMS keys created outside IaC)
  is out of scope for repository scanning; live Kubernetes drift is a P2 item.
* **Python and JavaScript ECMQV**: no mainstream library; nothing to detect.
* **OpenPGP post-quantum keys** (draft composite ML-KEM/ML-DSA algorithm IDs) are reported as
  "OpenPGP algorithm N" until the codepoints are final.
* **Hardcoded keys passed through variables** (e.g. `KEY = "..."` defined elsewhere, then used) are not
  traced; only literals at the call site are detected.
* **Protocol semantics** (e.g. whether a CBC ciphertext is authenticated elsewhere) are inferred only from
  the same file; CBC is not asserted as a vulnerability without that context.

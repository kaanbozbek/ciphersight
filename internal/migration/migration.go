// Package migration provides migration intelligence: rationale, approach, prerequisites, validation tests
// and caveats per finding. It never promises a migration is safe without verifying vendor/HSM/library/protocol
// support, and it never invents production impact from a repository scan.
package migration

import (
	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// Input is the subset of a finding used to derive a recommendation.
type Input struct {
	Family    string
	Algorithm string
	Operation domain.Operation
	Severity  domain.Severity
	PQC       domain.PQCStatus
	Mode      string
	Usage     string
	KeyBits   int
}

const unknownImpact = "unknown — production impact (traffic, data sensitivity, dependants) cannot be derived from a repository scan; assess with the system owner."

var commonPQCTests = []string{
	"Interoperability test against every peer/client/library version in scope (including HSM/KMS and TLS terminators).",
	"Key, ciphertext and signature size impact on storage, protocol messages, MTU/fragmentation and certificates.",
	"Latency and throughput benchmark (p50/p99) under production-like load; CPU and memory profiling.",
	"TLS handshake size and connection-setup time where TLS is affected.",
	"Rollback test: confirm the previous configuration can be restored without data loss or lock-out.",
}

var commonPQCPrereqs = []string{
	"Confirm library/provider support for the final FIPS 203/204/205 algorithms (not draft-round variants).",
	"Confirm HSM/KMS/vendor and protocol support; obtain vendor roadmap where support is missing.",
	"Identify data lifetime / confidentiality horizon (harvest-now-decrypt-later exposure) for prioritisation.",
	"Introduce crypto-agility (algorithm identifiers, configuration instead of hard-coded algorithms).",
}

// For returns the recommendation for a finding. Returns nil for pure inventory with nothing to do.
func For(in Input) *domain.Recommendation {
	switch in.Family {
	case "des", "3des", "rc4", "rc2", "blowfish":
		return &domain.Recommendation{
			Track:   "classical",
			Summary: "Replace " + in.Algorithm + " with an AEAD design (AES-256-GCM or ChaCha20-Poly1305).",
			Rationale: "Legacy cipher with inadequate key/block size; classical remediation is required regardless of PQC. " +
				"Symmetric AEAD with 256-bit keys is also the recommended post-quantum posture for bulk encryption.",
			Approach: []string{
				"Design: AEAD with unique nonces per key (random 96-bit for GCM with key rotation, or XChaCha20-Poly1305 for random nonces).",
				"Plan data re-encryption or dual-read (decrypt legacy, write new) for stored ciphertext.",
				"Manage keys in a KMS/HSM; do not derive keys from passwords without a password KDF.",
			},
			Prerequisites: []string{"Inventory of stored ciphertext and its consumers.", "Key management design for the new keys."},
			Tests:         []string{"Known-answer tests for the new AEAD.", "Tamper test: modified ciphertext/tag must be rejected.", "Migration test for legacy data (decrypt-old/encrypt-new).", "Rollback test."},
			Impact:        unknownImpact,
		}
	case "aes", "camellia", "sm4", "chacha20":
		switch in.Mode {
		case "ECB":
			return &domain.Recommendation{Track: "classical", Summary: "Replace ECB with an AEAD mode (AES-GCM / AES-GCM-SIV).",
				Rationale:     "ECB leaks plaintext patterns and provides no integrity.",
				Approach:      []string{"Switch to AES-256-GCM (or GCM-SIV where nonce misuse is a concern).", "Re-encrypt stored data or support dual-read during transition."},
				Prerequisites: []string{"Nonce management strategy.", "Inventory of data encrypted with ECB."},
				Tests:         []string{"Tamper detection test.", "Nonce uniqueness test.", "Legacy data migration test."},
				Impact:        unknownImpact}
		case "CBC", "CTR", "CFB", "OFB":
			if in.Severity == domain.SeverityInfo || in.Severity == domain.SeverityLow {
				return &domain.Recommendation{Track: "classical", Summary: "Verify encrypt-then-MAC construction; consider AEAD for new code.",
					Rationale: in.Mode + " with a MAC in the same file; integrity is likely provided but not verified by the scanner.",
					Approach:  []string{"Confirm MAC covers IV and ciphertext and is verified in constant time before decryption."},
					Tests:     []string{"Tamper test: modified IV/ciphertext must be rejected before decryption."}, Impact: unknownImpact}
			}
			return &domain.Recommendation{Track: "classical", Summary: "Confirm integrity protection or migrate to AEAD.",
				Rationale:     in.Mode + " provides confidentiality only; the scanner could not determine whether a MAC is applied.",
				Approach:      []string{"If no MAC: migrate to AES-GCM / ChaCha20-Poly1305.", "If MAC exists: confirm encrypt-then-MAC with constant-time verification."},
				Prerequisites: []string{"Code review of the encryption/decryption path."},
				Tests:         []string{"Padding-oracle / tamper test.", "Legacy data migration test if switching modes."},
				Impact:        unknownImpact}
		}
		return nil
	case "md5", "sha1":
		if in.Usage == "checksum" {
			return &domain.Recommendation{Track: "classical", Summary: "Acceptable as a non-security checksum; prefer SHA-256 where cheap.",
				Rationale: "Context suggests a non-adversarial checksum; collision attacks matter only if an attacker controls inputs.",
				Approach:  []string{"Confirm the value is not used for integrity, authentication, signatures or deduplication of untrusted input.", "Optionally move to SHA-256 / BLAKE2 for uniformity."},
				Tests:     []string{"Regression test for cache keys/ETags after the change."}, Impact: unknownImpact}
		}
		if in.Usage == "password" || in.Operation == domain.OpPasswordHash {
			return passwordRec(in.Algorithm)
		}
		return &domain.Recommendation{Track: "classical", Summary: "Replace " + in.Algorithm + " with SHA-256/SHA-384 (or SHA-3) for security uses.",
			Rationale:     "Collision resistance is broken; not acceptable for signatures, integrity or authentication.",
			Approach:      []string{"Use SHA-256 or stronger; for MACs use HMAC-SHA-256; for signatures use SHA-256+ digests.", "Version stored digests so old and new can coexist during migration."},
			Prerequisites: []string{"Identify persisted digests and external consumers (APIs, partners)."},
			Tests:         []string{"Compatibility test for persisted digests.", "Interop test with external consumers."},
			Impact:        unknownImpact}
	case "sha2", "sha3", "blake2":
		if in.Usage == "password" || in.Operation == domain.OpPasswordHash {
			return passwordRec(in.Algorithm)
		}
		return nil
	case "pbkdf2":
		if in.Severity == domain.SeverityMedium || in.Severity == domain.SeverityUnknown {
			r := passwordRec("PBKDF2")
			r.Summary = "Raise PBKDF2 iterations to OWASP guidance or migrate to Argon2id."
			return r
		}
		return nil
	case "hmac":
		if in.Severity == domain.SeverityMedium || in.Severity == domain.SeverityLow {
			return &domain.Recommendation{Track: "classical", Summary: "Migrate to HMAC-SHA-256.", Rationale: "Legacy hash inside HMAC.",
				Approach: []string{"Switch to HMAC-SHA-256 with a key of at least 256 bits; version MACs during rollout."},
				Tests:    []string{"Dual-verification during rollout.", "Interop test with consumers."}, Impact: unknownImpact}
		}
		return nil
	case "rsa", "dsa", "dh", "ec", "ecdsa", "ecdh", "x25519", "ed25519", "ecies", "ecmqv", "sm2", "gost":
		return asymmetricRec(in)
	case "bls", "bn254":
		r := asymmetricRec(in)
		r.Caveats = append(r.Caveats, "Pairing-based schemes (aggregate/threshold signatures, zk-SNARK verification) have no drop-in standardised PQC replacement; migration usually means a protocol change (e.g. hash-based or lattice-based aggregation) coordinated with the ecosystem.")
		return r
	case "prng":
		return &domain.Recommendation{Track: "classical", Summary: "Generate secrets with the platform CSPRNG.",
			Rationale: "Non-cryptographic generators are seeded predictably and their output can be reconstructed from a few samples.",
			Approach:  []string{"Use crypto.getRandomValues / crypto.randomBytes, SecureRandom, RandomNumberGenerator, secrets, random_bytes, crypto/rand.", "Invalidate tokens/OTPs/passwords issued with the weak generator."},
			Tests:     []string{"Unit test: generated values come from the CSPRNG API (mock/inject the source)."},
			Impact:    unknownImpact}
	case "static-iv":
		return &domain.Recommendation{Track: "classical", Summary: "Use a fresh random IV / unique nonce per encryption.",
			Rationale:     "Constant IVs make encryption deterministic; nonce reuse in GCM/CTR breaks confidentiality and, for GCM, integrity.",
			Approach:      []string{"Generate 12 random bytes (GCM) or a 16-byte random IV (CBC) per message and prepend it to the ciphertext.", "For high-volume GCM keys, use a counter-based nonce or AES-GCM-SIV."},
			Prerequisites: []string{"Data-format change: readers must accept the IV/nonce stored with the ciphertext; plan re-encryption of existing data."},
			Tests:         []string{"Encrypt the same plaintext twice: ciphertexts must differ.", "Decrypt data written by the previous version during migration."},
			Impact:        unknownImpact}
	case "plaintext", "k8s-aescbc":
		return &domain.Recommendation{Track: "classical", Summary: "Encrypt Secrets at rest with a KMS v2 provider.",
			Rationale:     "Secrets are stored unencrypted or with the non-recommended aescbc provider in etcd.",
			Approach:      []string{"Configure a KMS v2 provider as the first provider; keep the old provider as a read fallback.", "Rewrite all Secrets (kubectl get secrets -A -o json | kubectl replace -f -) to re-encrypt them, then remove the fallback."},
			Prerequisites: []string{"KMS plugin availability and key-rotation procedure; etcd backup before the change."},
			Tests:         []string{"Read a Secret directly from etcd: the value must start with the k8s:enc:kms:v2 prefix."},
			Impact:        unknownImpact}
	case "tls", "ssl":
		return tlsRec(in)
	case "mlkem", "mldsa", "slhdsa", "fndsa", "hybrid-kem", "stateful-hbs":
		if in.Severity == domain.SeverityLow {
			return &domain.Recommendation{Track: "pqc", Summary: "Move from pre-standard naming/implementation to the final NIST standard.",
				Rationale:     "Pre-standard Kyber/Dilithium/SPHINCS+ variants and draft hybrid codepoints are not interoperable with the final FIPS 203/204/205 algorithms.",
				Approach:      []string{"Upgrade to a library release implementing the final standard (ML-KEM / ML-DSA / SLH-DSA).", "For TLS, prefer the X25519MLKEM768 codepoint."},
				Prerequisites: commonPQCPrereqs, Tests: commonPQCTests, Impact: unknownImpact}
		}
		return nil
	}
	if in.Operation == domain.OpCertValidation {
		return &domain.Recommendation{Track: "classical", Summary: "Re-enable certificate and hostname verification.",
			Rationale: "Disabling verification allows trivial man-in-the-middle attacks regardless of the cipher in use.",
			Approach:  []string{"Remove the bypass; trust a private CA bundle explicitly if internal certificates are used.", "Gate any test-only bypass behind explicit test configuration."},
			Tests:     []string{"Negative test: connection to a host with an untrusted/mismatched certificate must fail."}, Impact: unknownImpact}
	}
	if in.Operation == domain.OpKeyMaterial {
		return &domain.Recommendation{Track: "classical", Summary: "Remove key material from the repository and rotate the key.",
			Rationale: "Private or symmetric keys in source control are exposed to everyone with read access and remain in Git history.",
			Approach:  []string{"Rotate/revoke the key and any certificates issued for it.", "Store keys in a secret manager/KMS/HSM; reference them at deploy time.", "Purge from history only after rotation (history rewrite does not undo exposure)."},
			Tests:     []string{"Verify services start with keys injected from the secret store.", "Verify the old key/certificate is revoked."}, Impact: unknownImpact}
	}
	return nil
}

func passwordRec(alg string) *domain.Recommendation {
	return &domain.Recommendation{Track: "classical", Summary: "Store passwords with Argon2id (or scrypt/bcrypt/PBKDF2 with OWASP parameters).",
		Rationale: alg + " is not a password hashing function at the parameters used; fast hashes enable offline brute force.",
		Approach: []string{
			"Use Argon2id (OWASP minimum: m=19 MiB, t=2, p=1) with a unique salt per password.",
			"Rehash on next successful login (upgrade-on-login) and track hash versions.",
		},
		Prerequisites: []string{"Hash version field in the credential store."},
		Tests:         []string{"Login works for both legacy and upgraded hashes during transition.", "Benchmark hashing latency on production hardware (target sub-second)."},
		Impact:        unknownImpact}
}

func asymmetricRec(in Input) *domain.Recommendation {
	classicalIssue := in.Severity == domain.SeverityCritical || in.Severity == domain.SeverityHigh || in.Severity == domain.SeverityMedium
	r := &domain.Recommendation{Track: "pqc", Prerequisites: commonPQCPrereqs, Tests: commonPQCTests, Impact: unknownImpact,
		Caveats: []string{
			"Do not commit to a migration date before vendor/HSM/library/protocol support and interoperability are verified.",
			"ML-KEM is for key establishment and ML-DSA/SLH-DSA are for signatures — they are not interchangeable.",
		}}
	if classicalIssue {
		r.Track = "classical"
		r.Caveats = append(r.Caveats, "Fix the classical weakness first (key size/curve/hash); the PQC migration is a separate, later track.")
	}
	switch in.Operation {
	case domain.OpKeyExchange, domain.OpKEM:
		r.Summary = "Evaluate hybrid key establishment (e.g. X25519MLKEM768) or ML-KEM (FIPS 203)."
		r.Rationale = in.Algorithm + " key establishment is PQC-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later."
		r.Approach = []string{
			"For TLS 1.3: enable the hybrid X25519MLKEM768 group where client and server stacks support it, keeping classical groups as fallback.",
			"For custom protocols: evaluate ML-KEM-768 (or hybrid KEM combiner) for key establishment.",
		}
	case domain.OpSignature:
		r.Summary = "Evaluate ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
		r.Rationale = in.Algorithm + " signatures are PQC-vulnerable; long-lived signatures (firmware, documents, roots of trust) are the priority."
		r.Approach = []string{
			"Inventory signature verifiers; plan dual-signing or composite/hybrid certificates during transition where the ecosystem supports them.",
			"Evaluate ML-DSA-65 as a general-purpose default; SLH-DSA where conservative hash-based assumptions are preferred.",
		}
	case domain.OpEncrypt:
		r.Summary = "Replace RSA encryption/key transport with ML-KEM-based (or hybrid) key establishment."
		r.Rationale = "RSA key transport is PQC-vulnerable."
		r.Approach = []string{"Move to a KEM + AEAD construction (e.g. ML-KEM-768 + AES-256-GCM), hybrid with a classical KEM during transition."}
	default:
		r.Summary = "Determine the key's usage (signature vs. key establishment), then plan ML-DSA or ML-KEM migration accordingly."
		r.Rationale = in.Algorithm + " keys are PQC-vulnerable. The scanner could not determine whether this key signs or establishes keys."
		r.Approach = []string{
			"If used for signatures: evaluate ML-DSA (FIPS 204) / SLH-DSA (FIPS 205).",
			"If used for key establishment/transport: evaluate ML-KEM (FIPS 203) or a hybrid KEM.",
		}
	}
	if in.Severity == domain.SeverityCritical || in.Severity == domain.SeverityHigh {
		r.Approach = append([]string{"Immediately increase classical strength (RSA >= 3072 / P-256+ / SHA-256+) — this is a classical vulnerability today."}, r.Approach...)
	}
	return r
}

func tlsRec(in Input) *domain.Recommendation {
	switch in.Severity {
	case domain.SeverityCritical, domain.SeverityHigh:
		return &domain.Recommendation{Track: "classical", Summary: "Require TLS 1.2+ (prefer TLS 1.3) and remove legacy protocol versions.",
			Rationale:     "Deprecated protocol versions are allowed.",
			Approach:      []string{"Set the minimum protocol to TLS 1.2; enable TLS 1.3.", "Then evaluate hybrid PQC groups (X25519MLKEM768) on TLS 1.3 endpoints."},
			Prerequisites: []string{"Client compatibility inventory (legacy clients that only speak TLS 1.0/1.1)."},
			Tests:         []string{"Handshake tests with supported clients.", "Negative test: TLS 1.0/1.1 handshake must fail.", "Rollback test."},
			Impact:        unknownImpact}
	}
	if in.PQC == domain.PQCVulnerable || in.PQC == domain.PQCUnknown {
		return &domain.Recommendation{Track: "pqc", Summary: "Plan hybrid PQC key exchange on TLS 1.3 endpoints.",
			Rationale:     "Protocol version alone does not determine PQC readiness; key-exchange groups and certificate signatures do.",
			Approach:      []string{"Enable TLS 1.3 everywhere possible.", "Enable X25519MLKEM768 where the TLS stack, load balancers and clients support it.", "Track PQC certificate (ML-DSA) availability in your PKI separately."},
			Prerequisites: commonPQCPrereqs, Tests: commonPQCTests, Impact: unknownImpact,
			Caveats: []string{"Middleboxes may mishandle larger ClientHello messages; test through the full network path."}}
	}
	return nil
}

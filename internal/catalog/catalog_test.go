package catalog

import (
	"testing"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

func TestCurveNormalisationKeepsP256AndSecp256k1Apart(t *testing.T) {
	for _, in := range []string{"secp256r1", "prime256v1", "P-256", "nistp256", "SECP256R1"} {
		if got := NormalizeCurve(in); got != "P-256" {
			t.Errorf("NormalizeCurve(%q)=%q want P-256", in, got)
		}
	}
	for _, in := range []string{"secp256k1", "SECP256K1", "ES256K"} {
		if got := NormalizeCurve(in); got != "secp256k1" {
			t.Errorf("NormalizeCurve(%q)=%q want secp256k1", in, got)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		in, family, mode, param string
		bits                    int
	}{
		{"DES/ECB/PKCS5Padding", "des", "ECB", "", 56},
		{"DESede/CBC/PKCS5Padding", "3des", "CBC", "", 168},
		{"des-ede3-cbc", "3des", "CBC", "", 168},
		{"aes-256-gcm", "aes", "GCM", "", 256},
		{"AES/GCM/NoPadding", "aes", "GCM", "", 0},
		{"RC4", "rc4", "", "", 0},
		{"Kyber768", "mlkem", "", "768", 0},
		{"ML-KEM-1024", "mlkem", "", "1024", 0},
		{"Dilithium3", "mldsa", "", "65", 0},
		{"ML-DSA-44", "mldsa", "", "44", 0},
		{"SPHINCS+-SHA2-128f", "slhdsa", "", "", 0},
		{"X25519MLKEM768", "hybrid-kem", "", "", 0},
		{"SHA256withRSA", "rsa", "", "", 0},
		{"HmacSHA256", "hmac", "", "", 0},
		{"PBKDF2WithHmacSHA1", "pbkdf2", "", "", 0},
		{"TLSv1.1", "tls", "", "", 0},
		{"VersionTLS13", "tls", "", "", 0},
		{"SSLv3", "ssl", "", "", 0},
		{"chacha20-poly1305", "chacha20", "", "", 256},
		{"frobnicate", "unknown", "", "", 0},
	}
	for _, c := range cases {
		got := Normalize(c.in)
		if got.Family != c.family || got.Mode != c.mode || got.ParamSet != c.param || (c.bits != 0 && got.Bits != c.bits) {
			t.Errorf("Normalize(%q) = %+v; want family=%s mode=%s param=%s bits=%d", c.in, got, c.family, c.mode, c.param, c.bits)
		}
	}
	if Normalize("Kyber768").LegacyName == "" {
		t.Error("Kyber768 must keep legacy name")
	}
}

func TestAxesAreIndependent(t *testing.T) {
	rsa2048 := Assess(AssessInput{Alg: Normalize("RSA"), KeyBits: 2048, BitsKnown: true})
	if rsa2048.Severity == domain.SeverityCritical || rsa2048.Severity == domain.SeverityHigh {
		t.Errorf("RSA-2048 must not be critical/high classically, got %s", rsa2048.Severity)
	}
	if rsa2048.PQC != domain.PQCVulnerable {
		t.Errorf("RSA-2048 must be PQC vulnerable")
	}
	p384 := Normalize("P-384")
	p384.Family = "ecdsa"
	a := Assess(AssessInput{Alg: p384})
	if a.PQC != domain.PQCVulnerable {
		t.Errorf("P-384 must not be considered quantum resistant, got %s", a.PQC)
	}
	if a.Severity != domain.SeverityInfo {
		t.Errorf("P-384 classical severity should be info, got %s", a.Severity)
	}
	ml := Assess(AssessInput{Alg: Normalize("ML-KEM-768")})
	if ml.PQC != domain.PQCResistantCandidate || ml.Operation != domain.OpKEM {
		t.Errorf("ML-KEM-768: %+v", ml)
	}
	unk := Assess(AssessInput{Alg: Normalize("RSA")})
	if unk.Severity != domain.SeverityUnknown {
		t.Errorf("RSA with unknown size should be unknown severity, got %s", unk.Severity)
	}
	tls13 := Assess(AssessInput{Alg: Normalize("TLSv1.3")})
	if tls13.PQC == domain.PQCResistantCandidate {
		t.Error("TLS 1.3 alone must not be PQC-ready")
	}
	cbc := Assess(AssessInput{Alg: Normalize("AES/CBC/PKCS5Padding")})
	if cbc.Severity != domain.SeverityUnknown {
		t.Errorf("CBC without integrity context must be unknown, got %s", cbc.Severity)
	}
}

func TestMD5ChecksumVsSecurity(t *testing.T) {
	md5 := Normalize("md5")
	if s := Assess(AssessInput{Alg: md5, Usage: "checksum"}).Severity; s != domain.SeverityLow {
		t.Errorf("checksum MD5 = %s", s)
	}
	if s := Assess(AssessInput{Alg: md5, Usage: "password"}).Severity; s != domain.SeverityHigh {
		t.Errorf("password MD5 = %s", s)
	}
	if s := Assess(AssessInput{Alg: md5, Usage: "unknown"}).Severity; s != domain.SeverityMedium {
		t.Errorf("unknown MD5 = %s", s)
	}
}

func TestAliasesAndExpansionFamilies(t *testing.T) {
	cases := []struct{ in, family, name, curve string }{
		{"1.2.840.10045.3.1.7", "ec", "EC", "P-256"},
		{"1.3.132.0.10", "ec", "EC", "secp256k1"},
		{"1.3.101.112", "ed25519", "Ed25519", "Ed25519"},
		{"2.16.840.1.101.3.4.4.2", "mlkem", "ML-KEM", ""},
		{"ES256", "ecdsa", "ECDSA", "P-256"},
		{"ES256K", "ecdsa", "ECDSA", "secp256k1"},
		{"RS256", "rsa", "RSA", ""},
		{"HS256", "hmac", "HMAC", ""},
		{"CKM_ECDSA_SHA256", "ecdsa", "ECDSA", ""},
		{"CKM_EC_EDWARDS_KEY_PAIR_GEN", "ed25519", "EdDSA", ""},
		{"CKM_ECMQV_DERIVE", "ecmqv", "ECMQV", ""},
		{"CKM_DES3_CBC", "3des", "3DES", ""},
		{"ECC_NIST_P384", "ec", "EC", "P-384"},
		{"ECC_SECG_P256K1", "ec", "EC", "secp256k1"},
		{"EC_SIGN_P256_SHA256", "ecdsa", "ECDSA", "P-256"},
		{"RSA_SIGN_PKCS1_2048_SHA256", "rsa", "RSA", ""},
		{"NID_X9_62_prime256v1", "ec", "EC", "P-256"},
		{"NID_brainpoolP224r1", "ec", "EC", "brainpoolP224r1"},
		{"NIST256p", "ec", "EC", "P-256"},
		{"XDH", "x25519", "XDH", ""},
		{"ECIES", "ecies", "ECIES", ""},
		{"SM2", "sm2", "SM2", "SM2"},
		{"ECGOST3410", "gost", "GOST R 34.10", ""},
		{"NID_id_GostR3410_2012_256", "gost", "GOST R 34.10", ""},
		{"BLS12-381", "bls", "BLS12-381", "BLS12-381"},
		{"alt_bn128", "bn254", "BN254", "BN254"},
		{"HQC-128", "pqc-other", "HQC", ""},
		{"ssh-rsa", "rsa", "RSA", ""},
		{"ecdsa-sha2-nistp384", "ecdsa", "ECDSA", "P-384"},
		{"diffie-hellman-group1-sha1", "dh", "DH", ""},
		{"curve25519-sha256@libssh.org", "x25519", "X25519", "X25519"},
		{"mlkem768x25519-sha256", "hybrid-kem", "X25519MLKEM768", ""},
		{"aes256-gcm@openssh.com", "aes", "AES", ""},
		{"hmac-sha2-256-etm@openssh.com", "hmac", "HMAC", ""},
		{"paramiko RSAKey", "unknown", "", ""},
	}
	for _, c := range cases[:len(cases)-1] {
		got := Normalize(c.in)
		if got.Family != c.family || got.Name != c.name || got.Curve != c.curve {
			t.Errorf("Normalize(%q) = family=%s name=%s curve=%s; want %s/%s/%s", c.in, got.Family, got.Name, got.Curve, c.family, c.name, c.curve)
		}
	}
	if h := Normalize("hmac-sha2-256-etm@openssh.com").Hash; h != "SHA-256" {
		t.Errorf("ssh mac hash %q", h)
	}
	if b := Normalize("diffie-hellman-group1-sha1").Bits; b != 1024 {
		t.Errorf("group1 bits %d", b)
	}
	if s := Assess(AssessInput{Alg: Normalize("ssh-rsa")}).Severity; s != domain.SeverityHigh {
		t.Errorf("ssh-rsa (SHA-1 signatures) should be high, got %s", s)
	}
	if s := Assess(AssessInput{Alg: Normalize("alt_bn128")}).Severity; s != domain.SeverityMedium {
		t.Errorf("BN254 should be medium, got %s", s)
	}
}

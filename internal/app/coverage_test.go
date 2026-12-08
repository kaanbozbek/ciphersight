package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// TestCurveAndSchemeCoverageMatrix pins detection of the elliptic-curve, national (SM2/GOST) and
// pairing-curve (BLS12-381/BN254) terms across languages. See docs/coverage.md for the matrix.
func TestCurveAndSchemeCoverageMatrix(t *testing.T) {
	root, err := filepath.Abs("../../testdata/fixtures/curve-coverage")
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc(t).ScanCurrent(context.Background(), root, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		path  string
		line  int
		rule  string
		alg   string
		param string // prefix of Parameter
	}{
		{"c/a.c", 3, "CL-C-EC-001", "EC", "P-192"},
		{"c/a.c", 4, "CL-C-EC-001", "EC", "secp256k1"},
		{"c/a.c", 5, "CL-C-EC-001", "EC", "brainpoolP256r1"},
		{"c/a.c", 6, "CL-C-PKEY-001", "Ed448", ""},
		{"c/a.c", 7, "CL-C-PKEY-001", "X448", ""},
		{"c/a.c", 8, "CL-C-PKEY-001", "SM2", ""},
		{"c/a.c", 9, "CL-SODIUM-001", "Ed25519", ""},
		{"c/a.c", 10, "CL-C-NATIONAL-001", "BLS12-381", ""},
		{"c/a.c", 11, "CL-C-NATIONAL-001", "GOST R 34.10", "2012"},
		{"c/a.c", 12, "CL-C-NATIONAL-001", "BN254", ""},
		{"c/a.c", 13, "CL-C-EC-001", "EC", "P-521"},
		{"config/certs/brainpool.crt", 1, "CL-CERT-001", "EC", "brainpoolP384r1"},
		{"config/certs/ed448.crt", 1, "CL-CERT-001", "Ed448", ""},
		{"config/certs/sm2.crt", 1, "CL-CERT-001", "SM2", ""},
		{"config/certs/x448.pub", 1, "CL-KEY-002", "X448", ""},
		{"config/authorized_keys", 1, "CL-SSH-KEY-001", "Ed25519", ""},
		{"config/oids.json", 2, "CL-OID-001", "SM2", ""},
		{"config/oids.json", 3, "CL-OID-001", "GOST R 34.10", "2012"},
		{"config/oids.json", 4, "CL-OID-001", "EC", "brainpoolP384r1"},
		{"config/sshd_config", 1, "CL-SSH-KEX-001", "X25519", ""},
		{"config/sshd_config", 1, "CL-SSH-KEX-001", "ECDH", "P-521"},
		{"config/sshd_config", 2, "CL-SSH-HOSTKEY-001", "Ed25519", ""},
		{"config/sshd_config", 2, "CL-SSH-HOSTKEY-001", "ECDSA", "P-384"},
		{"dotnet/A.cs", 13, "CL-PAIRING-001", "BLS12-381", ""},
		{"dotnet/A.cs", 14, "CL-PAIRING-001", "BN254", ""},
		{"java/A.java", 26, "CL-PAIRING-001", "BLS12-381", ""},
		{"java/A.java", 27, "CL-PAIRING-001", "BN254", ""},
		{"config/jwks.json", 1, "CL-JWK-001", "Ed448", ""},
		{"config/nginx.conf", 1, "CL-CONF-GROUPS-001", "ECDH", "groups: secp384r1"},
		{"dotnet/A.cs", 5, "CL-NET-EC-001", "ECDSA", "P-521"},
		{"dotnet/A.cs", 6, "CL-NET-EC-001", "ECDH", "brainpoolP384r1"},
		{"dotnet/A.cs", 7, "CL-NET-EC-001", "ECDSA", "secp256k1"},
		{"dotnet/A.cs", 8, "CL-BC-001", "Ed25519", ""},
		{"dotnet/A.cs", 9, "CL-BC-001", "SM2", ""},
		{"java/A.java", 8, "CL-JAVA-SIG-001", "ECDSA", "SHA-256"},
		{"java/A.java", 9, "CL-JAVA-CIPHER-001", "ECIES", ""},
		{"java/A.java", 10, "CL-JAVA-KA-001", "ECMQV", ""},
		{"java/A.java", 11, "CL-JAVA-SIG-001", "Ed25519", ""},
		{"java/A.java", 12, "CL-JAVA-SIG-001", "Ed448", ""},
		{"java/A.java", 13, "CL-JAVA-KA-001", "X25519", ""},
		{"java/A.java", 14, "CL-JAVA-KA-001", "X448", ""},
		{"java/A.java", 15, "CL-JAVA-ECSPEC-001", "EC", "P-192"},
		{"java/A.java", 16, "CL-JAVA-ECSPEC-001", "EC", "P-224"},
		{"java/A.java", 17, "CL-JAVA-ECSPEC-001", "EC", "P-521"},
		{"java/A.java", 18, "CL-JAVA-ECSPEC-001", "EC", "secp256k1"},
		{"java/A.java", 19, "CL-BC-001", "EC", "brainpoolP512r1"},
		{"java/A.java", 20, "CL-BC-001", "SM2", ""},
		{"java/A.java", 21, "CL-BC-001", "GOST R 34.10", "2001"},
		{"java/A.java", 22, "CL-BC-001", "ECMQV", ""},
		{"java/A.java", 23, "CL-BC-001", "ECIES", ""},
		{"js/a.js", 3, "CL-JS-EC-001", "EC", "P-192"},
		{"js/a.js", 4, "CL-NATL-001", "BLS12-381", ""},
		{"js/a.js", 5, "CL-NATL-001", "BN254", ""},
		{"js/a.js", 6, "CL-NATL-001", "SM2", ""},
		{"js/a.js", 7, "CL-JS-KEYGEN-001", "EC", "P-521"},
		{"js/a.js", 8, "CL-JS-KEYGEN-001", "Ed448", ""},
		{"js/a.js", 9, "CL-JS-KEYGEN-001", "X448", ""},
		{"js/a.js", 10, "CL-JS-EC-001", "ECIES", ""},
		{"python/a.py", 5, "CL-PY-NACL-001", "ECIES", ""},
		{"python/a.py", 6, "CL-NATL-001", "SM2", ""},
		{"python/a.py", 7, "CL-NATL-001", "GOST R 34.10", "2012"},
		{"python/a.py", 8, "CL-NATL-001", "BLS12-381", ""},
		{"python/a.py", 9, "CL-NATL-001", "BN254", ""},
		{"python/a.py", 10, "CL-PY-EC-001", "EC", "P-192"},
		{"python/a.py", 11, "CL-PY-EC-001", "EC", "P-521"},
		{"python/a.py", 12, "CL-PY-EC-001", "EC", "brainpoolP512r1"},
		{"python/a.py", 13, "CL-PY-ECX-001", "ECDSA", "SHA-256"},
		{"python/a.py", 14, "CL-PY-EDX-001", "Ed448", ""},
		{"python/a.py", 15, "CL-PY-EDX-001", "X448", ""},
		{"python/a.py", 16, "CL-PY-ECDSA-LIB-001", "ECDSA", "secp256k1"},
	}
	for _, w := range want {
		ok := false
		for _, f := range out.Findings {
			if f.Location.Path == w.path && f.Location.Line == w.line && f.RuleID == w.rule && f.Algorithm == w.alg && strings.HasPrefix(f.Parameter, w.param) {
				ok = true
				if f.PQCStatus != domain.PQCVulnerable {
					t.Errorf("%s:%d %s: classical public-key scheme must be PQC-vulnerable, got %s", w.path, w.line, w.alg, f.PQCStatus)
				}
				break
			}
		}
		if !ok {
			t.Errorf("missing %s:%d %s %s %q", w.path, w.line, w.rule, w.alg, w.param)
		}
	}
	if n := len(out.Coverage.Unsupported); n != 0 {
		t.Errorf("certificates/keys on curves unsupported by crypto/x509 must still be inventoried, got unsupported: %+v", out.Coverage.Unsupported)
	}
	// A hybrid SSH key exchange is a resistant candidate, never "vulnerable" and never claimed as quantum-safe.
	hybrid := false
	for _, f := range out.Findings {
		if f.Location.Path == "config/sshd_config" && f.Algorithm == "X25519MLKEM768" {
			hybrid = f.PQCStatus == domain.PQCResistantCandidate
		}
	}
	if !hybrid {
		t.Error("mlkem768x25519-sha256 not reported as a PQC resistant candidate")
	}
	// Severity anchors: P-192 is below current minimums; P-521, secp256k1 and Brainpool are not weak classically.
	for _, f := range out.Findings {
		switch f.Parameter {
		case "P-192":
			if f.Severity != domain.SeverityHigh {
				t.Errorf("%s:%d P-192 severity %s, want high", f.Location.Path, f.Location.Line, f.Severity)
			}
		case "P-521", "secp256k1", "brainpoolP512r1":
			if f.Severity != domain.SeverityInfo {
				t.Errorf("%s:%d %s severity %s, want info", f.Location.Path, f.Location.Line, f.Parameter, f.Severity)
			}
		}
	}
}

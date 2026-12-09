package redact

import (
	"strings"
	"testing"
)

func TestEvidenceRedactsSecrets(t *testing.T) {
	cases := []struct{ in, mustNot string }{
		{`password = "hunter2-very-secret"`, "hunter2"},
		{`db_password: hunter2`, "hunter2"},
		{`{"api_key": "abcd1234efgh5678"}`, "abcd1234efgh5678"},
		{`Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig12345`, "eyJhbGci"},
		{`aws = "AKIAIOSFODNN7EXAMPLE"`, "AKIAIOSFODNN7EXAMPLE"},
		{`url = "https://user:s3cr3tpass@git.example.com/repo.git"`, "s3cr3tpass"},
		{`-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEAx9`, "MIIEowIBAAKCAQEAx9"},
		{`key = "0123456789abcdef0123456789abcdef01"`, "0123456789abcdef0123456789abcdef01"},
		{`blob = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1L7VLPHCgcBIjANBgk"`, "MIIBIjANBgkqhkiG9w0"},
	}
	for _, c := range cases {
		out := Evidence(c.in)
		if strings.Contains(out, c.mustNot) {
			t.Errorf("Evidence(%q) = %q still contains %q", c.in, out, c.mustNot)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("Evidence(%q) = %q has no mask", c.in, out)
		}
	}
}

func TestEvidenceKeepsCode(t *testing.T) {
	keep := []string{
		`private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)`,
		`MessageDigest md = MessageDigest.getInstance("MD5");`,
		`import java.security.MessageDigest`,
		`token = generateToken()`,
		`h := md5.New()`,
		`path = "src/main/java/com/example/security/crypto/util"`,
	}
	for _, k := range keep {
		if out := Evidence(k); out != k {
			t.Errorf("Evidence(%q) changed to %q", k, out)
		}
	}
}

func TestEvidenceTruncates(t *testing.T) {
	out := Evidence(strings.Repeat("x ", 500))
	if len([]rune(out)) > MaxEvidence+1 {
		t.Fatalf("not truncated: %d", len([]rune(out)))
	}
}

func TestSanitizeOrigin(t *testing.T) {
	got := SanitizeOrigin("https://user:tok@github.com/org/repo.git?x=1#frag")
	if got != "https://github.com/org/repo.git" {
		t.Fatalf("got %q", got)
	}
}

func TestLiterals(t *testing.T) {
	for in, want := range map[string]string{
		`new SecretKeySpec("0123456789abcdef".getBytes(), "AES")`: `new SecretKeySpec([REDACTED].getBytes(), [REDACTED])`,
		`byte[] iv = new byte[] { 0x01, 0x02, 0x03 };`:            `byte[] iv = new byte[] [REDACTED];`,
		`key = b'sixteen byte key'`:                               `key = b[REDACTED]`,
		`aes.NewCipher([]byte("k3y-material-123"))`:               `aes.NewCipher([]byte([REDACTED]))`,
		`const key = [0x2b, 0x7e, 0x15, 0x16];`:                   `const key = [REDACTED];`,
	} {
		if got := Literals(in); got != want {
			t.Errorf("Literals(%q) = %q, want %q", in, got, want)
		}
	}
}

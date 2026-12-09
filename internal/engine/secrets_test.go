package engine

import (
	"strings"
	"testing"
)

// Secret material matched by key/IV rules must not appear in the evidence of ANY finding, including other
// rules that fire on the same line (e.g. the language cipher rule).
func TestSecretLiteralsNeverInEvidence(t *testing.T) {
	e := testEngine(t)
	cases := map[string]string{
		"c.js":            "const c = crypto.createCipheriv('aes-256-cbc', 'a-very-secret-key-of-32-bytes!!', iv);\n",
		"c.py":            "cipher = AES.new(b\"sixteen byte key\", AES.MODE_ECB)\n",
		"C.java":          "SecretKeySpec k = new SecretKeySpec(\"0123456789abcdef\".getBytes(), \"AES\");\n",
		"vpn/wg0.conf":    "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.1/24\n",
		"keys/signer.asc": pgpPrivateFixture,
	}
	secrets := []string{"a-very-secret-key", "sixteen byte key", "0123456789abcdef", "yAnz5TF", "lQHYBG"}
	for path, content := range cases {
		res := e.AnalyzeFile(path, []byte(content))
		if len(res.Findings) == 0 {
			t.Errorf("%s: expected findings", path)
		}
		for _, f := range res.Findings {
			for _, s := range secrets {
				if strings.Contains(f.EvidenceRedacted, s) || strings.Contains(f.Parameter, s) {
					t.Errorf("%s %s leaks %q in evidence %q", path, f.RuleID, s, f.EvidenceRedacted)
				}
			}
		}
	}
}

// Synthetic armored block: only the header and the first base64 line matter for detection.
const pgpPrivateFixture = `-----BEGIN PGP PRIVATE KEY BLOCK-----

lQHYBGdSyntheticFixtureNotARealKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
=abcd
-----END PGP PRIVATE KEY BLOCK-----
`

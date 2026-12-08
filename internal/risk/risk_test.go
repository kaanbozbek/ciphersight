package risk

import (
	"testing"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

func TestScope(t *testing.T) {
	cases := map[string]domain.Scope{
		"app/crypto.py":                          domain.ScopeProduction,
		"src/main/java/com/example/Crypto.java":  domain.ScopeProduction,
		"src/test/java/com/acme/CryptoTest.java": domain.ScopeTest,
		"pkg/x_test.go":                          domain.ScopeTest,
		"tests/test_crypto.py":                   domain.ScopeTest,
		"web/a.spec.ts":                          domain.ScopeTest,
		"docs/guide.md":                          domain.ScopeDocs,
		"examples/demo.py":                       domain.ScopeExample,
		"example/main.go":                        domain.ScopeExample,
		"vendor/lib/md5.go":                      domain.ScopeVendor,
		"node_modules/x/index.js":                domain.ScopeVendor,
	}
	for p, want := range cases {
		if got := Scope(p); got != want {
			t.Errorf("Scope(%q)=%s want %s", p, got, want)
		}
	}
}

func TestUsage(t *testing.T) {
	if u := Usage("", "def store_password(pw):\n  return md5(pw)"); u != "password" {
		t.Errorf("password usage: %s", u)
	}
	if u := Usage("", "etag = md5(body)"); u != "checksum" {
		t.Errorf("checksum usage: %s", u)
	}
	if u := Usage("", "sig = sha1(token)"); u != "security" {
		t.Errorf("security usage: %s", u)
	}
	if u := Usage("", "x = md5(data)"); u != "unknown" {
		t.Errorf("unknown usage: %s", u)
	}
}

func TestAdjust(t *testing.T) {
	if s, _ := Adjust(Input{Severity: domain.SeverityHigh, Scope: domain.ScopeTest, Confidence: domain.ConfidenceHigh}); s != domain.SeverityInfo {
		t.Errorf("test scope should be info, got %s", s)
	}
	if s, _ := Adjust(Input{Severity: domain.SeverityCritical, Scope: domain.ScopeProduction, Confidence: domain.ConfidenceLow}); s != domain.SeverityMedium {
		t.Errorf("low confidence should cap at medium, got %s", s)
	}
	if s, _ := Adjust(Input{Severity: domain.SeverityUnknown, Scope: domain.ScopeProduction, Confidence: domain.ConfidenceHigh, Mode: "CBC", FileHasMAC: true}); s != domain.SeverityLow {
		t.Errorf("CBC with MAC should be low, got %s", s)
	}
	if s, _ := Adjust(Input{Severity: domain.SeverityUnknown, Scope: domain.ScopeProduction, Confidence: domain.ConfidenceHigh, Mode: "CBC"}); s != domain.SeverityUnknown {
		t.Errorf("CBC without MAC stays unknown, got %s", s)
	}
}

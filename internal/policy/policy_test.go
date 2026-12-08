package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	policiesfs "github.com/kaanbozbek/ciphersight/policies"
)

func TestBuiltinPoliciesValid(t *testing.T) {
	ps, err := LoadDir(policiesfs.FS, "builtin")
	if err != nil || len(ps) < 2 {
		t.Fatalf("%v %d", err, len(ps))
	}
}

func TestValidationRequiresExceptionReasonAndExpiry(t *testing.T) {
	_, err := Parse([]byte("id: p\nversion: 1\nexceptions:\n  - id: E1\n    rule_id: X\n    reason: ''\n    expires: soon\n"), "t")
	if err == nil || !strings.Contains(err.Error(), "reason") || !strings.Contains(err.Error(), "expires") {
		t.Fatalf("expected validation errors, got %v", err)
	}
}

func TestConstraintsAndExceptions(t *testing.T) {
	p, err := Parse([]byte(`id: org
version: 2
constraints:
  fail_on_severity: high
  min_rsa_bits: 3072
  min_tls_version: "1.2"
  required_ec_curves: [P-384]
  forbidden_in_security_context: [MD5]
  ignore_scopes: [test]
exceptions:
  - id: EX1
    rule_id: CL-A-001
    path_glob: "legacy/**"
    reason: accepted until decommissioned
    expires: "2027-01-01"
  - id: EX2
    rule_id: CL-B-001
    reason: expired one
    expires: "2020-01-01"
`), "t")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(rule, path, fam string, bits int, sev domain.Severity, facts map[string]string, usage string) domain.Finding {
		if facts == nil {
			facts = map[string]string{}
		}
		facts["family"] = fam
		return domain.Finding{RuleID: rule, Fingerprint: rule + path, Location: domain.Location{Path: path}, KeyBits: bits, KeyBitsKnown: bits > 0, Severity: sev,
			Facts: facts, Usage: usage, Scope: domain.ScopeProduction, Operation: domain.OpProtocol, Algorithm: strings.ToUpper(fam)}
	}
	fs := []domain.Finding{
		mk("CL-R-001", "a.go", "rsa", 2048, domain.SeverityLow, nil, ""),
		mk("CL-T-001", "n.conf", "tls", 0, domain.SeverityHigh, map[string]string{"protocol_version": "1.0"}, ""),
		mk("CL-E-001", "e.py", "ec", 256, domain.SeverityInfo, map[string]string{"curve": "P-256"}, ""),
		mk("CL-M-001", "c.py", "md5", 0, domain.SeverityLow, nil, "checksum"),
		mk("CL-A-001", "legacy/x.py", "des", 0, domain.SeverityHigh, nil, ""),
		mk("CL-B-001", "y.py", "des", 0, domain.SeverityHigh, nil, ""),
	}
	fs[3].Algorithm = "MD5"
	res := p.Evaluate(fs, nil, "", time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), nil)
	cons := func(f domain.Finding) string {
		var c []string
		for _, v := range f.Violations {
			c = append(c, v.Constraint)
		}
		return strings.Join(c, ",")
	}
	if cons(fs[0]) != "min_rsa_bits" || !strings.Contains(cons(fs[1]), "min_tls_version") || cons(fs[2]) != "required_ec_curves" || cons(fs[3]) != "" {
		t.Fatalf("violations: %q %q %q %q", cons(fs[0]), cons(fs[1]), cons(fs[2]), cons(fs[3]))
	}
	if !fs[4].Suppressed || fs[5].Suppressed {
		t.Fatal("active exception must suppress; expired exception must not")
	}
	if res.Outcome != "fail" || res.Suppressed != 1 || len(res.ExpiredExceptions) != 1 {
		t.Fatalf("result %+v", res)
	}
	// gate only new findings
	res2 := p.Evaluate(fs, nil, "", time.Now(), func(f *domain.Finding) bool { return false })
	if res2.Outcome != "pass" {
		t.Fatal("gate scope should exclude non-new findings")
	}
}

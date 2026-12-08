package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
	rulesfs "github.com/kaanbozbek/ciphersight/rules"
)

func loadPack(t testing.TB) *rules.Pack {
	t.Helper()
	p, err := rules.Load(rulesfs.FS)
	if err != nil {
		t.Fatalf("load rule pack: %v", err)
	}
	return p
}

func testEngine(t testing.TB) *Engine {
	e := New(loadPack(t))
	e.Now = func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) }
	return e
}

func describe(fs []domain.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "  %s L%d alg=%s param=%q bits=%d sev=%s pqc=%s conf=%s\n", f.RuleID, f.Location.Line, f.Algorithm, f.Parameter, f.KeyBits, f.Severity, f.PQCStatus, f.Confidence)
	}
	return b.String()
}

// TestRulePackSelfTests runs every rule's inline positive and negative examples through the full engine.
func TestRulePackSelfTests(t *testing.T) {
	e := testEngine(t)
	for _, r := range e.Pack.Rules {
		r := r
		t.Run(r.ID, func(t *testing.T) {
			for i, tc := range r.Tests.Positive {
				res := e.AnalyzeFile(tc.File, []byte(tc.Content))
				var hit *domain.Finding
				for j := range res.Findings {
					if res.Findings[j].RuleID == r.ID {
						hit = &res.Findings[j]
						break
					}
				}
				if hit == nil {
					t.Errorf("positive[%d] (%s): rule did not fire; findings:\n%s", i, tc.File, describe(res.Findings))
					continue
				}
				if tc.ExpectAlgorithm != "" && hit.Algorithm != tc.ExpectAlgorithm {
					t.Errorf("positive[%d]: algorithm=%q want %q", i, hit.Algorithm, tc.ExpectAlgorithm)
				}
				if tc.ExpectSeverity != "" && string(hit.Severity) != tc.ExpectSeverity {
					t.Errorf("positive[%d]: severity=%q want %q (rationale: %v)", i, hit.Severity, tc.ExpectSeverity, hit.Rationale)
				}
				if tc.ExpectPQC != "" && string(hit.PQCStatus) != tc.ExpectPQC {
					t.Errorf("positive[%d]: pqc=%q want %q", i, hit.PQCStatus, tc.ExpectPQC)
				}
				if tc.ExpectKeyBits != 0 && hit.KeyBits != tc.ExpectKeyBits {
					t.Errorf("positive[%d]: key_bits=%d want %d", i, hit.KeyBits, tc.ExpectKeyBits)
				}
				if tc.ExpectParameter != "" && !strings.Contains(hit.Parameter, tc.ExpectParameter) {
					t.Errorf("positive[%d]: parameter=%q want contains %q", i, hit.Parameter, tc.ExpectParameter)
				}
			}
			for i, tc := range r.Tests.Negative {
				res := e.AnalyzeFile(tc.File, []byte(tc.Content))
				for _, f := range res.Findings {
					if f.RuleID == r.ID {
						t.Errorf("negative[%d] (%s): rule fired unexpectedly at line %d: %s", i, tc.File, f.Location.Line, f.EvidenceRedacted)
					}
				}
			}
		})
	}
}

func TestEveryRuleHasPositiveAndNegative(t *testing.T) {
	for _, r := range loadPack(t).Rules {
		if len(r.Tests.Positive) == 0 || len(r.Tests.Negative) == 0 {
			t.Errorf("%s: missing tests", r.ID)
		}
	}
}

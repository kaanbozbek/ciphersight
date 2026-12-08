package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/rules"
)

// SelfTest runs every rule's inline positive/negative tests through the full engine and returns the number
// of failures. It is used by `ciphersight rules test` (rule authoring) and the unit test suite.
func SelfTest(pack *rules.Pack, report func(string)) int {
	e := New(pack)
	e.Now = func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) }
	failed := 0
	fail := func(format string, a ...any) {
		failed++
		if report != nil {
			report(fmt.Sprintf(format, a...))
		}
	}
	for _, r := range pack.Rules {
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
				fail("%s positive[%d] (%s): rule did not fire", r.ID, i, tc.File)
				continue
			}
			if tc.ExpectAlgorithm != "" && hit.Algorithm != tc.ExpectAlgorithm {
				fail("%s positive[%d]: algorithm=%q want %q", r.ID, i, hit.Algorithm, tc.ExpectAlgorithm)
			}
			if tc.ExpectSeverity != "" && string(hit.Severity) != tc.ExpectSeverity {
				fail("%s positive[%d]: severity=%q want %q (%v)", r.ID, i, hit.Severity, tc.ExpectSeverity, hit.Rationale)
			}
			if tc.ExpectPQC != "" && string(hit.PQCStatus) != tc.ExpectPQC {
				fail("%s positive[%d]: pqc=%q want %q", r.ID, i, hit.PQCStatus, tc.ExpectPQC)
			}
			if tc.ExpectKeyBits != 0 && hit.KeyBits != tc.ExpectKeyBits {
				fail("%s positive[%d]: key_bits=%d want %d", r.ID, i, hit.KeyBits, tc.ExpectKeyBits)
			}
			if tc.ExpectParameter != "" && !strings.Contains(hit.Parameter, tc.ExpectParameter) {
				fail("%s positive[%d]: parameter=%q want contains %q", r.ID, i, hit.Parameter, tc.ExpectParameter)
			}
		}
		for i, tc := range r.Tests.Negative {
			res := e.AnalyzeFile(tc.File, []byte(tc.Content))
			for _, f := range res.Findings {
				if f.RuleID == r.ID {
					fail("%s negative[%d] (%s): fired unexpectedly at line %d", r.ID, i, tc.File, f.Location.Line)
				}
			}
		}
	}
	return failed
}

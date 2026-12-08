// Package report builds the canonical JSON report, the self-contained HTML report, SARIF and CBOM exports,
// and shared aggregations (inventory, migration backlog, summary) used by the API.
package report

import (
	"sort"
	"strconv"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// Summary counts findings across the independent axes.
type Summary struct {
	Active            int            `json:"active"`
	Suppressed        int            `json:"suppressed"`
	Historical        int            `json:"historical_resolved"`
	BySeverity        map[string]int `json:"by_severity"`
	ByPQC             map[string]int `json:"by_pqc_status"`
	ByConfidence      map[string]int `json:"by_confidence"`
	ByScope           map[string]int `json:"by_scope"`
	ByAlgorithm       map[string]int `json:"by_algorithm"`
	HighCritical      int            `json:"high_critical_classical"`
	PQCMigrationItems int            `json:"pqc_migration_items"`
	UnknownSeverity   int            `json:"unknown_severity"`
	PolicyViolations  int            `json:"policy_violations"`
	// PQC exposure is reported with its denominator: share of asymmetric/protocol items assessed.
	PQCExposure PQCExposure `json:"pqc_exposure"`
}

// PQCExposure avoids presenting PQC coverage as a risk score: it shows counts and the denominator.
type PQCExposure struct {
	Denominator        int `json:"denominator"` // active findings where PQC applies (status != not_applicable)
	Vulnerable         int `json:"vulnerable"`
	ResistantCandidate int `json:"resistant_candidate"`
	Unknown            int `json:"unknown"`
}

// Summarize computes a summary of active (non-suppressed) findings.
func Summarize(active, historical []domain.Finding) Summary {
	s := Summary{BySeverity: map[string]int{}, ByPQC: map[string]int{}, ByConfidence: map[string]int{}, ByScope: map[string]int{}, ByAlgorithm: map[string]int{}}
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		s.BySeverity[sev] = 0
	}
	for _, p := range []string{"vulnerable", "resistant_candidate", "not_applicable", "unknown"} {
		s.ByPQC[p] = 0
	}
	for _, f := range active {
		if f.Suppressed || !f.Lifecycle.IsActive() && f.Lifecycle != "" {
			if f.Suppressed {
				s.Suppressed++
			}
			continue
		}
		s.Active++
		s.BySeverity[string(f.Severity)]++
		s.ByPQC[string(f.PQCStatus)]++
		s.ByConfidence[string(f.Confidence)]++
		s.ByScope[string(f.Scope)]++
		s.ByAlgorithm[f.Algorithm]++
		if f.Severity == domain.SeverityHigh || f.Severity == domain.SeverityCritical {
			s.HighCritical++
		}
		if f.Severity == domain.SeverityUnknown {
			s.UnknownSeverity++
		}
		if f.PQCStatus == domain.PQCVulnerable {
			s.PQCMigrationItems++
		}
		if len(f.Violations) > 0 {
			s.PolicyViolations++
		}
		switch f.PQCStatus {
		case domain.PQCVulnerable:
			s.PQCExposure.Vulnerable++
			s.PQCExposure.Denominator++
		case domain.PQCResistantCandidate:
			s.PQCExposure.ResistantCandidate++
			s.PQCExposure.Denominator++
		case domain.PQCUnknown:
			s.PQCExposure.Unknown++
			s.PQCExposure.Denominator++
		}
	}
	s.Historical = len(historical)
	return s
}

// InventoryItem is an aggregated crypto asset. An inventory entry is not, by itself, a risk.
type InventoryItem struct {
	Key          string         `json:"key"`
	Algorithm    string         `json:"algorithm"`
	Primitive    string         `json:"primitive"`
	Operation    string         `json:"operation"`
	KeyBits      int            `json:"key_bits"`
	KeyBitsKnown bool           `json:"key_bits_known"`
	Parameter    string         `json:"parameter"`
	Count        int            `json:"count"`
	Files        int            `json:"files"`
	Repositories map[string]int `json:"repositories"`
	PQCStatus    string         `json:"pqc_status"`
	WorstSev     string         `json:"worst_severity"`
	Unknown      int            `json:"unknown_parameters"`
}

func paramGroup(f domain.Finding) string {
	if f.Facts != nil {
		for _, k := range []string{"curve", "param_set", "protocol_version", "mode", "hash"} {
			if v := f.Facts[k]; v != "" {
				return v
			}
		}
	}
	return ""
}

// Inventory groups active findings by algorithm/primitive/key size/operation/parameter.
func Inventory(fs []domain.Finding, repoName func(string) string) []InventoryItem {
	m := map[string]*InventoryItem{}
	files := map[string]map[string]bool{}
	for _, f := range fs {
		if f.Suppressed || (f.Lifecycle != "" && !f.Lifecycle.IsActive()) {
			continue
		}
		pg := paramGroup(f)
		bits := ""
		if f.KeyBitsKnown {
			bits = strconv.Itoa(f.KeyBits)
		}
		k := strings.Join([]string{f.Algorithm, f.Primitive, string(f.Operation), bits, pg}, "|")
		it, ok := m[k]
		if !ok {
			it = &InventoryItem{Key: k, Algorithm: f.Algorithm, Primitive: f.Primitive, Operation: string(f.Operation), KeyBits: f.KeyBits, KeyBitsKnown: f.KeyBitsKnown,
				Parameter: pg, Repositories: map[string]int{}, PQCStatus: string(f.PQCStatus), WorstSev: string(f.Severity)}
			m[k] = it
			files[k] = map[string]bool{}
		}
		it.Count++
		files[k][f.RepoID+"/"+f.Location.Path] = true
		rn := f.RepoID
		if repoName != nil {
			rn = repoName(f.RepoID)
		}
		it.Repositories[rn]++
		if domain.SeverityRank(f.Severity) > domain.SeverityRank(domain.Severity(it.WorstSev)) {
			it.WorstSev = string(f.Severity)
		}
		if !f.KeyBitsKnown && needsBits(f) || f.Algorithm == "unknown" {
			it.Unknown++
		}
		if it.PQCStatus != string(f.PQCStatus) {
			it.PQCStatus = "mixed"
		}
	}
	out := make([]InventoryItem, 0, len(m))
	for k, it := range m {
		it.Files = len(files[k])
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func needsBits(f domain.Finding) bool {
	switch f.Facts["family"] {
	case "rsa", "dh", "dsa":
		return true
	}
	return false
}

// BacklogItem groups migration work by repository, track and operation.
type BacklogItem struct {
	GroupKey       string   `json:"group_key"`
	RepoID         string   `json:"repo_id"`
	Track          string   `json:"track"` // classical | pqc
	Operation      string   `json:"operation"`
	Algorithm      string   `json:"algorithm"`
	Count          int      `json:"active_findings"`
	WorstSeverity  string   `json:"worst_severity"`
	PQCStatus      string   `json:"pqc_status"`
	Summary        string   `json:"summary"`
	Approach       []string `json:"approach"`
	Prerequisites  []string `json:"prerequisites"`
	Tests          []string `json:"tests"`
	Caveats        []string `json:"caveats"`
	Impact         string   `json:"impact"`
	SampleLocation []string `json:"sample_locations"`
	FindingIDs     []string `json:"finding_ids"`
}

// GroupKey builds the backlog key used to attach planner state.
func GroupKey(repoID, track, op, alg string) string {
	return repoID + "|" + track + "|" + op + "|" + alg
}

// Backlog builds the migration backlog from active findings with recommendations.
func Backlog(fs []domain.Finding) []BacklogItem {
	m := map[string]*BacklogItem{}
	for _, f := range fs {
		if f.Suppressed || (f.Lifecycle != "" && !f.Lifecycle.IsActive()) || f.Recommendation == nil || f.Scope != domain.ScopeProduction && f.Scope != domain.ScopeVendor {
			continue
		}
		r := f.Recommendation
		k := GroupKey(f.RepoID, r.Track, string(f.Operation), f.Algorithm)
		it, ok := m[k]
		if !ok {
			it = &BacklogItem{GroupKey: k, RepoID: f.RepoID, Track: r.Track, Operation: string(f.Operation), Algorithm: f.Algorithm, WorstSeverity: string(f.Severity),
				PQCStatus: string(f.PQCStatus), Summary: r.Summary, Approach: r.Approach, Prerequisites: r.Prerequisites, Tests: r.Tests, Caveats: r.Caveats, Impact: r.Impact}
			m[k] = it
		}
		it.Count++
		if domain.SeverityRank(f.Severity) > domain.SeverityRank(domain.Severity(it.WorstSeverity)) {
			it.WorstSeverity = string(f.Severity)
			it.Summary = r.Summary
		}
		if len(it.SampleLocation) < 5 {
			it.SampleLocation = append(it.SampleLocation, f.Location.Path+":"+strconv.Itoa(f.Location.Line))
		}
		if f.ID != "" {
			it.FindingIDs = append(it.FindingIDs, f.ID)
		}
	}
	out := make([]BacklogItem, 0, len(m))
	for _, it := range m {
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := domain.SeverityRank(domain.Severity(out[i].WorstSeverity)), domain.SeverityRank(domain.Severity(out[j].WorstSeverity))
		if ri != rj {
			return ri > rj
		}
		if out[i].Track != out[j].Track {
			return out[i].Track < out[j].Track
		}
		return out[i].GroupKey < out[j].GroupKey
	})
	return out
}

package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/policy"
	"github.com/kaanbozbek/ciphersight/internal/redact"
)

// SchemaVersion of the canonical JSON report.
const SchemaVersion = "ciphersight.report/v1"

// Tool metadata.
type Tool struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	RulepackVersion string `json:"rulepack_version"`
}

// RepoInfo is the repository section (credential-free).
type RepoInfo struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Origin   string `json:"origin,omitempty"`
	IsGit    bool   `json:"is_git"`
	Ref      string `json:"ref,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Commit   string `json:"commit,omitempty"`
	Snapshot string `json:"snapshot"`
	Shallow  bool   `json:"shallow,omitempty"`
}

// ScanInfo is the scan section.
type ScanInfo struct {
	ID         string             `json:"id,omitempty"`
	Mode       domain.ScanMode    `json:"mode"`
	Options    domain.ScanOptions `json:"options"`
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at"`
	DurationMS int64              `json:"duration_ms"`
	Baseline   string             `json:"baseline"`
}

// Report is the canonical, versioned JSON document.
type Report struct {
	Schema      string                `json:"schema"`
	Tool        Tool                  `json:"tool"`
	GeneratedAt time.Time             `json:"generated_at"`
	Repository  RepoInfo              `json:"repository"`
	Scan        ScanInfo              `json:"scan"`
	Summary     Summary               `json:"summary"`
	Policy      *policy.Result        `json:"policy,omitempty"`
	Coverage    *domain.Coverage      `json:"coverage"`
	Findings    []domain.Finding      `json:"findings"`
	Historical  []domain.Finding      `json:"historical_findings"`
	History     []domain.HistoryEvent `json:"history_events"`
	Inventory   []InventoryItem       `json:"inventory"`
	Backlog     []BacklogItem         `json:"migration_backlog"`
	Methodology []string              `json:"methodology"`
	Limitations []string              `json:"limitations"`
}

// Methodology describes how findings are produced (included in every report).
var Methodology = []string{
	"Detection layers: Go AST (go/parser with import-alias resolution, high confidence); structural YAML (Kubernetes, cert-manager, OpenShift, Ansible) and X.509/PEM parsing (high); language-aware lexical rules on comment-stripped source for Java/Kotlin, Python, JavaScript/TypeScript and configuration files (medium); bare regex fallback for other languages (low, severity capped at medium).",
	"Three independent axes: classical security severity, post-quantum status and detection confidence. PQC exposure does not raise classical severity, and a PQC algorithm in one place does not make the application quantum-safe.",
	"Context: file scope (production/test/docs/example/vendor), hash purpose (security vs checksum vs password) from surrounding code, CBC/CTR integrity context (MAC presence), and statically resolved parameters. Unresolvable parameters are reported as unknown.",
	"Repository code is never executed, compiled or imported; Git objects are read with plumbing commands without checkout, hooks, filters or LFS smudge.",
	"Evidence is a single redacted line; private keys, tokens and credentials are masked before persistence and again on export.",
}

// Limitations that always apply.
var Limitations = []string{
	"Static analysis cannot see runtime configuration, environment variables, secrets stores, HSM/KMS policies or negotiated TLS parameters.",
	"Helm templates are not rendered; archives (zip/jar/tar) are not extracted; password-protected keystores and encrypted keys are not opened.",
	"Production impact (traffic, data sensitivity, consumers) cannot be derived from a repository and is reported as unknown.",
	"History scans follow the first-parent chain only; changes on merged branches are attributed to the merge commit.",
}

// Input builds a report.
type Input struct {
	ScanID      string
	Version     string
	RulepackVer string
	Repo        RepoInfo
	Mode        domain.ScanMode
	Options     domain.ScanOptions
	Started     time.Time
	Finished    time.Time
	Baseline    string
	Findings    []domain.Finding
	Historical  []domain.Finding
	Events      []domain.HistoryEvent
	Coverage    *domain.Coverage
	Policy      *policy.Result
	Now         time.Time
}

// Build constructs the canonical report and re-applies redaction to all free-text evidence (egress guard).
func Build(in Input) *Report {
	fs := sanitize(in.Findings)
	hs := sanitize(in.Historical)
	evs := in.Events
	if evs == nil {
		evs = []domain.HistoryEvent{}
	}
	cov := in.Coverage
	if cov == nil {
		cov = domain.NewCoverage()
	}
	r := &Report{
		Schema: SchemaVersion, Tool: Tool{Name: "CipherSight", Version: in.Version, RulepackVersion: in.RulepackVer}, GeneratedAt: in.Now.UTC(),
		Repository: in.Repo, Scan: ScanInfo{ID: in.ScanID, Mode: in.Mode, Options: in.Options, StartedAt: in.Started.UTC(), FinishedAt: in.Finished.UTC(),
			DurationMS: in.Finished.Sub(in.Started).Milliseconds(), Baseline: in.Baseline},
		Summary: Summarize(fs, hs), Policy: in.Policy, Coverage: cov, Findings: fs, Historical: hs, History: evs,
		Inventory: Inventory(fs, nil), Backlog: Backlog(fs), Methodology: Methodology, Limitations: Limitations,
	}
	return r
}

func sanitize(in []domain.Finding) []domain.Finding {
	out := make([]domain.Finding, len(in))
	for i, f := range in {
		f.EvidenceRedacted = redact.Evidence(f.EvidenceRedacted)
		if f.Violations == nil {
			f.Violations = []domain.PolicyViolation{}
		}
		if f.References == nil {
			f.References = []domain.Reference{}
		}
		out[i] = f
	}
	return out
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(true)
	return enc.Encode(r)
}

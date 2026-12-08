// Package domain holds the shared data model used by the scanner, store, API and reports.
package domain

import "time"

// Severity is the classical (pre-quantum) security severity axis.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	SeverityUnknown  Severity = "unknown"
)

// SeverityRank orders severities for comparisons. Unknown ranks between low and medium
// so it is never silently hidden below "low" thresholds, but does not trip "high" gates.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityUnknown:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s Severity) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo, SeverityUnknown:
		return true
	}
	return false
}

// PQCStatus is the post-quantum exposure axis, independent from classical severity.
type PQCStatus string

const (
	PQCVulnerable         PQCStatus = "vulnerable"
	PQCResistantCandidate PQCStatus = "resistant_candidate"
	PQCNotApplicable      PQCStatus = "not_applicable"
	PQCUnknown            PQCStatus = "unknown"
)

// ValidPQC reports whether p is a known PQC status.
func ValidPQC(p PQCStatus) bool {
	switch p {
	case PQCVulnerable, PQCResistantCandidate, PQCNotApplicable, PQCUnknown:
		return true
	}
	return false
}

// Confidence expresses how certain the detection is.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// ValidConfidence reports whether c is a known confidence.
func ValidConfidence(c Confidence) bool {
	return c == ConfidenceHigh || c == ConfidenceMedium || c == ConfidenceLow
}

// Scope describes where in the repository a finding lives.
type Scope string

const (
	ScopeProduction Scope = "production"
	ScopeTest       Scope = "test"
	ScopeDocs       Scope = "docs"
	ScopeExample    Scope = "example"
	ScopeVendor     Scope = "vendor"
	ScopeConfig     Scope = "config"
)

// Lifecycle status of a finding across scans.
type Lifecycle string

const (
	LifecycleNew          Lifecycle = "new"
	LifecycleExisting     Lifecycle = "existing"
	LifecycleResolved     Lifecycle = "resolved"
	LifecycleReintroduced Lifecycle = "reintroduced"
	LifecycleSuppressed   Lifecycle = "suppressed"
)

// IsActive reports whether the lifecycle state counts towards active risk.
func (l Lifecycle) IsActive() bool {
	return l == LifecycleNew || l == LifecycleExisting || l == LifecycleReintroduced
}

// Operation is the cryptographic operation a finding performs.
type Operation string

const (
	OpEncrypt        Operation = "encryption"
	OpHash           Operation = "hash"
	OpMAC            Operation = "mac"
	OpSignature      Operation = "signature"
	OpKeyExchange    Operation = "key_exchange"
	OpKeyGen         Operation = "key_generation"
	OpKEM            Operation = "key_encapsulation"
	OpPasswordHash   Operation = "password_hashing"
	OpProtocol       Operation = "protocol"
	OpCertificate    Operation = "certificate"
	OpKeyMaterial    Operation = "key_material"
	OpCertValidation Operation = "certificate_validation"
	OpRandom         Operation = "random"
	OpUnknown        Operation = "unknown"
)

// Recommendation is migration intelligence attached to a finding.
type Recommendation struct {
	Track         string   `json:"track"` // classical | pqc | none
	Summary       string   `json:"summary"`
	Rationale     string   `json:"rationale"`
	Approach      []string `json:"approach"`
	Prerequisites []string `json:"prerequisites"`
	Tests         []string `json:"tests"`
	Impact        string   `json:"impact"`
	Caveats       []string `json:"caveats,omitempty"`
}

// Reference points to an authoritative source.
type Reference struct {
	Title  string `json:"title"`
	URL    string `json:"url"`
	Status string `json:"status,omitempty"` // final | draft | guidance
}

// PolicyViolation records a policy constraint broken by a finding.
type PolicyViolation struct {
	PolicyID   string `json:"policy_id"`
	Constraint string `json:"constraint"`
	Message    string `json:"message"`
}

// Location of a finding.
type Location struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Commit string `json:"commit,omitempty"`
}

// Finding is one cryptographic usage detected in a repository.
type Finding struct {
	ID               string            `json:"id"`
	RepoID           string            `json:"repo_id,omitempty"`
	IdentityKey      string            `json:"-"`
	Fingerprint      string            `json:"fingerprint"`
	RuleID           string            `json:"rule_id"`
	RuleTitle        string            `json:"rule_title"`
	Algorithm        string            `json:"algorithm"`
	Primitive        string            `json:"primitive"`
	Operation        Operation         `json:"operation"`
	KeyBits          int               `json:"key_bits,omitempty"` // 0 = unknown / not applicable
	KeyBitsKnown     bool              `json:"key_bits_known"`
	Parameter        string            `json:"parameter,omitempty"` // curve, mode, protocol version, etc.
	Location         Location          `json:"location"`
	EvidenceRedacted string            `json:"evidence_redacted"`
	Confidence       Confidence        `json:"confidence"`
	Severity         Severity          `json:"severity"`
	PQCStatus        PQCStatus         `json:"pqc_status"`
	Scope            Scope             `json:"scope"`
	Usage            string            `json:"usage"` // security | checksum | password | unknown | ...
	DetectionMethod  string            `json:"detection_method"`
	Rationale        []string          `json:"rationale"`
	Lifecycle        Lifecycle         `json:"lifecycle_status"`
	Suppressed       bool              `json:"suppressed"`
	SuppressedReason string            `json:"suppressed_reason,omitempty"`
	FirstSeen        *time.Time        `json:"first_seen,omitempty"`
	FirstSeenCommit  string            `json:"first_seen_commit,omitempty"`
	FirstSeenKind    string            `json:"first_seen_kind,omitempty"` // introduced | observed
	LastSeen         *time.Time        `json:"last_seen,omitempty"`
	LastSeenCommit   string            `json:"last_seen_commit,omitempty"`
	Recommendation   *Recommendation   `json:"recommendation,omitempty"`
	References       []Reference       `json:"references"`
	Violations       []PolicyViolation `json:"policy_violations"`
	RenamedFrom      string            `json:"renamed_from,omitempty"`
	// Facts are normalised attributes (family, curve, mode, protocol_version, param_set, hash) used by
	// policy evaluation and CBOM export.
	Facts map[string]string `json:"facts,omitempty"`
}

// Repository is a scannable source.
type Repository struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Provider       string     `json:"provider"`
	Origin         string     `json:"origin"` // sanitized, credential-free
	LocalPath      string     `json:"local_path"`
	DefaultRef     string     `json:"default_ref"`
	IsGit          bool       `json:"is_git"`
	CreatedAt      time.Time  `json:"created_at"`
	LastScanID     string     `json:"last_scan_id,omitempty"`
	LastScanAt     *time.Time `json:"last_scan_at,omitempty"`
	LastScanStatus string     `json:"last_scan_status,omitempty"`
}

// Repository providers.
const (
	ProviderLocal  = "local"
	ProviderRemote = "remote-https" // read-only bare clone managed by CipherSight
)

// ScanMode distinguishes the current snapshot from history walks.
type ScanMode string

const (
	ModeCurrent ScanMode = "current"
	ModeHistory ScanMode = "history"
)

// ScanStatus of an async scan job.
type ScanStatus string

const (
	StatusQueued    ScanStatus = "queued"
	StatusRunning   ScanStatus = "running"
	StatusCompleted ScanStatus = "completed"
	StatusFailed    ScanStatus = "failed"
	StatusCancelled ScanStatus = "cancelled"
)

// Terminal reports whether the status is final.
func (s ScanStatus) Terminal() bool {
	return s == StatusCompleted || s == StatusFailed || s == StatusCancelled
}

// ScanOptions configure a scan.
type ScanOptions struct {
	Mode         ScanMode `json:"mode"`
	Ref          string   `json:"ref,omitempty"`
	MaxCommits   int      `json:"max_commits,omitempty"`
	Since        string   `json:"since,omitempty"`
	Until        string   `json:"until,omitempty"`
	IncludePaths []string `json:"include_paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	PolicyID     string   `json:"policy_id,omitempty"`
}

// Counts summarises a scan's findings.
type Counts struct {
	Total        int            `json:"total"`
	Active       int            `json:"active"`
	New          int            `json:"new"`
	Resolved     int            `json:"resolved"`
	Reintroduced int            `json:"reintroduced"`
	Suppressed   int            `json:"suppressed"`
	BySeverity   map[string]int `json:"by_severity"`
	ByPQC        map[string]int `json:"by_pqc"`
	ByConfidence map[string]int `json:"by_confidence"`
	PolicyFails  int            `json:"policy_violations"`
}

// UnsupportedItem is a file or feature that could not be analysed.
type UnsupportedItem struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Coverage describes what was and was not analysed — never hide gaps.
type Coverage struct {
	FilesSeen        int               `json:"files_seen"`
	FilesScanned     int               `json:"files_scanned"`
	BytesScanned     int64             `json:"bytes_scanned"`
	FilesSkipped     map[string]int    `json:"files_skipped"` // reason -> count
	ByAnalyzer       map[string]int    `json:"files_by_analyzer"`
	ByLanguage       map[string]int    `json:"files_by_language"`
	Unsupported      []UnsupportedItem `json:"unsupported"`
	UnsupportedTotal int               `json:"unsupported_total"`
	Notes            []string          `json:"notes"`
	Truncated        bool              `json:"truncated"`
	// History-specific
	CommitsScanned  int    `json:"commits_scanned,omitempty"`
	CommitsInRange  int    `json:"commits_in_range,omitempty"`
	HistoryComplete bool   `json:"history_complete"`
	ShallowClone    bool   `json:"shallow_clone"`
	FirstParentOnly bool   `json:"first_parent_only"`
	OldestCommit    string `json:"oldest_commit,omitempty"`
	NewestCommit    string `json:"newest_commit,omitempty"`
	BlobCacheHits   int    `json:"blob_cache_hits,omitempty"`
}

// NewCoverage returns an initialised coverage record.
func NewCoverage() *Coverage {
	return &Coverage{FilesSkipped: map[string]int{}, ByAnalyzer: map[string]int{}, ByLanguage: map[string]int{}, Unsupported: []UnsupportedItem{}, Notes: []string{}}
}

// AddUnsupported records an unsupported item, keeping the stored list bounded.
func (c *Coverage) AddUnsupported(path, reason string) {
	c.UnsupportedTotal++
	if len(c.Unsupported) < 500 {
		c.Unsupported = append(c.Unsupported, UnsupportedItem{Path: path, Reason: reason})
	}
}

// AddNote appends a unique coverage note.
func (c *Coverage) AddNote(n string) {
	for _, e := range c.Notes {
		if e == n {
			return
		}
	}
	c.Notes = append(c.Notes, n)
}

// Scan is a scan job and its summary.
type Scan struct {
	ID              string      `json:"id"`
	RepoID          string      `json:"repo_id"`
	RepoName        string      `json:"repo_name,omitempty"`
	Ref             string      `json:"ref"`
	CommitSHA       string      `json:"commit_sha"`
	Mode            ScanMode    `json:"mode"`
	Status          ScanStatus  `json:"status"`
	Progress        float64     `json:"progress"`
	Phase           string      `json:"phase"`
	Counts          Counts      `json:"counts"`
	Coverage        *Coverage   `json:"coverage,omitempty"`
	Options         ScanOptions `json:"options"`
	PolicyID        string      `json:"policy_id,omitempty"`
	PolicyResult    string      `json:"policy_result"` // pass | fail | none
	Error           string      `json:"error,omitempty"`
	RulepackVersion string      `json:"rulepack_version"`
	CreatedAt       time.Time   `json:"created_at"`
	StartedAt       *time.Time  `json:"started_at,omitempty"`
	FinishedAt      *time.Time  `json:"finished_at,omitempty"`
	DurationMS      int64       `json:"duration_ms"`
}

// HistoryEventType enumerates drift events.
type HistoryEventType string

const (
	EventIntroduced   HistoryEventType = "introduced"
	EventObserved     HistoryEventType = "observed" // present at start of a limited window: first observed, not first used
	EventRemoved      HistoryEventType = "removed"
	EventReintroduced HistoryEventType = "reintroduced"
)

// HistoryEvent is a crypto drift event in Git history.
type HistoryEvent struct {
	ID         string           `json:"id"`
	RepoID     string           `json:"repo_id"`
	ScanID     string           `json:"scan_id"`
	FindingID  string           `json:"finding_id"`
	Type       HistoryEventType `json:"type"`
	Commit     string           `json:"commit"`
	CommitTime time.Time        `json:"commit_time"`
	Author     string           `json:"author,omitempty"`
	Subject    string           `json:"subject,omitempty"`
	Path       string           `json:"path"`
	Line       int              `json:"line"`
	RuleID     string           `json:"rule_id"`
	Algorithm  string           `json:"algorithm"`
	Severity   Severity         `json:"severity"`
	PQCStatus  PQCStatus        `json:"pqc_status"`
}

// PolicyException suppresses matching findings until expiry.
type PolicyException struct {
	ID          string     `json:"id"`
	PolicyID    string     `json:"policy_id"`
	RuleID      string     `json:"rule_id,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	PathGlob    string     `json:"path_glob,omitempty"`
	RepoID      string     `json:"repo_id,omitempty"`
	Reason      string     `json:"reason"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	Source      string     `json:"source"` // policy-file | api
}

// Active reports whether the exception currently applies.
func (e PolicyException) Active(now time.Time) bool {
	if e.RevokedAt != nil {
		return false
	}
	if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
		return false
	}
	return true
}

// AuditEntry records a security-relevant change made via the API.
type AuditEntry struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Details string    `json:"details"`
}

// MigrationItem is a backlog entry for the migration planner.
type MigrationItem struct {
	ID          string    `json:"id"`
	RepoID      string    `json:"repo_id"`
	GroupKey    string    `json:"group_key"`
	Track       string    `json:"track"` // classical | pqc
	Operation   string    `json:"operation"`
	Algorithm   string    `json:"algorithm"`
	Status      string    `json:"status"` // planned | in_progress | done
	Owner       string    `json:"owner"`
	Notes       string    `json:"notes"`
	UpdatedAt   time.Time `json:"updated_at"`
	ActiveCount int       `json:"active_findings"`
	Verified    bool      `json:"verified"` // done && no active findings after rescan
}

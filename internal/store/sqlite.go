package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/redact"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// SQLite implements Store.
type SQLite struct {
	db  *sql.DB
	now func() time.Time
}

// OpenSQLite opens (and migrates) a database file. Use ":memory:" for tests.
func OpenSQLite(path string) (*SQLite, error) {
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db, now: time.Now}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close implements Store.
func (s *SQLite) Close() error { return s.db.Close() }

// Ping implements Store.
func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// SchemaVersion returns the applied migration version.
func (s *SQLite) SchemaVersion(ctx context.Context) (int, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v)
	return int(v.Int64), err
}

func (s *SQLite) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		base := strings.TrimPrefix(n, "migrations/")
		v, err := strconv.Atoi(strings.SplitN(base, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("bad migration name %s", n)
		}
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, v).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		b, err := migrationsFS.ReadFile(n)
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(b)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", base, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, v, ts(s.now())); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func tsPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}

func parseTS(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// ---------- repositories ----------

// CreateRepo implements Store.
func (s *SQLite) CreateRepo(ctx context.Context, r *domain.Repository) error {
	if r.ID == "" {
		r.ID = NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = s.now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO repositories(id,name,provider,origin,local_path,default_ref,is_git,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		r.ID, r.Name, r.Provider, redact.SanitizeOrigin(r.Origin), r.LocalPath, r.DefaultRef, boolInt(r.IsGit), ts(r.CreatedAt))
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrConflict
	}
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const repoCols = `r.id, r.name, r.provider, r.origin, r.local_path, r.default_ref, r.is_git, r.created_at,
 (SELECT id FROM scans WHERE repo_id = r.id ORDER BY created_at DESC LIMIT 1),
 (SELECT created_at FROM scans WHERE repo_id = r.id ORDER BY created_at DESC LIMIT 1),
 (SELECT status FROM scans WHERE repo_id = r.id ORDER BY created_at DESC LIMIT 1)`

func scanRepo(sc interface{ Scan(...any) error }) (*domain.Repository, error) {
	var r domain.Repository
	var isGit int
	var created string
	var lastID, lastAt, lastStatus sql.NullString
	if err := sc.Scan(&r.ID, &r.Name, &r.Provider, &r.Origin, &r.LocalPath, &r.DefaultRef, &isGit, &created, &lastID, &lastAt, &lastStatus); err != nil {
		return nil, err
	}
	r.IsGit = isGit == 1
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	r.LastScanID, r.LastScanStatus = lastID.String, lastStatus.String
	r.LastScanAt = parseTS(lastAt)
	return &r, nil
}

// GetRepo implements Store.
func (s *SQLite) GetRepo(ctx context.Context, id string) (*domain.Repository, error) {
	r, err := scanRepo(s.db.QueryRowContext(ctx, `SELECT `+repoCols+` FROM repositories r WHERE r.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ListRepos implements Store.
func (s *SQLite) ListRepos(ctx context.Context) ([]domain.Repository, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+repoCols+` FROM repositories r ORDER BY r.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Repository{}
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// ---------- scans ----------

const scanCols = `s.id, s.repo_id, COALESCE(r.name,''), s.ref, s.commit_sha, s.mode, s.status, s.progress, s.phase, s.counts_json, s.coverage_json, s.options_json,
 s.policy_id, s.policy_result, s.error, s.rulepack_version, s.created_at, s.started_at, s.finished_at, s.duration_ms`

func scanScan(sc interface{ Scan(...any) error }) (*domain.Scan, error) {
	var x domain.Scan
	var counts, cov, opts, created string
	var started, finished sql.NullString
	if err := sc.Scan(&x.ID, &x.RepoID, &x.RepoName, &x.Ref, &x.CommitSHA, &x.Mode, &x.Status, &x.Progress, &x.Phase, &counts, &cov, &opts,
		&x.PolicyID, &x.PolicyResult, &x.Error, &x.RulepackVersion, &created, &started, &finished, &x.DurationMS); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(counts), &x.Counts)
	_ = json.Unmarshal([]byte(cov), &x.Coverage)
	_ = json.Unmarshal([]byte(opts), &x.Options)
	x.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	x.StartedAt, x.FinishedAt = parseTS(started), parseTS(finished)
	return &x, nil
}

// CreateScan implements Store.
func (s *SQLite) CreateScan(ctx context.Context, x *domain.Scan) error {
	if x.ID == "" {
		x.ID = NewID()
	}
	if x.CreatedAt.IsZero() {
		x.CreatedAt = s.now()
	}
	if x.PolicyResult == "" {
		x.PolicyResult = "none"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scans(id,repo_id,ref,commit_sha,mode,status,progress,phase,counts_json,coverage_json,options_json,policy_id,policy_result,error,rulepack_version,created_at,started_at,finished_at,duration_ms)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, x.ID, x.RepoID, x.Ref, x.CommitSHA, x.Mode, x.Status, x.Progress, x.Phase, mustJSON(x.Counts), mustJSON(x.Coverage), mustJSON(x.Options),
		x.PolicyID, x.PolicyResult, x.Error, x.RulepackVersion, ts(x.CreatedAt), tsPtr(x.StartedAt), tsPtr(x.FinishedAt), x.DurationMS)
	return err
}

// UpdateScan implements Store.
func (s *SQLite) UpdateScan(ctx context.Context, x *domain.Scan) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET ref=?, commit_sha=?, status=?, progress=?, phase=?, counts_json=?, coverage_json=?, policy_id=?, policy_result=?, error=?, rulepack_version=?, started_at=?, finished_at=?, duration_ms=? WHERE id=?`,
		x.Ref, x.CommitSHA, x.Status, x.Progress, x.Phase, mustJSON(x.Counts), mustJSON(x.Coverage), x.PolicyID, x.PolicyResult, redact.Evidence(x.Error), x.RulepackVersion, tsPtr(x.StartedAt), tsPtr(x.FinishedAt), x.DurationMS, x.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetScan implements Store.
func (s *SQLite) GetScan(ctx context.Context, id string) (*domain.Scan, error) {
	x, err := scanScan(s.db.QueryRowContext(ctx, `SELECT `+scanCols+` FROM scans s LEFT JOIN repositories r ON r.id = s.repo_id WHERE s.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return x, err
}

// ListScans implements Store.
func (s *SQLite) ListScans(ctx context.Context, f ScanFilter) ([]domain.Scan, int, error) {
	where, args := []string{"1=1"}, []any{}
	if f.RepoID != "" {
		where, args = append(where, "s.repo_id = ?"), append(args, f.RepoID)
	}
	if f.Status != "" {
		where, args = append(where, "s.status = ?"), append(args, f.Status)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans s WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	lim, off := pageOf(f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+scanCols+` FROM scans s LEFT JOIN repositories r ON r.id = s.repo_id WHERE `+w+` ORDER BY s.created_at DESC LIMIT ? OFFSET ?`, append(args, lim, off)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.Scan{}
	for rows.Next() {
		x, err := scanScan(rows)
		if err != nil {
			return nil, 0, err
		}
		x.Coverage = nil // list view omits coverage detail
		out = append(out, *x)
	}
	return out, total, rows.Err()
}

func pageOf(limit, offset int) (int, int) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// LatestCompletedScan implements Store.
func (s *SQLite) LatestCompletedScan(ctx context.Context, repoID string) (*domain.Scan, error) {
	x, err := scanScan(s.db.QueryRowContext(ctx, `SELECT `+scanCols+` FROM scans s LEFT JOIN repositories r ON r.id = s.repo_id WHERE s.repo_id = ? AND s.status = 'completed' ORDER BY s.created_at DESC LIMIT 1`, repoID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return x, err
}

// MarkInterrupted fails scans left queued/running by a previous process.
func (s *SQLite) MarkInterrupted(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status='failed', error='interrupted: server restarted before the scan finished', finished_at=? WHERE status IN ('queued','running')`, ts(s.now()))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// PruneScans deletes scans older than t, always keeping the latest completed scan per repository.
func (s *SQLite) PruneScans(ctx context.Context, olderThan time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE created_at < ? AND status IN ('completed','failed','cancelled')
 AND id NOT IN (SELECT id FROM scans s2 WHERE s2.status='completed' AND s2.created_at = (SELECT MAX(created_at) FROM scans s3 WHERE s3.repo_id = s2.repo_id AND s3.status='completed'))`, ts(olderThan))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ---------- findings ----------

type findingData struct {
	Rationale      []string                 `json:"rationale"`
	Recommendation *domain.Recommendation   `json:"recommendation,omitempty"`
	References     []domain.Reference       `json:"references"`
	Violations     []domain.PolicyViolation `json:"violations"`
	Facts          map[string]string        `json:"facts,omitempty"`
}

type rowState struct {
	id, lifecycle, firstSeen, firstCommit, firstKind, path, fingerprint string
}

func isActive(l string) bool {
	return l == "new" || l == "existing" || l == "reintroduced" || l == "suppressed"
}

// ApplySnapshot merges a completed scan into lifecycle state in a single transaction.
func (s *SQLite) ApplySnapshot(ctx context.Context, in SnapshotInput) (domain.Counts, error) {
	counts := domain.Counts{BySeverity: map[string]int{}, ByPQC: map[string]int{}, ByConfidence: map[string]int{}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return counts, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, identity_key, lifecycle, COALESCE(first_seen,''), first_seen_commit, first_seen_kind, path, fingerprint FROM findings WHERE repo_id = ?`, in.RepoID)
	if err != nil {
		return counts, err
	}
	existing := map[string]*rowState{}
	for rows.Next() {
		var key string
		r := &rowState{}
		if err := rows.Scan(&r.id, &key, &r.lifecycle, &r.firstSeen, &r.firstCommit, &r.firstKind, &r.path, &r.fingerprint); err != nil {
			rows.Close()
			return counts, err
		}
		existing[key] = r
	}
	rows.Close()
	// Rename remap: preserve identity across file renames since the previous scan.
	for oldKey, r := range existing {
		np, ok := in.Renames[r.path]
		if !ok {
			continue
		}
		newKey := np + "#" + r.fingerprint
		if _, clash := existing[newKey]; clash {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET identity_key=?, path=?, renamed_from=? WHERE id=?`, newKey, np, r.path, r.id); err != nil {
			return counts, err
		}
		delete(existing, oldKey)
		r.path = np
		existing[newKey] = r
	}
	now := in.At
	present := map[string]string{} // identity key -> finding id
	upsert := func(f domain.Finding, historical bool) (string, error) {
		data := mustJSON(findingData{Rationale: f.Rationale, Recommendation: f.Recommendation, References: f.References, Violations: f.Violations, Facts: f.Facts})
		ev := redact.Evidence(f.EvidenceRedacted)
		first, firstCommit, firstKind := tsPtr(f.FirstSeen), f.FirstSeenCommit, f.FirstSeenKind
		if first == nil {
			first, firstCommit, firstKind = ts(now), in.Commit, "observed"
		}
		last := tsPtr(f.LastSeen)
		if last == nil {
			last = ts(now)
		}
		lastCommit := f.LastSeenCommit
		if lastCommit == "" {
			lastCommit = in.Commit
		}
		row, ok := existing[f.IdentityKey]
		var lifecycle string
		switch {
		case historical:
			lifecycle = "resolved"
		case f.Suppressed:
			lifecycle = "suppressed"
		case ok && row.lifecycle == "resolved":
			lifecycle = "reintroduced"
		case ok && row.lifecycle == "reintroduced":
			lifecycle = "reintroduced" // sticky until resolved again, so regressions stay visible
		case ok:
			lifecycle = "existing"
		case in.Mode == domain.ModeHistory && f.Lifecycle == domain.LifecycleReintroduced:
			lifecycle = "reintroduced"
		case in.Mode == domain.ModeHistory:
			lifecycle = "existing"
			if f.FirstSeenKind == "introduced" && f.FirstSeenCommit == in.Commit {
				lifecycle = "new"
			}
		default:
			lifecycle = "new"
		}
		if ok {
			// keep the earliest known first-seen
			if row.firstSeen != "" {
				if fs, ok2 := first.(string); ok2 && row.firstSeen <= fs {
					first, firstCommit, firstKind = row.firstSeen, row.firstCommit, row.firstKind
				}
			}
			if historical && isActive(row.lifecycle) {
				return row.id, nil // already active from the snapshot; history doesn't downgrade it
			}
			_, err := tx.ExecContext(ctx, `UPDATE findings SET rule_id=?, rule_title=?, algorithm=?, primitive=?, operation=?, key_bits=?, key_bits_known=?, parameter=?, path=?, line=?, commit_sha=?, evidence=?,
 confidence=?, severity=?, severity_rank=?, pqc_status=?, scope=?, usage=?, method=?, lifecycle=?, suppressed=?, suppressed_reason=?, first_seen=?, first_seen_commit=?, first_seen_kind=?, last_seen=?, last_seen_commit=?, last_scan_id=?, renamed_from=CASE WHEN ?<>'' THEN ? ELSE renamed_from END, data_json=? WHERE id=?`,
				f.RuleID, f.RuleTitle, f.Algorithm, f.Primitive, f.Operation, f.KeyBits, boolInt(f.KeyBitsKnown), f.Parameter, f.Location.Path, f.Location.Line, f.Location.Commit, ev,
				f.Confidence, f.Severity, domain.SeverityRank(f.Severity), f.PQCStatus, f.Scope, f.Usage, f.DetectionMethod, lifecycle, boolInt(f.Suppressed), f.SuppressedReason,
				first, firstCommit, firstKind, last, lastCommit, in.ScanID, f.RenamedFrom, f.RenamedFrom, data, row.id)
			if err != nil {
				return "", err
			}
			row.lifecycle = lifecycle
			return row.id, nil
		}
		id := NewID()
		_, err := tx.ExecContext(ctx, `INSERT INTO findings(id, repo_id, identity_key, fingerprint, rule_id, rule_title, algorithm, primitive, operation, key_bits, key_bits_known, parameter, path, line, commit_sha, evidence,
 confidence, severity, severity_rank, pqc_status, scope, usage, method, lifecycle, suppressed, suppressed_reason, first_seen, first_seen_commit, first_seen_kind, last_seen, last_seen_commit, last_scan_id, renamed_from, data_json)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, in.RepoID, f.IdentityKey, f.Fingerprint, f.RuleID, f.RuleTitle, f.Algorithm, f.Primitive, f.Operation, f.KeyBits, boolInt(f.KeyBitsKnown), f.Parameter, f.Location.Path, f.Location.Line, f.Location.Commit, ev,
			f.Confidence, f.Severity, domain.SeverityRank(f.Severity), f.PQCStatus, f.Scope, f.Usage, f.DetectionMethod, lifecycle, boolInt(f.Suppressed), f.SuppressedReason,
			first, firstCommit, firstKind, last, lastCommit, in.ScanID, f.RenamedFrom, data)
		if err != nil {
			return "", err
		}
		existing[f.IdentityKey] = &rowState{id: id, lifecycle: lifecycle, path: f.Location.Path, fingerprint: f.Fingerprint}
		return id, nil
	}
	for _, f := range in.Findings {
		id, err := upsert(f, false)
		if err != nil {
			return counts, err
		}
		present[f.IdentityKey] = id
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO scan_findings(scan_id, finding_id) VALUES(?,?)`, in.ScanID, id); err != nil {
			return counts, err
		}
		lc := existing[f.IdentityKey].lifecycle
		counts.Total++
		switch lc {
		case "suppressed":
			counts.Suppressed++
			continue
		case "new":
			counts.New++
		case "reintroduced":
			counts.Reintroduced++
		}
		counts.Active++
		counts.BySeverity[string(f.Severity)]++
		counts.ByPQC[string(f.PQCStatus)]++
		counts.ByConfidence[string(f.Confidence)]++
		if len(f.Violations) > 0 {
			counts.PolicyFails++
		}
	}
	for _, f := range in.Historical {
		if _, ok := present[f.IdentityKey]; ok {
			continue
		}
		if _, err := upsert(f, true); err != nil {
			return counts, err
		}
	}
	if in.AllowResolve {
		for key, r := range existing {
			if _, ok := present[key]; ok || !isActive(r.lifecycle) {
				continue
			}
			if in.InScope != nil && !in.InScope(r.path) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET lifecycle='resolved' WHERE id=?`, r.id); err != nil {
				return counts, err
			}
			counts.Resolved++
		}
	}
	for _, e := range in.Events {
		row, ok := existing[e.FindingID]
		if !ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO history_events(repo_id, scan_id, finding_id, type, commit_sha, commit_time, author, subject, path, line, rule_id, algorithm, severity, pqc_status)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, in.RepoID, in.ScanID, row.id, e.Type, e.Commit, ts(e.CommitTime), redact.Evidence(e.Author), redact.Evidence(e.Subject), e.Path, e.Line, e.RuleID, e.Algorithm, e.Severity, e.PQCStatus); err != nil {
			return counts, err
		}
	}
	return counts, tx.Commit()
}

const findingCols = `id, repo_id, identity_key, fingerprint, rule_id, rule_title, algorithm, primitive, operation, key_bits, key_bits_known, parameter, path, line, commit_sha, evidence,
 confidence, severity, pqc_status, scope, usage, method, lifecycle, suppressed, suppressed_reason, first_seen, first_seen_commit, first_seen_kind, last_seen, last_seen_commit, renamed_from, data_json`

func scanFinding(sc interface{ Scan(...any) error }) (*domain.Finding, error) {
	var f domain.Finding
	var known, supp int
	var first, last sql.NullString
	var data string
	if err := sc.Scan(&f.ID, &f.RepoID, &f.IdentityKey, &f.Fingerprint, &f.RuleID, &f.RuleTitle, &f.Algorithm, &f.Primitive, &f.Operation, &f.KeyBits, &known, &f.Parameter,
		&f.Location.Path, &f.Location.Line, &f.Location.Commit, &f.EvidenceRedacted, &f.Confidence, &f.Severity, &f.PQCStatus, &f.Scope, &f.Usage, &f.DetectionMethod,
		&f.Lifecycle, &supp, &f.SuppressedReason, &first, &f.FirstSeenCommit, &f.FirstSeenKind, &last, &f.LastSeenCommit, &f.RenamedFrom, &data); err != nil {
		return nil, err
	}
	f.KeyBitsKnown, f.Suppressed = known == 1, supp == 1
	f.FirstSeen, f.LastSeen = parseTS(first), parseTS(last)
	var d findingData
	_ = json.Unmarshal([]byte(data), &d)
	f.Rationale, f.Recommendation, f.References, f.Violations, f.Facts = d.Rationale, d.Recommendation, d.References, d.Violations, d.Facts
	if f.References == nil {
		f.References = []domain.Reference{}
	}
	if f.Violations == nil {
		f.Violations = []domain.PolicyViolation{}
	}
	f.EvidenceRedacted = redact.Evidence(f.EvidenceRedacted) // egress guard
	return &f, nil
}

var sortCols = map[string]string{"severity": "severity_rank", "path": "path", "algorithm": "algorithm", "rule": "rule_id", "first_seen": "first_seen", "last_seen": "last_seen", "pqc": "pqc_status", "confidence": "confidence", "line": "line"}

func inList(col string, vals []string, where *[]string, args *[]any) {
	var ok []string
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			ok = append(ok, v)
		}
	}
	if len(ok) == 0 {
		return
	}
	*where = append(*where, col+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(ok)), ",")+")")
	for _, v := range ok {
		*args = append(*args, v)
	}
}

// ListFindings implements Store.
func (s *SQLite) ListFindings(ctx context.Context, f FindingFilter) ([]domain.Finding, int, error) {
	where, args := []string{"1=1"}, []any{}
	if f.RepoID != "" {
		where, args = append(where, "repo_id = ?"), append(args, f.RepoID)
	}
	if f.ScanID != "" {
		where, args = append(where, "id IN (SELECT finding_id FROM scan_findings WHERE scan_id = ?)"), append(args, f.ScanID)
	}
	if f.RuleID != "" {
		where, args = append(where, "rule_id = ?"), append(args, f.RuleID)
	}
	if f.Algorithm != "" {
		where, args = append(where, "algorithm = ?"), append(args, f.Algorithm)
	}
	if f.Operation != "" {
		where, args = append(where, "operation = ?"), append(args, f.Operation)
	}
	inList("severity", f.Severity, &where, &args)
	inList("pqc_status", f.PQC, &where, &args)
	inList("confidence", f.Confidence, &where, &args)
	inList("scope", f.Scope, &where, &args)
	if f.Path != "" {
		where, args = append(where, "path LIKE ? ESCAPE '\\'"), append(args, "%"+likeEscape(f.Path)+"%")
	}
	if f.Q != "" {
		q := "%" + likeEscape(f.Q) + "%"
		where = append(where, `(path LIKE ? ESCAPE '\' OR algorithm LIKE ? ESCAPE '\' OR rule_id LIKE ? ESCAPE '\' OR rule_title LIKE ? ESCAPE '\' OR evidence LIKE ? ESCAPE '\' OR parameter LIKE ? ESCAPE '\')`)
		args = append(args, q, q, q, q, q, q)
	}
	switch f.Status {
	case "", "active":
		where = append(where, "lifecycle IN ('new','existing','reintroduced')")
	case "historical", "resolved":
		where = append(where, "lifecycle = 'resolved'")
	case "suppressed":
		where = append(where, "lifecycle = 'suppressed'")
	case "new", "existing", "reintroduced":
		where, args = append(where, "lifecycle = ?"), append(args, f.Status)
	case "all":
	default:
		return nil, 0, fmt.Errorf("invalid status %q", f.Status)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col, ok := sortCols[f.Sort]
	if !ok {
		col = "severity_rank"
		f.Desc = true
		if f.Sort != "" {
			return nil, 0, fmt.Errorf("invalid sort %q", f.Sort)
		}
	}
	dir := "ASC"
	if f.Desc {
		dir = "DESC"
	}
	lim, off := pageOf(f.Limit, f.Offset)
	if f.Limit == -1 {
		lim = 100000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE `+w+` ORDER BY `+col+` `+dir+`, path ASC, line ASC, id ASC LIMIT ? OFFSET ?`, append(args, lim, off)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		fd, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *fd)
	}
	return out, total, rows.Err()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// GetFinding implements Store.
func (s *SQLite) GetFinding(ctx context.Context, id string) (*domain.Finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, `SELECT `+findingCols+` FROM findings WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return f, err
}

// ListEvents implements Store.
func (s *SQLite) ListEvents(ctx context.Context, f EventFilter) ([]domain.HistoryEvent, int, error) {
	where, args := []string{"1=1"}, []any{}
	if f.RepoID != "" {
		where, args = append(where, "repo_id = ?"), append(args, f.RepoID)
	}
	if f.FindingID != "" {
		where, args = append(where, "finding_id = ?"), append(args, f.FindingID)
	}
	if f.Type != "" {
		where, args = append(where, "type = ?"), append(args, f.Type)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_events WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	lim, off := pageOf(f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT id, repo_id, scan_id, finding_id, type, commit_sha, commit_time, author, subject, path, line, rule_id, algorithm, severity, pqc_status
 FROM history_events WHERE `+w+` ORDER BY commit_time DESC, id DESC LIMIT ? OFFSET ?`, append(args, lim, off)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.HistoryEvent{}
	for rows.Next() {
		var e domain.HistoryEvent
		var id int64
		var ct string
		if err := rows.Scan(&id, &e.RepoID, &e.ScanID, &e.FindingID, &e.Type, &e.Commit, &ct, &e.Author, &e.Subject, &e.Path, &e.Line, &e.RuleID, &e.Algorithm, &e.Severity, &e.PQCStatus); err != nil {
			return nil, 0, err
		}
		e.ID = strconv.FormatInt(id, 10)
		e.CommitTime, _ = time.Parse(time.RFC3339Nano, ct)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// ---------- exceptions & audit ----------

// CreateException implements Store (audited).
func (s *SQLite) CreateException(ctx context.Context, e *domain.PolicyException, actor string) error {
	if e.ID == "" {
		e.ID = "EX-" + NewID()[:12]
	}
	e.CreatedAt = s.now()
	e.Source = "api"
	e.CreatedBy = actor
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_exceptions(id, policy_id, repo_id, rule_id, fingerprint, path_glob, reason, expires_at, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.PolicyID, e.RepoID, e.RuleID, e.Fingerprint, e.PathGlob, e.Reason, tsPtr(e.ExpiresAt), actor, ts(e.CreatedAt)); err != nil {
		return err
	}
	if err := audit(ctx, tx, s.now(), actor, "exception.create", e.ID, mustJSON(e)); err != nil {
		return err
	}
	return tx.Commit()
}

func audit(ctx context.Context, x interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, at time.Time, actor, action, target, details string) error {
	_, err := x.ExecContext(ctx, `INSERT INTO audit_log(id, at, actor, action, target, details) VALUES(?,?,?,?,?,?)`, NewID(), ts(at), actor, action, target, redact.String(details))
	return err
}

// Audit implements Store.
func (s *SQLite) Audit(ctx context.Context, actor, action, target, details string) error {
	return audit(ctx, s.db, s.now(), actor, action, target, details)
}

// ListExceptions implements Store.
func (s *SQLite) ListExceptions(ctx context.Context, policyID string) ([]domain.PolicyException, error) {
	q := `SELECT id, policy_id, repo_id, rule_id, fingerprint, path_glob, reason, expires_at, created_by, created_at, revoked_at FROM policy_exceptions`
	var args []any
	if policyID != "" {
		q += ` WHERE policy_id = ?`
		args = append(args, policyID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PolicyException{}
	for rows.Next() {
		var e domain.PolicyException
		var exp, rev sql.NullString
		var created string
		if err := rows.Scan(&e.ID, &e.PolicyID, &e.RepoID, &e.RuleID, &e.Fingerprint, &e.PathGlob, &e.Reason, &exp, &e.CreatedBy, &created, &rev); err != nil {
			return nil, err
		}
		e.ExpiresAt, e.RevokedAt = parseTS(exp), parseTS(rev)
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		e.Source = "api"
		out = append(out, e)
	}
	return out, rows.Err()
}

// RevokeException implements Store (audited).
func (s *SQLite) RevokeException(ctx context.Context, id, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE policy_exceptions SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, ts(s.now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := audit(ctx, tx, s.now(), actor, "exception.revoke", id, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAudit implements Store.
func (s *SQLite) ListAudit(ctx context.Context, limit int) ([]domain.AuditEntry, error) {
	lim, _ := pageOf(limit, 0)
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, actor, action, target, details FROM audit_log ORDER BY at DESC LIMIT ?`, lim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AuditEntry{}
	for rows.Next() {
		var a domain.AuditEntry
		var at string
		if err := rows.Scan(&a.ID, &at, &a.Actor, &a.Action, &a.Target, &a.Details); err != nil {
			return nil, err
		}
		a.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------- migration planner ----------

// UpsertMigrationItem implements Store (audited).
func (s *SQLite) UpsertMigrationItem(ctx context.Context, it *domain.MigrationItem, actor string) error {
	it.UpdatedAt = s.now()
	if it.ID == "" {
		it.ID = NewID()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO migration_items(id, repo_id, group_key, track, operation, algorithm, status, owner, notes, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(group_key) DO UPDATE SET status=excluded.status, owner=excluded.owner, notes=excluded.notes, updated_at=excluded.updated_at`,
		it.ID, it.RepoID, it.GroupKey, it.Track, it.Operation, it.Algorithm, it.Status, it.Owner, it.Notes, ts(it.UpdatedAt)); err != nil {
		return err
	}
	if err := audit(ctx, tx, s.now(), actor, "migration.update", it.GroupKey, mustJSON(map[string]string{"status": it.Status, "owner": it.Owner})); err != nil {
		return err
	}
	return tx.Commit()
}

// ListMigrationItems implements Store.
func (s *SQLite) ListMigrationItems(ctx context.Context, repoID string) ([]domain.MigrationItem, error) {
	q := `SELECT id, repo_id, group_key, track, operation, algorithm, status, owner, notes, updated_at FROM migration_items`
	var args []any
	if repoID != "" {
		q += ` WHERE repo_id = ?`
		args = append(args, repoID)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.MigrationItem{}
	for rows.Next() {
		var it domain.MigrationItem
		var up string
		if err := rows.Scan(&it.ID, &it.RepoID, &it.GroupKey, &it.Track, &it.Operation, &it.Algorithm, &it.Status, &it.Owner, &it.Notes, &up); err != nil {
			return nil, err
		}
		it.UpdatedAt, _ = time.Parse(time.RFC3339Nano, up)
		out = append(out, it)
	}
	return out, rows.Err()
}

// SuppressFinding marks an active finding as suppressed immediately (the exception also applies on later scans).
func (s *SQLite) SuppressFinding(ctx context.Context, id, reason string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET lifecycle='suppressed', suppressed=1, suppressed_reason=? WHERE id=? AND lifecycle IN ('new','existing','reintroduced','suppressed')`, reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UnsuppressByException restores findings suppressed by a revoked exception to 'existing'.
func (s *SQLite) UnsuppressByException(ctx context.Context, exceptionID string) (int, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET lifecycle='existing', suppressed=0, suppressed_reason='' WHERE lifecycle='suppressed' AND suppressed_reason LIKE ? ESCAPE '\'`, "exception "+likeEscape(exceptionID)+":%")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

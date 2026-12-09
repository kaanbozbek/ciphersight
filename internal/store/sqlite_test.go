package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

func open(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrationsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.db")
	for i := 0; i < 2; i++ {
		s, err := OpenSQLite(p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.SchemaVersion(context.Background())
		if err != nil || v != 1 {
			t.Fatalf("schema version %d err %v", v, err)
		}
		s.Close()
	}
}

func fnd(path, fp string, sev domain.Severity) domain.Finding {
	return domain.Finding{IdentityKey: path + "#" + fp, Fingerprint: fp, RuleID: "CL-T-001", Algorithm: "MD5", Location: domain.Location{Path: path, Line: 1},
		EvidenceRedacted: `password = "hunter2-secret"`, Confidence: domain.ConfidenceHigh, Severity: sev, PQCStatus: domain.PQCNotApplicable, Scope: domain.ScopeProduction}
}

func TestLifecycleNewExistingResolvedReintroducedRename(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := &domain.Repository{Name: "r", Provider: "local", LocalPath: "/tmp/r", DefaultRef: "HEAD"}
	if err := s.CreateRepo(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRepo(ctx, &domain.Repository{Name: "dup", Provider: "local", LocalPath: "/tmp/r"}); err != ErrConflict {
		t.Fatalf("duplicate path should conflict, got %v", err)
	}
	apply := func(fs []domain.Finding, renames map[string]string) domain.Counts {
		sc := &domain.Scan{RepoID: repo.ID, Mode: domain.ModeCurrent, Status: domain.StatusRunning}
		if err := s.CreateScan(ctx, sc); err != nil {
			t.Fatal(err)
		}
		c, err := s.ApplySnapshot(ctx, SnapshotInput{RepoID: repo.ID, ScanID: sc.ID, Mode: domain.ModeCurrent, Commit: "c", At: time.Now(), Findings: fs, Renames: renames, AllowResolve: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	lc := func(key string) string {
		all, _, err := s.ListFindings(ctx, FindingFilter{RepoID: repo.ID, Status: "all", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range all {
			if f.IdentityKey == key {
				return string(f.Lifecycle)
			}
		}
		return "missing"
	}
	a, b := fnd("a.py", "fa", domain.SeverityHigh), fnd("b.py", "fb", domain.SeverityLow)
	if c := apply([]domain.Finding{a, b}, nil); c.New != 2 || c.Active != 2 {
		t.Fatalf("first scan counts %+v", c)
	}
	if c := apply([]domain.Finding{a}, nil); c.Resolved != 1 || lc("a.py#fa") != "existing" || lc("b.py#fb") != "resolved" {
		t.Fatalf("second scan: %+v a=%s b=%s", c, lc("a.py#fa"), lc("b.py#fb"))
	}
	if c := apply([]domain.Finding{a, b}, nil); c.Reintroduced != 1 || lc("b.py#fb") != "reintroduced" {
		t.Fatalf("third scan: %+v", c)
	}
	moved := fnd("moved/a.py", "fa", domain.SeverityHigh)
	apply([]domain.Finding{moved, b}, map[string]string{"a.py": "moved/a.py"})
	if lc("moved/a.py#fa") != "existing" || lc("a.py#fa") != "missing" {
		t.Fatalf("rename not remapped: %s %s", lc("moved/a.py#fa"), lc("a.py#fa"))
	}
	act, total, _ := s.ListFindings(ctx, FindingFilter{RepoID: repo.ID})
	if total != 2 || len(act) != 2 {
		t.Fatalf("active total %d", total)
	}
	for _, f := range act {
		if f.EvidenceRedacted == `password = "hunter2-secret"` {
			t.Fatal("evidence stored without redaction")
		}
	}
	// historical filter excludes active
	_, htotal, _ := s.ListFindings(ctx, FindingFilter{RepoID: repo.ID, Status: "historical"})
	if htotal != 0 {
		t.Fatalf("historical %d", htotal)
	}
	// suppression + revoke
	exp := time.Now().Add(48 * time.Hour)
	ex := &domain.PolicyException{PolicyID: "default", RepoID: repo.ID, Fingerprint: "fa", Reason: "accepted risk for test", ExpiresAt: &exp}
	if err := s.CreateException(ctx, ex, "tester"); err != nil {
		t.Fatal(err)
	}
	if err := s.SuppressFinding(ctx, act[0].ID, "exception "+ex.ID+": accepted"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.UnsuppressByException(ctx, ex.ID); n != 1 {
		t.Fatalf("unsuppress %d", n)
	}
	if audit, _ := s.ListAudit(ctx, 10); len(audit) == 0 || audit[0].Action != "exception.create" {
		t.Fatalf("audit log missing: %+v", audit)
	}
}

func TestPartialScanDoesNotResolveOutOfScope(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := &domain.Repository{Name: "r", Provider: "local", LocalPath: "/tmp/p"}
	s.CreateRepo(ctx, repo)
	sc := &domain.Scan{RepoID: repo.ID, Mode: domain.ModeCurrent, Status: domain.StatusRunning}
	s.CreateScan(ctx, sc)
	s.ApplySnapshot(ctx, SnapshotInput{RepoID: repo.ID, ScanID: sc.ID, Commit: "c", At: time.Now(), Findings: []domain.Finding{fnd("src/a.py", "1", domain.SeverityHigh), fnd("lib/b.py", "2", domain.SeverityHigh)}, AllowResolve: true})
	sc2 := &domain.Scan{RepoID: repo.ID, Mode: domain.ModeCurrent, Status: domain.StatusRunning}
	s.CreateScan(ctx, sc2)
	c, _ := s.ApplySnapshot(ctx, SnapshotInput{RepoID: repo.ID, ScanID: sc2.ID, Commit: "c", At: time.Now(), Findings: []domain.Finding{fnd("src/a.py", "1", domain.SeverityHigh)},
		InScope: func(p string) bool { return len(p) > 4 && p[:4] == "src/" }, AllowResolve: true})
	if c.Resolved != 0 {
		t.Fatal("out-of-scope finding resolved by a path-filtered scan")
	}
	sc3 := &domain.Scan{RepoID: repo.ID, Mode: domain.ModeCurrent, Status: domain.StatusRunning}
	s.CreateScan(ctx, sc3)
	c, _ = s.ApplySnapshot(ctx, SnapshotInput{RepoID: repo.ID, ScanID: sc3.ID, Commit: "c", At: time.Now(), Findings: nil, AllowResolve: false})
	if c.Resolved != 0 {
		t.Fatal("truncated scan resolved findings")
	}
}

func TestScanStateAndInterrupted(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := &domain.Repository{Name: "r", Provider: "local", LocalPath: "/tmp/q"}
	s.CreateRepo(ctx, repo)
	sc := &domain.Scan{RepoID: repo.ID, Mode: domain.ModeHistory, Status: domain.StatusRunning, Options: domain.ScanOptions{MaxCommits: 5}}
	s.CreateScan(ctx, sc)
	if n, _ := s.MarkInterrupted(ctx); n != 1 {
		t.Fatal("interrupted scan not marked")
	}
	got, _ := s.GetScan(ctx, sc.ID)
	if got.Status != domain.StatusFailed || got.Options.MaxCommits != 5 {
		t.Fatalf("%+v", got)
	}
	if _, _, err := s.ListFindings(ctx, FindingFilter{Sort: "evidence; DROP TABLE findings"}); err == nil {
		t.Fatal("unsafe sort accepted")
	}
}

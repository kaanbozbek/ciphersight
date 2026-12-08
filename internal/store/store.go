// Package store persists repositories, scans, findings, history, exceptions, audit log and migration
// planner state. Store is an interface so a PostgreSQL backend can be added; SQLite is the default.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

// ErrNotFound is returned for missing records.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned for uniqueness violations.
var ErrConflict = errors.New("conflict")

// FindingFilter narrows finding queries.
type FindingFilter struct {
	RepoID     string
	RuleID     string
	Algorithm  string
	Operation  string
	Severity   []string
	PQC        []string
	Confidence []string
	Scope      []string
	Path       string
	Status     string // active (default) | historical | suppressed | all | new | reintroduced
	Q          string
	ScanID     string
	Sort       string
	Desc       bool
	Limit      int
	Offset     int
}

// EventFilter narrows history event queries.
type EventFilter struct {
	RepoID    string
	FindingID string
	Type      string
	Limit     int
	Offset    int
}

// ScanFilter narrows scan queries.
type ScanFilter struct {
	RepoID string
	Status string
	Limit  int
	Offset int
}

// SnapshotInput is a completed scan to merge into finding lifecycle state.
type SnapshotInput struct {
	RepoID       string
	ScanID       string
	Mode         domain.ScanMode
	Commit       string
	At           time.Time
	Findings     []domain.Finding      // present at the scanned snapshot
	Historical   []domain.Finding      // resolved within a history window
	Events       []domain.HistoryEvent // FindingID holds the finding identity key
	Renames      map[string]string     // old path -> new path since the previous scan
	InScope      func(path string) bool
	AllowResolve bool // false for truncated/partial scans
}

// Store is the persistence interface.
type Store interface {
	Close() error
	Ping(ctx context.Context) error

	CreateRepo(ctx context.Context, r *domain.Repository) error
	GetRepo(ctx context.Context, id string) (*domain.Repository, error)
	ListRepos(ctx context.Context) ([]domain.Repository, error)

	CreateScan(ctx context.Context, s *domain.Scan) error
	UpdateScan(ctx context.Context, s *domain.Scan) error
	GetScan(ctx context.Context, id string) (*domain.Scan, error)
	ListScans(ctx context.Context, f ScanFilter) ([]domain.Scan, int, error)
	LatestCompletedScan(ctx context.Context, repoID string) (*domain.Scan, error)
	MarkInterrupted(ctx context.Context) (int, error)
	PruneScans(ctx context.Context, olderThan time.Time) (int, error)

	ApplySnapshot(ctx context.Context, in SnapshotInput) (domain.Counts, error)
	ListFindings(ctx context.Context, f FindingFilter) ([]domain.Finding, int, error)
	GetFinding(ctx context.Context, id string) (*domain.Finding, error)
	ListEvents(ctx context.Context, f EventFilter) ([]domain.HistoryEvent, int, error)

	SuppressFinding(ctx context.Context, id, reason string) error
	UnsuppressByException(ctx context.Context, exceptionID string) (int, error)
	CreateException(ctx context.Context, e *domain.PolicyException, actor string) error
	ListExceptions(ctx context.Context, policyID string) ([]domain.PolicyException, error)
	RevokeException(ctx context.Context, id, actor string) error
	ListAudit(ctx context.Context, limit int) ([]domain.AuditEntry, error)
	Audit(ctx context.Context, actor, action, target, details string) error

	UpsertMigrationItem(ctx context.Context, it *domain.MigrationItem, actor string) error
	ListMigrationItems(ctx context.Context, repoID string) ([]domain.MigrationItem, error)
}

// NewID returns a random 128-bit hex identifier.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

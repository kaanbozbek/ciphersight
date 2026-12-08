// Package jobs runs scans asynchronously with bounded concurrency, per-scan timeouts, cancellation and
// retention. The API never waits for a scan: it enqueues and the UI polls scan progress.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/gitintel"
	"github.com/kaanbozbek/ciphersight/internal/scanner"
	"github.com/kaanbozbek/ciphersight/internal/store"
)

// ErrQueueFull is returned when the scan queue is at capacity.
var ErrQueueFull = errors.New("scan queue is full")

// ErrNotCancellable is returned for scans that already finished.
var ErrNotCancellable = errors.New("scan is not running or queued")

// Config for the manager.
type Config struct {
	Workers       int
	QueueSize     int
	ScanTimeout   time.Duration
	RetentionDays int
	// Sync refreshes remote (https) repositories before a scan; nil disables remote repositories.
	Sync func(ctx context.Context, repo *domain.Repository) error
	// OnScanComplete is called in a separate goroutine after each successful scan.
	OnScanComplete func(sc *domain.Scan)
}

// Manager owns the scan queue and workers.
type Manager struct {
	Svc   *app.Service
	Store store.Store
	Log   *slog.Logger
	Cfg   Config

	queue   chan string
	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	wg      sync.WaitGroup
}

// New creates a manager.
func New(svc *app.Service, st store.Store, log *slog.Logger, cfg Config) *Manager {
	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.QueueSize < 1 {
		cfg.QueueSize = 16
	}
	if cfg.ScanTimeout <= 0 {
		cfg.ScanTimeout = 30 * time.Minute
	}
	return &Manager{Svc: svc, Store: st, Log: log, Cfg: cfg, queue: make(chan string, cfg.QueueSize), cancels: map[string]context.CancelFunc{}}
}

// Start launches workers and the retention loop; they stop when ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	if n, err := m.Store.MarkInterrupted(ctx); err == nil && n > 0 {
		m.Log.Warn("marked interrupted scans as failed", "count", n)
	}
	for i := 0; i < m.Cfg.Workers; i++ {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case id := <-m.queue:
					m.run(ctx, id)
				}
			}
		}()
	}
	if m.Cfg.RetentionDays > 0 {
		go m.retention(ctx)
	}
}

// Wait blocks until workers exit.
func (m *Manager) Wait() { m.wg.Wait() }

func (m *Manager) retention(ctx context.Context) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		cut := time.Now().Add(-time.Duration(m.Cfg.RetentionDays) * 24 * time.Hour)
		if n, err := m.Store.PruneScans(ctx, cut); err == nil && n > 0 {
			m.Log.Info("retention pruned scans", "count", n, "older_than_days", m.Cfg.RetentionDays)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Enqueue creates a queued scan and schedules it.
func (m *Manager) Enqueue(ctx context.Context, repo *domain.Repository, opt domain.ScanOptions) (*domain.Scan, error) {
	if opt.Mode == "" {
		opt.Mode = domain.ModeCurrent
	}
	if opt.Mode == domain.ModeHistory && !repo.IsGit {
		return nil, fmt.Errorf("history scans require a git repository")
	}
	if opt.Ref == "" {
		opt.Ref = repo.DefaultRef
	}
	if opt.PolicyID == "" {
		opt.PolicyID = "default"
	}
	if _, ok := m.Svc.Policies[opt.PolicyID]; !ok {
		return nil, fmt.Errorf("unknown policy %q", opt.PolicyID)
	}
	if opt.Mode == domain.ModeHistory && opt.MaxCommits <= 0 {
		opt.MaxCommits = 100
	}
	sc := &domain.Scan{RepoID: repo.ID, RepoName: repo.Name, Ref: opt.Ref, Mode: opt.Mode, Status: domain.StatusQueued, Options: opt, PolicyID: opt.PolicyID, Phase: "queued", RulepackVersion: m.Svc.Pack.Version}
	if err := m.Store.CreateScan(ctx, sc); err != nil {
		return nil, err
	}
	select {
	case m.queue <- sc.ID:
		return sc, nil
	default:
		now := time.Now()
		sc.Status, sc.Error, sc.FinishedAt = domain.StatusFailed, ErrQueueFull.Error(), &now
		_ = m.Store.UpdateScan(ctx, sc)
		return nil, ErrQueueFull
	}
}

// Cancel cancels a queued or running scan.
func (m *Manager) Cancel(ctx context.Context, id string) (*domain.Scan, error) {
	sc, err := m.Store.GetScan(ctx, id)
	if err != nil {
		return nil, err
	}
	if sc.Status.Terminal() {
		return sc, ErrNotCancellable
	}
	m.mu.Lock()
	cancel, running := m.cancels[id]
	m.mu.Unlock()
	if running {
		cancel()
		sc.Phase = "cancelling"
		_ = m.Store.UpdateScan(ctx, sc)
		return sc, nil
	}
	now := time.Now()
	sc.Status, sc.Phase, sc.FinishedAt = domain.StatusCancelled, "cancelled", &now
	return sc, m.Store.UpdateScan(ctx, sc)
}

func (m *Manager) run(parent context.Context, id string) {
	sc, err := m.Store.GetScan(parent, id)
	if err != nil || sc.Status != domain.StatusQueued {
		return // cancelled while queued or deleted
	}
	repo, err := m.Store.GetRepo(parent, sc.RepoID)
	if err != nil {
		m.fail(parent, sc, err)
		return
	}
	ctx, cancel := context.WithTimeout(parent, m.Cfg.ScanTimeout)
	m.mu.Lock()
	m.cancels[id] = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.cancels, id)
		m.mu.Unlock()
	}()
	start := time.Now()
	sc.Status, sc.StartedAt, sc.Phase, sc.Progress = domain.StatusRunning, &start, "starting", 0
	_ = m.Store.UpdateScan(parent, sc)
	m.Log.Info("scan started", "scan", id, "repo", repo.Name, "mode", sc.Mode)

	var last time.Time
	var pmu sync.Mutex
	prog := func(phase string, frac float64) {
		pmu.Lock()
		defer pmu.Unlock()
		if time.Since(last) < 400*time.Millisecond && frac < 1 {
			return
		}
		last = time.Now()
		sc.Phase, sc.Progress = phase, frac*0.95
		_ = m.Store.UpdateScan(parent, sc)
	}
	var out *app.Outcome
	if repo.Provider == domain.ProviderRemote {
		prog("fetching remote", 0)
		if m.Cfg.Sync == nil {
			err = errors.New("remote import is disabled on this server")
		} else {
			err = m.Cfg.Sync(ctx, repo)
		}
		if err != nil && ctx.Err() == nil {
			m.fail(parent, sc, fmt.Errorf("remote sync: %w", err))
			return
		} // cancellation/timeout during sync falls through to the handling below
	}
	if err == nil {
		if sc.Mode == domain.ModeHistory {
			out, err = m.Svc.ScanHistory(ctx, repo.LocalPath, sc.Options, prog)
		} else {
			out, err = m.Svc.ScanCurrent(ctx, repo.LocalPath, sc.Options, prog)
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) && parent.Err() == nil:
			now := time.Now()
			sc.Status, sc.Phase, sc.FinishedAt, sc.DurationMS = domain.StatusCancelled, "cancelled", &now, now.Sub(start).Milliseconds()
			_ = m.Store.UpdateScan(parent, sc)
			m.Log.Info("scan cancelled", "scan", id)
		case errors.Is(err, context.DeadlineExceeded):
			m.fail(parent, sc, fmt.Errorf("scan timed out after %s", m.Cfg.ScanTimeout))
		default:
			m.fail(parent, sc, err)
		}
		return
	}
	pmu.Lock()
	sc.Phase = "saving"
	pmu.Unlock()
	_ = m.Store.UpdateScan(parent, sc)

	exs, _ := m.Store.ListExceptions(parent, sc.PolicyID)
	var repoExs []domain.PolicyException
	for _, e := range exs {
		if e.RepoID == "" || e.RepoID == repo.ID {
			repoExs = append(repoExs, e)
		}
	}
	pr, err := m.Svc.ApplyPolicy(out, sc.PolicyID, repoExs, repo.ID, nil)
	if err != nil {
		m.fail(parent, sc, err)
		return
	}
	renames := map[string]string{}
	if repo.IsGit && out.Target.Commit != "" {
		if prev, err := m.Store.LatestCompletedScan(parent, repo.ID); err == nil && prev.CommitSHA != "" && prev.CommitSHA != out.Target.Commit {
			if gr, err := gitintel.Open(repo.LocalPath); err == nil {
				if gr.CommitExists(parent, prev.CommitSHA) {
					renames, _ = gr.Renames(parent, prev.CommitSHA, out.Target.Commit)
				}
				gr.Close()
			}
		}
	}
	matcher := scanner.NewMatcher(sc.Options.IncludePaths, sc.Options.ExcludePaths, true)
	counts, err := m.Store.ApplySnapshot(parent, store.SnapshotInput{
		RepoID: repo.ID, ScanID: sc.ID, Mode: sc.Mode, Commit: out.Target.Commit, At: time.Now(),
		Findings: out.Findings, Historical: out.Historical, Events: out.Events, Renames: renames,
		InScope: matcher.Match, AllowResolve: out.Coverage != nil && !out.Coverage.Truncated,
	})
	if err != nil {
		m.fail(parent, sc, err)
		return
	}
	now := time.Now()
	sc.Status, sc.Phase, sc.Progress, sc.FinishedAt, sc.DurationMS = domain.StatusCompleted, "completed", 1, &now, now.Sub(start).Milliseconds()
	sc.CommitSHA, sc.Ref, sc.Counts, sc.Coverage, sc.PolicyResult = out.Target.Commit, out.Target.Ref, counts, out.Coverage, pr.Outcome
	if err := m.Store.UpdateScan(parent, sc); err != nil {
		m.Log.Error("update scan", "err", err)
	}
	m.Log.Info("scan completed", "scan", id, "active", counts.Active, "new", counts.New, "resolved", counts.Resolved, "duration_ms", sc.DurationMS)
	if m.Cfg.OnScanComplete != nil {
		go m.Cfg.OnScanComplete(sc)
	}
}

func (m *Manager) fail(ctx context.Context, sc *domain.Scan, err error) {
	now := time.Now()
	sc.Status, sc.Phase, sc.Error, sc.FinishedAt = domain.StatusFailed, "failed", err.Error(), &now
	if sc.StartedAt != nil {
		sc.DurationMS = now.Sub(*sc.StartedAt).Milliseconds()
	}
	_ = m.Store.UpdateScan(ctx, sc)
	m.Log.Warn("scan failed", "scan", sc.ID, "err", err)
}

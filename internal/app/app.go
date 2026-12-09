// Package app orchestrates scan modes (current snapshot, history, base/head diff) on top of the scanner,
// gitintel and policy packages. CLI, API and background worker all call into this package.
package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/engine"
	"github.com/kaanbozbek/ciphersight/internal/gitintel"
	"github.com/kaanbozbek/ciphersight/internal/policy"
	"github.com/kaanbozbek/ciphersight/internal/redact"
	"github.com/kaanbozbek/ciphersight/internal/rules"
	"github.com/kaanbozbek/ciphersight/internal/scanner"
	policiesfs "github.com/kaanbozbek/ciphersight/policies"
	rulesfs "github.com/kaanbozbek/ciphersight/rules"
)

// Version is the CipherSight version (overridden at build time via -ldflags).
var Version = "0.1.0-dev"

// Service holds the engine and policies.
type Service struct {
	Engine   *engine.Engine
	Pack     *rules.Pack
	Policies map[string]*policy.Policy
	Limits   scanner.Limits
	Now      func() time.Time
}

// New loads the built-in rule pack and policies.
func New() (*Service, error) {
	pack, err := rules.Load(rulesfs.FS)
	if err != nil {
		return nil, fmt.Errorf("rule pack: %w", err)
	}
	pols, err := policy.LoadDir(policiesfs.FS, "builtin")
	if err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	s := &Service{Engine: engine.New(pack), Pack: pack, Policies: map[string]*policy.Policy{}, Limits: scanner.DefaultLimits(), Now: time.Now}
	for _, p := range pols {
		s.Policies[p.ID] = p
	}
	return s, nil
}

// AddPolicy registers a custom policy (e.g. from --policy or a policies directory).
func (s *Service) AddPolicy(p *policy.Policy) {
	if p.Kind == "" {
		p.Kind = "custom"
	}
	s.Policies[p.ID] = p
}

// Target describes what was scanned.
type Target struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	IsGit     bool   `json:"is_git"`
	Ref       string `json:"ref,omitempty"`
	Branch    string `json:"branch,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Origin    string `json:"origin,omitempty"`
	Shallow   bool   `json:"shallow,omitempty"`
	Snapshot  string `json:"snapshot"` // git-tree | directory
	CommitAt  string `json:"commit_time,omitempty"`
	CommitMsg string `json:"-"`
}

// Outcome is the result of a current or history scan.
type Outcome struct {
	Target       Target                `json:"target"`
	Mode         domain.ScanMode       `json:"mode"`
	Options      domain.ScanOptions    `json:"options"`
	Findings     []domain.Finding      `json:"findings"`            // active at the scanned snapshot
	Historical   []domain.Finding      `json:"historical_findings"` // resolved within the history window
	Events       []domain.HistoryEvent `json:"history_events"`
	Coverage     *domain.Coverage      `json:"coverage"`
	Policy       *policy.Result        `json:"policy,omitempty"`
	StartedAt    time.Time             `json:"started_at"`
	FinishedAt   time.Time             `json:"finished_at"`
	RulepackVer  string                `json:"rulepack_version"`
	HistoryOrder []gitintel.Commit     `json:"-"`
}

// Progress reports phase and fraction (0..1).
type Progress func(phase string, frac float64)

// OpenTarget inspects a path and returns git repo (if any).
func OpenTarget(ctx context.Context, p string) (Target, *gitintel.Repo, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return Target{}, nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Target{}, nil, err
	}
	t := Target{Path: real, Name: filepath.Base(real), Snapshot: "directory"}
	if gitintel.IsRepo(real) {
		repo, err := gitintel.Open(real)
		if err == nil {
			t.IsGit = true
			t.Snapshot = "git-tree"
			t.Branch = repo.CurrentBranch(ctx)
			t.Origin = redact.SanitizeOrigin(repo.Origin(ctx))
			t.Shallow = repo.IsShallow(ctx)
			return t, repo, nil
		}
	}
	return t, nil, nil
}

// ScanCurrent scans the HEAD snapshot of ref (git) or the directory contents.
func (s *Service) ScanCurrent(ctx context.Context, p string, opt domain.ScanOptions, prog Progress) (*Outcome, error) {
	start := s.Now()
	t, repo, err := OpenTarget(ctx, p)
	if err != nil {
		return nil, err
	}
	var src scanner.Source
	if repo != nil {
		defer repo.Close()
		ref := opt.Ref
		if ref == "" {
			ref = "HEAD"
		}
		sha, err := repo.ResolveRef(ctx, ref)
		if err != nil {
			return nil, err
		}
		t.Ref, t.Commit = ref, sha
		src = &gitintel.TreeSource{Repo: repo, Commit: sha}
	} else {
		if opt.Ref != "" && opt.Ref != "HEAD" {
			return nil, errors.New("ref selection requires a git repository")
		}
		fsrc, err := scanner.NewFSSource(t.Path)
		if err != nil {
			return nil, err
		}
		src = fsrc
	}
	sc := scanner.Scanner{Engine: s.Engine}
	res, err := sc.Scan(ctx, src, scanner.Options{Include: opt.IncludePaths, Exclude: opt.ExcludePaths, Limits: s.Limits, Progress: func(d, n int) {
		if prog != nil && n > 0 {
			prog("scanning", float64(d)/float64(n))
		}
	}})
	if err != nil {
		return nil, err
	}
	if repo == nil {
		res.Coverage.AddNote("Directory scan (not a Git repository): no commit attribution or history available.")
	}
	now := s.Now()
	for i := range res.Findings {
		res.Findings[i].Location.Commit = t.Commit
		res.Findings[i].Lifecycle = domain.LifecycleNew
		res.Findings[i].FirstSeen, res.Findings[i].LastSeen = &now, &now
		res.Findings[i].FirstSeenKind = string(domain.EventObserved)
		res.Findings[i].FirstSeenCommit, res.Findings[i].LastSeenCommit = t.Commit, t.Commit
	}
	opt.Mode = domain.ModeCurrent
	return &Outcome{Target: t, Mode: domain.ModeCurrent, Options: opt, Findings: res.Findings, Historical: []domain.Finding{}, Events: []domain.HistoryEvent{},
		Coverage: res.Coverage, StartedAt: start, FinishedAt: s.Now(), RulepackVer: s.Pack.Version}, nil
}

// ScanHistory walks first-parent history. Active findings reflect the newest commit in the window.
func (s *Service) ScanHistory(ctx context.Context, p string, opt domain.ScanOptions, prog Progress) (*Outcome, error) {
	start := s.Now()
	t, repo, err := OpenTarget(ctx, p)
	if err != nil {
		return nil, err
	}
	if repo == nil {
		return nil, errors.New("history scan requires a git repository")
	}
	defer repo.Close()
	ref := opt.Ref
	if ref == "" {
		ref = "HEAD"
	}
	max := opt.MaxCommits
	if max <= 0 {
		max = 100
	}
	w := gitintel.Walker{Repo: repo, Engine: s.Engine}
	hr, err := w.Walk(ctx, gitintel.HistoryOptions{Ref: ref, Log: gitintel.LogOptions{MaxCommits: max, Since: opt.Since, Until: opt.Until}, Include: opt.IncludePaths, Exclude: opt.ExcludePaths, Limits: s.Limits,
		Progress: func(phase string, frac float64) {
			if prog != nil {
				prog(phase, frac)
			}
		}})
	if err != nil {
		return nil, err
	}
	t.Ref, t.Commit = ref, hr.Head.SHA
	t.CommitAt = hr.Head.Time.Format(time.RFC3339)
	out := &Outcome{Target: t, Mode: domain.ModeHistory, Options: opt, Coverage: hr.Coverage, StartedAt: start, RulepackVer: s.Pack.Version, HistoryOrder: hr.Commits,
		Findings: []domain.Finding{}, Historical: []domain.Finding{}}
	out.Options.Mode = domain.ModeHistory
	out.Options.MaxCommits = max
	reintroduced := map[*gitintel.Tracked]bool{}
	for _, ev := range hr.Events {
		f := ev.Finding
		out.Events = append(out.Events, domain.HistoryEvent{Type: ev.Type, Commit: ev.Commit.SHA, CommitTime: ev.Commit.Time, Author: redact.Evidence(ev.Commit.Author),
			Subject: redact.Evidence(ev.Commit.Subject), Path: f.Location.Path, Line: f.Location.Line, RuleID: f.RuleID, Algorithm: f.Algorithm,
			Severity: f.Severity, PQCStatus: f.PQCStatus, FindingID: ev.FinalKey})
	}
	for _, tr := range hr.Tracked {
		for _, ev := range hr.Events {
			if ev.Type == domain.EventReintroduced && ev.FinalKey == tr.FinalKey {
				reintroduced[tr] = true
			}
		}
		f := tr.Finding
		f.IdentityKey = tr.FinalKey
		ft, lt := tr.FirstSeen.Time, tr.LastSeen.Time
		f.FirstSeen, f.LastSeen = &ft, &lt
		f.FirstSeenCommit, f.LastSeenCommit = tr.FirstSeen.SHA, tr.LastSeen.SHA
		f.FirstSeenKind = string(tr.FirstKind)
		if tr.RenamedOld != "" {
			f.RenamedFrom = tr.RenamedOld
		}
		if tr.Active {
			f.Location.Commit = hr.Head.SHA
			f.Lifecycle = domain.LifecycleExisting
			if reintroduced[tr] {
				f.Lifecycle = domain.LifecycleReintroduced
			}
			out.Findings = append(out.Findings, f)
		} else {
			f.Location.Commit = tr.LastSeen.SHA
			f.Lifecycle = domain.LifecycleResolved
			out.Historical = append(out.Historical, f)
		}
	}
	scanner.SortFindings(out.Findings)
	scanner.SortFindings(out.Historical)
	out.FinishedAt = s.Now()
	return out, nil
}

// ApplyPolicy evaluates a policy on the outcome (in place).
func (s *Service) ApplyPolicy(o *Outcome, policyID string, extra []domain.PolicyException, repoID string, gated func(*domain.Finding) bool) (*policy.Result, error) {
	if policyID == "" {
		policyID = "default"
	}
	p, ok := s.Policies[policyID]
	if !ok {
		return nil, fmt.Errorf("unknown policy %q", policyID)
	}
	if gated == nil {
		gated = func(*domain.Finding) bool { return true }
	}
	r := p.Evaluate(o.Findings, extra, repoID, s.Now(), gated)
	for i := range o.Findings {
		if o.Findings[i].Suppressed {
			o.Findings[i].Lifecycle = domain.LifecycleSuppressed
		}
	}
	o.Policy = &r
	return &r, nil
}

// DiffOutcome compares two snapshots.
type DiffOutcome struct {
	Target      Target            `json:"target"`
	Base        string            `json:"base"`
	BaseCommit  string            `json:"base_commit"`
	Head        string            `json:"head"`
	HeadCommit  string            `json:"head_commit"`
	New         []domain.Finding  `json:"new"`
	Removed     []domain.Finding  `json:"removed"`
	Unchanged   int               `json:"unchanged_count"`
	Renamed     map[string]string `json:"renamed_paths"`
	Policy      *policy.Result    `json:"policy,omitempty"`
	Regressions []domain.Finding  `json:"policy_regressions"`
	Coverage    *domain.Coverage  `json:"coverage"`
	Notes       []string          `json:"notes"`
}

// Diff scans base and head snapshots and classifies findings as new/removed (rename-aware).
func (s *Service) Diff(ctx context.Context, p, base, head string, opt domain.ScanOptions, policyID string) (*DiffOutcome, error) {
	t, repo, err := OpenTarget(ctx, p)
	if err != nil {
		return nil, err
	}
	if repo == nil {
		return nil, errors.New("diff requires a git repository")
	}
	defer repo.Close()
	bsha, err := repo.ResolveRef(ctx, base)
	if err != nil {
		return nil, err
	}
	hsha, err := repo.ResolveRef(ctx, head)
	if err != nil {
		return nil, err
	}
	sc := scanner.Scanner{Engine: s.Engine}
	so := scanner.Options{Include: opt.IncludePaths, Exclude: opt.ExcludePaths, Limits: s.Limits}
	br, err := sc.Scan(ctx, &gitintel.TreeSource{Repo: repo, Commit: bsha}, so)
	if err != nil {
		return nil, err
	}
	hr, err := sc.Scan(ctx, &gitintel.TreeSource{Repo: repo, Commit: hsha}, so)
	if err != nil {
		return nil, err
	}
	renames, _ := repo.Renames(ctx, bsha, hsha)
	baseKeys := map[string]domain.Finding{}
	for _, f := range br.Findings {
		k := f.IdentityKey
		if np, ok := renames[f.Location.Path]; ok {
			k = engine.IdentityKey(np, f.Fingerprint)
		}
		baseKeys[k] = f
	}
	d := &DiffOutcome{Target: t, Base: base, BaseCommit: bsha, Head: head, HeadCommit: hsha, Renamed: renames, Coverage: hr.Coverage,
		New: []domain.Finding{}, Removed: []domain.Finding{}, Regressions: []domain.Finding{}}
	headKeys := map[string]bool{}
	for _, f := range hr.Findings {
		headKeys[f.IdentityKey] = true
		f.Location.Commit = hsha
		if _, ok := baseKeys[f.IdentityKey]; ok {
			d.Unchanged++
			continue
		}
		f.Lifecycle = domain.LifecycleNew
		d.New = append(d.New, f)
	}
	for k, f := range baseKeys {
		if !headKeys[k] {
			f.Lifecycle = domain.LifecycleResolved
			f.Location.Commit = bsha
			d.Removed = append(d.Removed, f)
		}
	}
	scanner.SortFindings(d.Removed)
	if policyID == "" {
		policyID = "default"
	}
	pol, ok := s.Policies[policyID]
	if !ok {
		return nil, fmt.Errorf("unknown policy %q", policyID)
	}
	all := append([]domain.Finding{}, d.New...)
	r := pol.Evaluate(all, nil, "", s.Now(), nil) // only new findings are evaluated for regressions
	for _, f := range all {
		if !f.Suppressed && len(f.Violations) > 0 {
			d.Regressions = append(d.Regressions, f)
		}
	}
	d.New = all
	if len(d.Regressions) == 0 {
		r.Outcome = "pass"
	}
	r.GateScope = "new"
	d.Policy = &r
	d.Notes = append(d.Notes, "Only findings new in head (relative to base) are gated. Renames between base and head are matched by fingerprint.")
	return d, nil
}

// Package api exposes the REST API (/api/v1), health endpoints, the OpenAPI contract and the web UI.
package api

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/gitintel"
	"github.com/kaanbozbek/ciphersight/internal/jobs"
	"github.com/kaanbozbek/ciphersight/internal/policy"
	"github.com/kaanbozbek/ciphersight/internal/redact"
	"github.com/kaanbozbek/ciphersight/internal/remote"
	"github.com/kaanbozbek/ciphersight/internal/report"
	"github.com/kaanbozbek/ciphersight/internal/store"
)

//go:embed openapi.yaml
var openapiYAML []byte

// Settings are exposed read-only to the UI.
type Settings struct {
	Version         string               `json:"version"`
	RulepackVersion string               `json:"rulepack_version"`
	RuleCount       int                  `json:"rule_count"`
	Bind            string               `json:"bind"`
	AuthEnabled     bool                 `json:"auth_enabled"`
	WorkspaceRoots  []string             `json:"workspace_roots"`
	DataDir         string               `json:"data_dir"`
	Workers         int                  `json:"workers"`
	QueueSize       int                  `json:"queue_size"`
	ScanTimeout     string               `json:"scan_timeout"`
	MaxFileBytes    int64                `json:"max_file_bytes"`
	MaxFiles        int                  `json:"max_files"`
	MaxTotalBytes   int64                `json:"max_total_bytes"`
	DefaultExcludes []string             `json:"default_excludes"`
	RetentionDays     int                  `json:"retention_days"`
	DemoMode          bool                 `json:"demo_mode"`
	Telemetry         bool                 `json:"telemetry"`
	OutboundNetwork   bool                 `json:"outbound_network"`
	AutoScanInterval  string               `json:"auto_scan_interval"`
	WebhookConfigured bool                 `json:"webhook_configured"`
	RemoteImport      RemoteImportSettings `json:"remote_import"`
}

// RemoteImportSettings describes read-only HTTPS import (P1). Credentials are never exposed.
type RemoteImportSettings struct {
	Enabled        bool     `json:"enabled"`
	AllowedHosts   []string `json:"allowed_hosts"`
	AllowPrivate   bool     `json:"allow_private"`
	MaxBytes       int64    `json:"max_bytes"`
	Timeout        string   `json:"timeout"`
	CustomCA       bool     `json:"custom_ca"`
	CredentialFile bool     `json:"credentials_file"`
}

// Server wires handlers.
type Server struct {
	Svc       *app.Service
	Store     store.Store
	Jobs      *jobs.Manager
	Log       *slog.Logger
	Roots     []string // canonical workspace roots
	Settings  Settings
	Sec       Security
	UI        fs.FS // built SPA (may be nil)
	StartedAt time.Time
	Remote    *remote.Config // nil or empty allowlist: remote import disabled
	RemoteDir string         // where bare clones live (inside the data dir)
}

// Handler builds the full HTTP handler chain.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("GET /api/v1/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(openapiYAML)
	})
	mux.HandleFunc("GET /api/v1/meta", s.meta)
	mux.HandleFunc("GET /api/v1/repositories", s.listRepos)
	mux.HandleFunc("POST /api/v1/repositories", s.createRepo)
	mux.HandleFunc("GET /api/v1/repositories/{id}", s.getRepo)
	mux.HandleFunc("GET /api/v1/repositories/{id}/refs", s.repoRefs)
	mux.HandleFunc("GET /api/v1/repositories/{id}/diff", s.repoDiff)
	mux.HandleFunc("GET /api/v1/scans", s.listScans)
	mux.HandleFunc("POST /api/v1/scans", s.createScan)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.getScan)
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", s.cancelScan)
	mux.HandleFunc("GET /api/v1/findings", s.listFindings)
	mux.HandleFunc("GET /api/v1/findings/export", s.exportFindings)
	mux.HandleFunc("GET /api/v1/findings/{id}", s.getFinding)
	mux.HandleFunc("POST /api/v1/findings/{id}/exceptions", s.createException)
	mux.HandleFunc("GET /api/v1/exceptions", s.listExceptions)
	mux.HandleFunc("DELETE /api/v1/exceptions/{id}", s.revokeException)
	mux.HandleFunc("GET /api/v1/audit", s.listAudit)
	mux.HandleFunc("GET /api/v1/summary", s.summary)
	mux.HandleFunc("GET /api/v1/stats/repos", s.repoStats)
	mux.HandleFunc("GET /api/v1/inventory", s.inventory)
	mux.HandleFunc("GET /api/v1/history", s.history)
	mux.HandleFunc("GET /api/v1/migration", s.migration)
	mux.HandleFunc("POST /api/v1/migration/items", s.updateMigration)
	mux.HandleFunc("GET /api/v1/policies", s.listPolicies)
	mux.HandleFunc("GET /api/v1/policies/{id}", s.getPolicy)
	mux.HandleFunc("GET /api/v1/rules", s.listRules)
	mux.HandleFunc("GET /api/v1/rules/{id}", s.getRule)
	mux.HandleFunc("GET /api/v1/reports/{scanId}", s.reportHandler)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "unknown API endpoint", nil)
	})
	mux.HandleFunc("/", s.spa)
	return recoverer(s.Log, logging(s.Log, securityHeaders(guard(s.Sec, mux))))
}

// ---------- helpers ----------

type apiError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string, details map[string]any) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg, Details: details}})
}

func (s *Server) storeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found", nil)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "resource already exists", nil)
	default:
		s.Log.Error("internal error", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error", nil)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large", nil)
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON body: "+err.Error(), nil)
		return false
	}
	return true
}

type page[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

func qInt(r *http.Request, k string, def int) int {
	if v := r.URL.Query().Get(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func qList(r *http.Request, k string) []string {
	var out []string
	for _, v := range r.URL.Query()[k] {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func actor(r *http.Request) string {
	if r.Header.Get("Authorization") != "" {
		return "api-token"
	}
	return "local-user"
}

// ---------- health ----------

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "reason": "database"})
		return
	}
	if s.Svc.Pack == nil || len(s.Svc.Pack.Rules) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "reason": "rules"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ready", "rulepack_version": s.Svc.Pack.Version})
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Settings)
}

// ---------- repositories ----------

func (s *Server) listRepos(w http.ResponseWriter, r *http.Request) {
	repos, err := s.Store.ListRepos(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, page[domain.Repository]{Items: repos, Total: len(repos), Limit: len(repos)})
}

// ResolveWorkspacePath canonicalises p and verifies it lies inside an allowed workspace root.
func ResolveWorkspacePath(roots []string, p string) (string, error) {
	if strings.TrimSpace(p) == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("path is required")
	}
	if !filepath.IsAbs(p) {
		if len(roots) == 0 {
			return "", errors.New("no workspace roots configured")
		}
		p = filepath.Join(roots[0], p)
	}
	real, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", errors.New("path does not exist or is not accessible")
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", errors.New("path is not a directory")
	}
	for _, root := range roots {
		if real == root || strings.HasPrefix(real, root+string(filepath.Separator)) {
			return real, nil
		}
	}
	return "", errors.New("path is outside the allowed workspace roots")
}

func (s *Server) createRepo(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string `json:"name"`
		Path       string `json:"path"`
		DefaultRef string `json:"default_ref"`
		URL        string `json:"url"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.URL != "" {
		s.createRemoteRepo(w, r, in.Name, in.URL)
		return
	}
	real, err := ResolveWorkspacePath(s.Roots, in.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_path", err.Error(), map[string]any{"workspace_roots": s.Roots})
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = filepath.Base(real)
	}
	if len(name) > 100 {
		writeError(w, http.StatusBadRequest, "invalid_name", "name too long", nil)
		return
	}
	repo := &domain.Repository{Name: name, Provider: "local", LocalPath: real, DefaultRef: "HEAD"}
	if gitintel.IsRepo(real) {
		repo.IsGit = true
		if g, err := gitintel.Open(real); err == nil {
			repo.Origin = redact.SanitizeOrigin(g.Origin(r.Context()))
			if in.DefaultRef != "" {
				if _, err := g.ResolveRef(r.Context(), in.DefaultRef); err != nil {
					g.Close()
					writeError(w, http.StatusBadRequest, "invalid_ref", "ref cannot be resolved", nil)
					return
				}
				repo.DefaultRef = in.DefaultRef
			}
			g.Close()
		}
	}
	if err := s.Store.CreateRepo(r.Context(), repo); err != nil {
		s.storeErr(w, err)
		return
	}
	_ = s.Store.Audit(r.Context(), actor(r), "repository.create", repo.ID, repo.LocalPath)
	writeJSON(w, http.StatusCreated, repo)
}

// createRemoteRepo registers an https repository. The clone happens in the scan job (phase "fetching remote");
// an initial current-snapshot scan is enqueued immediately.
func (s *Server) createRemoteRepo(w http.ResponseWriter, r *http.Request, name, rawURL string) {
	if !s.Remote.Enabled() || s.RemoteDir == "" {
		writeError(w, http.StatusForbidden, "remote_import_disabled", "remote import is disabled; start the server with --remote-hosts (CIPHERSIGHT_REMOTE_HOSTS) listing the allowed Git hosts", nil)
		return
	}
	tg, err := s.Remote.Validate(rawURL)
	if err != nil {
		code := "invalid_url"
		if errors.Is(err, remote.ErrHostNotAllow) {
			code = "host_not_allowed"
		}
		writeError(w, http.StatusBadRequest, code, err.Error(), map[string]any{"allowed_hosts": s.Remote.AllowedHosts})
		return
	}
	if _, err := s.Remote.Pin(r.Context(), tg); err != nil {
		writeError(w, http.StatusBadRequest, "remote_target_rejected", err.Error(), nil)
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSuffix(path.Base(tg.URL), ".git")
	}
	if len(name) > 100 {
		writeError(w, http.StatusBadRequest, "invalid_name", "name too long", nil)
		return
	}
	repo := &domain.Repository{Name: name, Provider: domain.ProviderRemote, Origin: tg.URL, LocalPath: remote.DirFor(s.RemoteDir, tg.URL),
		DefaultRef: "HEAD", IsGit: true}
	if err := s.Store.CreateRepo(r.Context(), repo); err != nil {
		s.storeErr(w, err)
		return
	}
	_ = s.Store.Audit(r.Context(), actor(r), "repository.create_remote", repo.ID, tg.URL)
	if _, err := s.Jobs.Enqueue(r.Context(), repo, domain.ScanOptions{Mode: domain.ModeCurrent}); err != nil {
		s.Log.Warn("initial remote scan not enqueued", "repo", repo.ID, "err", err)
	}
	writeJSON(w, http.StatusCreated, repo)
}

func (s *Server) getRepo(w http.ResponseWriter, r *http.Request) {
	repo, err := s.Store.GetRepo(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, repo)
}

func (s *Server) repoRefs(w http.ResponseWriter, r *http.Request) {
	repo, err := s.Store.GetRepo(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	refs := []string{"HEAD"}
	if repo.IsGit {
		if g, err := gitintel.Open(repo.LocalPath); err == nil {
			if rs, err := g.Refs(r.Context()); err == nil {
				refs = append(refs, rs...)
			}
			g.Close()
		}
	}
	writeJSON(w, 200, map[string]any{"refs": refs})
}

func (s *Server) repoDiff(w http.ResponseWriter, r *http.Request) {
	repo, err := s.Store.GetRepo(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if !repo.IsGit {
		writeError(w, http.StatusBadRequest, "not_git", "diff requires a git repository", nil)
		return
	}
	base, head := r.URL.Query().Get("base"), r.URL.Query().Get("head")
	if head == "" {
		head = "HEAD"
	}
	for _, ref := range []string{base, head} {
		if err := gitintel.ValidateRef(ref); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_ref", "base and head must be valid refs", nil)
			return
		}
	}
	policyID := r.URL.Query().Get("policy_id")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	d, err := s.Svc.Diff(ctx, repo.LocalPath, base, head, domain.ScanOptions{}, policyID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "diff_failed", redact.Evidence(err.Error()), nil)
		return
	}
	d.Target.Path = ""
	writeJSON(w, 200, d)
}

// ---------- scans ----------

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	lim, off := qInt(r, "limit", 50), qInt(r, "offset", 0)
	items, total, err := s.Store.ListScans(r.Context(), store.ScanFilter{RepoID: r.URL.Query().Get("repo_id"), Status: r.URL.Query().Get("status"), Limit: lim, Offset: off})
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, page[domain.Scan]{Items: items, Total: total, Limit: lim, Offset: off})
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RepoID       string   `json:"repo_id"`
		Mode         string   `json:"mode"`
		Ref          string   `json:"ref"`
		MaxCommits   int      `json:"max_commits"`
		Since        string   `json:"since"`
		Until        string   `json:"until"`
		IncludePaths []string `json:"include_paths"`
		ExcludePaths []string `json:"exclude_paths"`
		PolicyID     string   `json:"policy_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	repo, err := s.Store.GetRepo(r.Context(), in.RepoID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	mode := domain.ScanMode(in.Mode)
	if mode == "" {
		mode = domain.ModeCurrent
	}
	if mode != domain.ModeCurrent && mode != domain.ModeHistory {
		writeError(w, http.StatusBadRequest, "invalid_mode", "mode must be current or history", nil)
		return
	}
	if in.MaxCommits < 0 || in.MaxCommits > 10000 {
		writeError(w, http.StatusBadRequest, "invalid_max_commits", "max_commits must be between 1 and 10000", nil)
		return
	}
	if in.Ref != "" {
		if err := gitintel.ValidateRef(in.Ref); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_ref", err.Error(), nil)
			return
		}
	}
	if len(in.IncludePaths)+len(in.ExcludePaths) > 100 {
		writeError(w, http.StatusBadRequest, "too_many_paths", "at most 100 include/exclude patterns", nil)
		return
	}
	sc, err := s.Jobs.Enqueue(r.Context(), repo, domain.ScanOptions{Mode: mode, Ref: in.Ref, MaxCommits: in.MaxCommits, Since: in.Since, Until: in.Until,
		IncludePaths: in.IncludePaths, ExcludePaths: in.ExcludePaths, PolicyID: in.PolicyID})
	if err != nil {
		if errors.Is(err, jobs.ErrQueueFull) {
			writeError(w, http.StatusServiceUnavailable, "queue_full", err.Error(), nil)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_scan", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, sc)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	sc, err := s.Store.GetScan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, sc)
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	sc, err := s.Jobs.Cancel(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, jobs.ErrNotCancellable) {
			writeError(w, http.StatusConflict, "not_cancellable", "scan already finished", map[string]any{"status": sc.Status})
			return
		}
		s.storeErr(w, err)
		return
	}
	_ = s.Store.Audit(r.Context(), actor(r), "scan.cancel", sc.ID, "")
	writeJSON(w, http.StatusAccepted, sc)
}

// ---------- findings ----------

func findingFilter(r *http.Request) store.FindingFilter {
	q := r.URL.Query()
	return store.FindingFilter{RepoID: q.Get("repo_id"), RuleID: q.Get("rule_id"), Algorithm: q.Get("algorithm"), Operation: q.Get("operation"),
		Severity: qList(r, "severity"), PQC: qList(r, "pqc_status"), Confidence: qList(r, "confidence"), Scope: qList(r, "scope"), Path: q.Get("path"),
		Status: q.Get("status"), Q: q.Get("q"), ScanID: q.Get("scan_id"), Sort: q.Get("sort"), Desc: q.Get("order") == "desc",
		Limit: qInt(r, "limit", 50), Offset: qInt(r, "offset", 0)}
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	f := findingFilter(r)
	items, total, err := s.Store.ListFindings(r.Context(), f)
	if err != nil {
		if strings.HasPrefix(err.Error(), "invalid") {
			writeError(w, http.StatusBadRequest, "invalid_filter", err.Error(), nil)
			return
		}
		s.storeErr(w, err)
		return
	}
	lim, _ := clampPage(f.Limit)
	writeJSON(w, 200, page[domain.Finding]{Items: items, Total: total, Limit: lim, Offset: f.Offset})
}

// csvSafe prefixes formula-triggering characters to prevent spreadsheet injection.
func csvSafe(s string) string {
	if len(s) > 0 {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "\t" + s
		}
	}
	return s
}

func (s *Server) exportFindings(w http.ResponseWriter, r *http.Request) {
	f := findingFilter(r)
	f.Limit = 10000
	f.Offset = 0
	items, _, err := s.Store.ListFindings(r.Context(), f)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ciphersight-findings.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"id", "severity", "pqc_status", "algorithm", "primitive", "operation",
		"key_bits", "parameter", "path", "line", "rule_id", "rule_title",
		"confidence", "lifecycle_status", "scope", "usage", "first_seen", "repo_id",
	})
	for _, fi := range items {
		kb := ""
		if fi.KeyBitsKnown {
			kb = strconv.Itoa(fi.KeyBits)
		}
		fs := ""
		if fi.FirstSeen != nil {
			fs = fi.FirstSeen.Format("2006-01-02")
		}
		_ = cw.Write([]string{
			fi.ID, string(fi.Severity), string(fi.PQCStatus),
			csvSafe(fi.Algorithm), csvSafe(fi.Primitive), string(fi.Operation),
			kb, csvSafe(fi.Parameter), csvSafe(fi.Location.Path), strconv.Itoa(fi.Location.Line),
			fi.RuleID, csvSafe(fi.RuleTitle),
			string(fi.Confidence), string(fi.Lifecycle), string(fi.Scope), csvSafe(fi.Usage), fs, fi.RepoID,
		})
	}
	cw.Flush()
}

func clampPage(l int) (int, bool) {
	if l <= 0 || l > 500 {
		return 50, false
	}
	return l, true
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.Store.GetFinding(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	evs, _, _ := s.Store.ListEvents(r.Context(), store.EventFilter{FindingID: f.ID, Limit: 200})
	repo, _ := s.Store.GetRepo(r.Context(), f.RepoID)
	name := ""
	if repo != nil {
		name = repo.Name
	}
	writeJSON(w, 200, map[string]any{"finding": f, "history": evs, "repository": name})
}

func (s *Server) createException(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason    string `json:"reason"`
		ExpiresAt string `json:"expires_at"` // YYYY-MM-DD
		PolicyID  string `json:"policy_id"`
		Match     string `json:"match"` // fingerprint (default) | rule_path
	}
	if !decode(w, r, &in) {
		return
	}
	f, err := s.Store.GetFinding(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	fieldErrs := map[string]any{}
	if len(in.Reason) < 10 || len(in.Reason) > 1000 {
		fieldErrs["reason"] = "reason must be 10-1000 characters"
	}
	exp, err := time.Parse("2006-01-02", in.ExpiresAt)
	now := time.Now()
	if err != nil {
		fieldErrs["expires_at"] = "expires_at must be a date (YYYY-MM-DD)"
	} else if !exp.After(now) || exp.After(now.AddDate(2, 0, 0)) {
		fieldErrs["expires_at"] = "expiry must be in the future and within 2 years"
	}
	if in.PolicyID == "" {
		in.PolicyID = "default"
	}
	if _, ok := s.Svc.Policies[in.PolicyID]; !ok {
		fieldErrs["policy_id"] = "unknown policy"
	}
	if len(fieldErrs) > 0 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid exception", map[string]any{"fields": fieldErrs})
		return
	}
	ex := &domain.PolicyException{PolicyID: in.PolicyID, RepoID: f.RepoID, Reason: redact.Evidence(in.Reason), ExpiresAt: &exp}
	if in.Match == "rule_path" {
		ex.RuleID, ex.PathGlob = f.RuleID, f.Location.Path
	} else {
		ex.Fingerprint, ex.PathGlob = f.Fingerprint, f.Location.Path
	}
	if err := s.Store.CreateException(r.Context(), ex, actor(r)); err != nil {
		s.storeErr(w, err)
		return
	}
	reason := fmt.Sprintf("exception %s: %s (expires %s)", ex.ID, ex.Reason, exp.Format("2006-01-02"))
	_ = s.Store.SuppressFinding(r.Context(), f.ID, reason)
	writeJSON(w, http.StatusCreated, ex)
}

func (s *Server) listExceptions(w http.ResponseWriter, r *http.Request) {
	exs, err := s.Store.ListExceptions(r.Context(), r.URL.Query().Get("policy_id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	for _, p := range s.Svc.Policies {
		exs = append(exs, p.ExceptionsFrom()...)
	}
	writeJSON(w, 200, page[domain.PolicyException]{Items: exs, Total: len(exs), Limit: len(exs)})
}

func (s *Server) revokeException(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.RevokeException(r.Context(), id, actor(r)); err != nil {
		s.storeErr(w, err)
		return
	}
	n, _ := s.Store.UnsuppressByException(r.Context(), id)
	writeJSON(w, 200, map[string]any{"revoked": id, "findings_restored": n})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListAudit(r.Context(), qInt(r, "limit", 100))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, page[domain.AuditEntry]{Items: items, Total: len(items), Limit: len(items)})
}

// ---------- aggregates ----------

func (s *Server) activeFindings(ctx context.Context, repoID string) ([]domain.Finding, error) {
	fs, _, err := s.Store.ListFindings(ctx, store.FindingFilter{RepoID: repoID, Status: "active", Limit: -1})
	return fs, err
}

func (s *Server) repoNames(ctx context.Context) map[string]string {
	m := map[string]string{}
	if repos, err := s.Store.ListRepos(ctx); err == nil {
		for _, r := range repos {
			m[r.ID] = r.Name
		}
	}
	return m
}

type repoStatRow struct {
	RepoID         string     `json:"repo_id"`
	Name           string     `json:"name"`
	Active         int        `json:"active"`
	Critical       int        `json:"critical"`
	High           int        `json:"high"`
	HighCritical   int        `json:"high_critical"`
	PQCVuln        int        `json:"pqc_vulnerable"`
	RiskScore      int        `json:"risk_score"`
	LastScanAt     *time.Time `json:"last_scan_at"`
	LastScanStatus string     `json:"last_scan_status"`
}

func (s *Server) repoStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repos, _ := s.Store.ListRepos(ctx)
	active, err := s.activeFindings(ctx, "")
	if err != nil {
		s.storeErr(w, err)
		return
	}
	statMap := make(map[string]*repoStatRow, len(repos))
	for _, rp := range repos {
		rp := rp
		statMap[rp.ID] = &repoStatRow{RepoID: rp.ID, Name: rp.Name, LastScanAt: rp.LastScanAt, LastScanStatus: rp.LastScanStatus}
	}
	for _, f := range active {
		st := statMap[f.RepoID]
		if st == nil {
			continue
		}
		st.Active++
		switch f.Severity {
		case domain.SeverityCritical:
			st.Critical++
			st.HighCritical++
		case domain.SeverityHigh:
			st.High++
			st.HighCritical++
		}
		if f.PQCStatus == domain.PQCVulnerable {
			st.PQCVuln++
		}
	}
	out := make([]repoStatRow, 0, len(statMap))
	for _, st := range statMap {
		st.RiskScore = st.Critical*10 + st.High*5 + st.PQCVuln*2 + st.Active
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RiskScore > out[j].RiskScore
	})
	writeJSON(w, 200, map[string]any{"repos": out})
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repoID := r.URL.Query().Get("repo_id")
	active, err := s.activeFindings(ctx, repoID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	_, histTotal, err := s.Store.ListFindings(ctx, store.FindingFilter{RepoID: repoID, Status: "historical", Limit: 1})
	if err != nil {
		s.storeErr(w, err)
		return
	}
	_, suppTotal, _ := s.Store.ListFindings(ctx, store.FindingFilter{RepoID: repoID, Status: "suppressed", Limit: 1})
	sum := report.Summarize(active, nil)
	sum.Historical = histTotal
	sum.Suppressed = suppTotal
	repos, _ := s.Store.ListRepos(ctx)
	names := map[string]string{}
	for _, rp := range repos {
		names[rp.ID] = rp.Name
	}
	scans, _, _ := s.Store.ListScans(ctx, store.ScanFilter{RepoID: repoID, Limit: 10})
	all, _, _ := s.Store.ListScans(ctx, store.ScanFilter{RepoID: repoID, Status: "completed", Limit: 60})
	type trendPt struct {
		At       time.Time `json:"at"`
		ScanID   string    `json:"scan_id"`
		Repo     string    `json:"repo"`
		Active   int       `json:"active"`
		Resolved int       `json:"resolved"`
		New      int       `json:"new"`
	}
	trend := []trendPt{}
	for i := len(all) - 1; i >= 0; i-- {
		sc := all[i]
		if sc.Mode != domain.ModeCurrent && sc.Mode != domain.ModeHistory {
			continue
		}
		trend = append(trend, trendPt{At: sc.CreatedAt, ScanID: sc.ID, Repo: sc.RepoName, Active: sc.Counts.Active, Resolved: sc.Counts.Resolved, New: sc.Counts.New})
	}
	type topRepo struct {
		RepoID       string `json:"repo_id"`
		Name         string `json:"name"`
		Active       int    `json:"active"`
		HighCritical int    `json:"high_critical"`
		PQCVuln      int    `json:"pqc_vulnerable"`
	}
	tops := map[string]*topRepo{}
	for _, f := range active {
		t, ok := tops[f.RepoID]
		if !ok {
			t = &topRepo{RepoID: f.RepoID, Name: names[f.RepoID]}
			tops[f.RepoID] = t
		}
		t.Active++
		if f.Severity == domain.SeverityHigh || f.Severity == domain.SeverityCritical {
			t.HighCritical++
		}
		if f.PQCStatus == domain.PQCVulnerable {
			t.PQCVuln++
		}
	}
	topList := []topRepo{}
	for _, t := range tops {
		topList = append(topList, *t)
	}
	sort.Slice(topList, func(i, j int) bool {
		if topList[i].HighCritical != topList[j].HighCritical {
			return topList[i].HighCritical > topList[j].HighCritical
		}
		return topList[i].Active > topList[j].Active
	})
	if len(topList) > 5 {
		topList = topList[:5]
	}
	scanned := 0
	for _, rp := range repos {
		if rp.LastScanAt != nil && (repoID == "" || rp.ID == repoID) {
			scanned++
		}
	}
	writeJSON(w, 200, map[string]any{"summary": sum, "repositories_total": len(repos), "repositories_scanned": scanned, "recent_scans": scans, "trend": trend, "top_repositories": topList})
}

func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	active, err := s.activeFindings(r.Context(), r.URL.Query().Get("repo_id"))
	if err != nil {
		s.storeErr(w, err)
		return
	}
	names := s.repoNames(r.Context())
	inv := report.Inventory(active, func(id string) string { return names[id] })
	unknownAlg, unknownBits := 0, 0
	for _, f := range active {
		if f.Algorithm == "unknown" {
			unknownAlg++
		}
		if !f.KeyBitsKnown && (f.Facts["family"] == "rsa" || f.Facts["family"] == "dh" || f.Facts["family"] == "dsa") {
			unknownBits++
		}
	}
	writeJSON(w, 200, map[string]any{"items": inv, "total_assets": len(inv), "total_occurrences": len(active), "unknown_algorithm": unknownAlg, "unknown_key_size": unknownBits})
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	repoID := r.URL.Query().Get("repo_id")
	lim, off := qInt(r, "limit", 100), qInt(r, "offset", 0)
	evs, total, err := s.Store.ListEvents(r.Context(), store.EventFilter{RepoID: repoID, Type: r.URL.Query().Get("type"), Limit: lim, Offset: off})
	if err != nil {
		s.storeErr(w, err)
		return
	}
	var cov *domain.Coverage
	var scanID string
	hs, _, _ := s.Store.ListScans(r.Context(), store.ScanFilter{RepoID: repoID, Status: "completed", Limit: 50})
	for _, sc := range hs {
		if sc.Mode == domain.ModeHistory {
			if full, err := s.Store.GetScan(r.Context(), sc.ID); err == nil {
				cov, scanID = full.Coverage, sc.ID
			}
			break
		}
	}
	writeJSON(w, 200, map[string]any{"items": evs, "total": total, "limit": lim, "offset": off, "history_scan_id": scanID, "coverage": cov})
}

type migrationView struct {
	report.BacklogItem
	RepoName     string `json:"repo_name"`
	Status       string `json:"status"`
	Owner        string `json:"owner"`
	Notes        string `json:"notes"`
	UpdatedAt    string `json:"updated_at,omitempty"`
	Verification string `json:"verification"`
}

func (s *Server) migration(w http.ResponseWriter, r *http.Request) {
	repoID := r.URL.Query().Get("repo_id")
	active, err := s.activeFindings(r.Context(), repoID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	names := s.repoNames(r.Context())
	items, err := s.Store.ListMigrationItems(r.Context(), repoID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	state := map[string]domain.MigrationItem{}
	for _, it := range items {
		state[it.GroupKey] = it
	}
	out := []migrationView{}
	seen := map[string]bool{}
	for _, b := range report.Backlog(active) {
		v := migrationView{BacklogItem: b, RepoName: names[b.RepoID], Status: "planned", Verification: "open"}
		if st, ok := state[b.GroupKey]; ok {
			v.Status, v.Owner, v.Notes, v.UpdatedAt = st.Status, st.Owner, st.Notes, st.UpdatedAt.Format(time.RFC3339)
		}
		if v.Status == "done" {
			v.Verification = "pending_rescan" // still has active findings: marking done never resolves findings
		}
		seen[b.GroupKey] = true
		out = append(out, v)
	}
	// Items marked done whose findings are gone after a rescan are verified.
	for _, it := range items {
		if seen[it.GroupKey] {
			continue
		}
		v := migrationView{BacklogItem: report.BacklogItem{GroupKey: it.GroupKey, RepoID: it.RepoID, Track: it.Track, Operation: it.Operation, Algorithm: it.Algorithm, Count: 0},
			RepoName: names[it.RepoID], Status: it.Status, Owner: it.Owner, Notes: it.Notes, UpdatedAt: it.UpdatedAt.Format(time.RFC3339)}
		if it.Status == "done" {
			v.Verification = "verified_by_rescan"
		} else {
			v.Verification = "no_active_findings"
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

func (s *Server) updateMigration(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupKey string `json:"group_key"`
		Status   string `json:"status"`
		Owner    string `json:"owner"`
		Notes    string `json:"notes"`
	}
	if !decode(w, r, &in) {
		return
	}
	switch in.Status {
	case "planned", "in_progress", "done":
	default:
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "status must be planned, in_progress or done", map[string]any{"fields": map[string]string{"status": "invalid"}})
		return
	}
	parts := strings.Split(in.GroupKey, "|")
	if len(parts) != 4 || len(in.Owner) > 120 || len(in.Notes) > 4000 {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid group_key, owner or notes", nil)
		return
	}
	if _, err := s.Store.GetRepo(r.Context(), parts[0]); err != nil {
		s.storeErr(w, err)
		return
	}
	it := &domain.MigrationItem{RepoID: parts[0], GroupKey: in.GroupKey, Track: parts[1], Operation: parts[2], Algorithm: parts[3], Status: in.Status,
		Owner: redact.Evidence(in.Owner), Notes: redact.String(in.Notes)}
	if err := s.Store.UpsertMigrationItem(r.Context(), it, actor(r)); err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, 200, it)
}

// ---------- policies & rules ----------

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	ids := make([]string, 0, len(s.Svc.Policies))
	for id := range s.Svc.Policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := []any{}
	for _, id := range ids {
		out = append(out, s.Svc.Policies[id])
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.Svc.Policies[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "policy not found", nil)
		return
	}
	exs, _ := s.Store.ListExceptions(r.Context(), p.ID)
	writeJSON(w, 200, map[string]any{"policy": p, "api_exceptions": exs})
}

type ruleView struct {
	ID          string             `json:"id"`
	Title       string             `json:"title"`
	Description string             `json:"description"`
	Category    string             `json:"category"`
	Languages   []string           `json:"languages"`
	Matcher     string             `json:"matcher"`
	Confidence  string             `json:"confidence"`
	Severity    string             `json:"severity"`
	PQCStatus   string             `json:"pqc_status"`
	Remediation string             `json:"remediation"`
	References  []domain.Reference `json:"references"`
	Version     int                `json:"version"`
	Source      string             `json:"source"`
	Tests       int                `json:"tests"`
}

func (s *Server) ruleViews() []ruleView {
	out := []ruleView{}
	for _, ru := range s.Svc.Pack.Rules {
		out = append(out, ruleView{ID: ru.ID, Title: ru.Title, Description: ru.Description, Category: ru.Category, Languages: ru.Languages, Matcher: ru.Matcher.Type,
			Confidence: ru.Confidence, Severity: ru.Severity, PQCStatus: ru.PQCStatus, Remediation: ru.Remediation, References: s.Svc.Pack.ResolveRefs(ru.References),
			Version: ru.Version, Source: ru.Source, Tests: len(ru.Tests.Positive) + len(ru.Tests.Negative)})
	}
	return out
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rv := s.ruleViews()
	writeJSON(w, 200, map[string]any{"items": rv, "total": len(rv), "rulepack_version": s.Svc.Pack.Version})
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request) {
	for _, rv := range s.ruleViews() {
		if rv.ID == r.PathValue("id") {
			writeJSON(w, 200, rv)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "rule not found", nil)
}

// ---------- reports ----------

// BuildScanReport reconstructs the canonical report for a completed scan from the database.
func (s *Server) BuildScanReport(ctx context.Context, scanID string) (*report.Report, error) {
	sc, err := s.Store.GetScan(ctx, scanID)
	if err != nil {
		return nil, err
	}
	if sc.Status != domain.StatusCompleted {
		return nil, fmt.Errorf("scan is %s", sc.Status)
	}
	repo, err := s.Store.GetRepo(ctx, sc.RepoID)
	if err != nil {
		return nil, err
	}
	present, _, err := s.Store.ListFindings(ctx, store.FindingFilter{ScanID: scanID, Status: "all", Limit: -1, Sort: "path"})
	if err != nil {
		return nil, err
	}
	var hist []domain.Finding
	var evs []domain.HistoryEvent
	if sc.Mode == domain.ModeHistory {
		all, _, _ := s.Store.ListFindings(ctx, store.FindingFilter{RepoID: repo.ID, Status: "historical", Limit: -1, Sort: "path"})
		hist = all
		evs, _, _ = s.Store.ListEvents(ctx, store.EventFilter{RepoID: repo.ID, Limit: 500})
	}
	started, finished := sc.CreatedAt, sc.CreatedAt
	if sc.StartedAt != nil {
		started = *sc.StartedAt
	}
	if sc.FinishedAt != nil {
		finished = *sc.FinishedAt
	}
	rep := report.Build(report.Input{ScanID: sc.ID, Version: s.Settings.Version, RulepackVer: sc.RulepackVersion,
		Repo: report.RepoInfo{Name: repo.Name, Origin: repo.Origin, IsGit: repo.IsGit, Ref: sc.Ref, Commit: sc.CommitSHA, Snapshot: map[bool]string{true: "git-tree", false: "directory"}[repo.IsGit]},
		Mode: sc.Mode, Options: sc.Options, Started: started, Finished: finished, Baseline: "previous scans of this repository",
		Findings: present, Historical: hist, Events: evs, Coverage: sc.Coverage, Now: time.Now()})
	if sc.PolicyID != "" {
		if p, ok := s.Svc.Policies[sc.PolicyID]; ok {
			viol := 0
			for _, f := range rep.Findings {
				if len(f.Violations) > 0 && !f.Suppressed {
					viol++
				}
			}
			gate := "all"
			if p.Constraints.GateNewOnly {
				gate = "new"
			}
			rep.Policy = &policy.Result{PolicyID: p.ID, PolicyVersion: p.Version, Outcome: sc.PolicyResult, GateScope: gate, Violations: viol, FailingFindings: []string{}, ExpiredExceptions: []string{}}
		}
	}
	return rep, nil
}

func (s *Server) reportHandler(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "html"
	}
	rep, err := s.BuildScanReport(r.Context(), r.PathValue("scanId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.storeErr(w, err)
			return
		}
		writeError(w, http.StatusConflict, "report_unavailable", err.Error(), nil)
		return
	}
	var buf bytes.Buffer
	var ctype, ext string
	switch format {
	case "html":
		err, ctype, ext = report.WriteHTML(&buf, rep), "text/html; charset=utf-8", "html"
	case "json":
		err, ctype, ext = report.WriteJSON(&buf, rep), "application/json", "json"
	case "sarif":
		err, ctype, ext = report.WriteSARIF(&buf, rep, s.Svc.Pack), "application/sarif+json", "sarif"
	case "cbom":
		err, ctype, ext = report.WriteCBOM(&buf, rep), "application/vnd.cyclonedx+json", "cdx.json"
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "format must be html, json, sarif or cbom", nil)
		return
	}
	if err != nil {
		s.Log.Error("report render", "err", err)
		writeError(w, http.StatusInternalServerError, "export_failed", "report rendering failed", nil)
		return
	}
	name := fmt.Sprintf("ciphersight-%s-%s.%s", sanitizeName(rep.Repository.Name), rep.Scan.ID[:8], ext)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if format == "html" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, &buf)
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "repo"
	}
	return b.String()
}

// ---------- SPA ----------

func (s *Server) spa(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
		return
	}
	if s.UI == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "CipherSight API is running. The web UI is not built into this binary (run `make build`).")
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p != "" {
		if st, err := fs.Stat(s.UI, p); err == nil && !st.IsDir() {
			if strings.HasPrefix(p, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, s.UI, p)
			return
		}
	}
	b, err := fs.ReadFile(s.UI, "index.html")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "CipherSight API is running. The web UI is not built into this binary (run `make build`).")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

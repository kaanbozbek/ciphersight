// Package server configures and runs the API, background workers and optional demo mode.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/kaanbozbek/ciphersight/internal/configenv"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/api"
	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/demo"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/jobs"
	"github.com/kaanbozbek/ciphersight/internal/policy"
	"github.com/kaanbozbek/ciphersight/internal/remote"
	"github.com/kaanbozbek/ciphersight/internal/scanner"
	"github.com/kaanbozbek/ciphersight/internal/store"
	"github.com/kaanbozbek/ciphersight/web"
)

// Config holds server settings (flags override environment variables).
type Config struct {
	Addr              string
	DataDir           string
	WorkspaceRoots    []string
	Token             string
	AllowedHosts      []string
	AllowInsecureBind bool
	Demo              bool
	Workers           int
	QueueSize         int
	ScanTimeout       time.Duration
	RetentionDays     int
	MaxFileBytes      int64
	MaxFiles          int
	MaxTotalBytes     int64
	PoliciesDir       string
	Remote            remote.Config
	AutoScanInterval  time.Duration
	WebhookURL        string
}

func env(k, def string) string {
	if v := configenv.Get(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(configenv.Get(k)); err == nil {
		return v
	}
	return def
}

func envBool(k string) bool {
	v := strings.ToLower(configenv.Get(k))
	return v == "1" || v == "true" || v == "yes"
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// existingPath prefers a new installation, reusing an older installation in place.
func existingPath(dir, current, legacy string) string {
	path := filepath.Join(dir, current)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		return path
	}
	old := filepath.Join(dir, legacy)
	if _, err := os.Stat(old); err == nil {
		return old
	}
	return path
}

// ParseFlags reads configuration from flags and CIPHERSIGHT_* environment variables.
func ParseFlags(args []string, stderr io.Writer) (*Config, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := &Config{}
	fs.StringVar(&c.Addr, "addr", env("CIPHERSIGHT_ADDR", "127.0.0.1:8080"), "listen address (loopback by default)")
	fs.StringVar(&c.DataDir, "data-dir", env("CIPHERSIGHT_DATA_DIR", existingPath(".", ".ciphersight-data", ".cryptolens-data")), "directory for the SQLite database and demo data")
	roots := fs.String("workspace", env("CIPHERSIGHT_WORKSPACE_ROOTS", ""), "comma-separated directories under which repositories may be added (default: current directory)")
	fs.StringVar(&c.Token, "token", env("CIPHERSIGHT_API_TOKEN", ""), "API bearer token (required for non-loopback binds)")
	hosts := fs.String("allowed-hosts", env("CIPHERSIGHT_ALLOWED_HOSTS", ""), "extra allowed Host header values (comma-separated)")
	fs.BoolVar(&c.AllowInsecureBind, "allow-insecure-public-bind", envBool("CIPHERSIGHT_ALLOW_INSECURE_PUBLIC_BIND"), "DANGEROUS: allow non-loopback bind without a token (only behind a loopback-only port mapping)")
	fs.BoolVar(&c.Demo, "demo", envBool("CIPHERSIGHT_DEMO"), "create and scan the synthetic demo repository on startup")
	fs.IntVar(&c.Workers, "workers", envInt("CIPHERSIGHT_WORKERS", 2), "concurrent scan workers")
	fs.IntVar(&c.QueueSize, "queue-size", envInt("CIPHERSIGHT_QUEUE_SIZE", 16), "maximum queued scans")
	timeout := fs.String("scan-timeout", env("CIPHERSIGHT_SCAN_TIMEOUT", "30m"), "per-scan timeout")
	fs.IntVar(&c.RetentionDays, "retention-days", envInt("CIPHERSIGHT_RETENTION_DAYS", 90), "delete scan records older than N days (latest per repo kept); 0 disables")
	maxFile := fs.Int64("max-file-bytes", int64(envInt("CIPHERSIGHT_MAX_FILE_BYTES", 2<<20)), "skip files larger than this")
	fs.IntVar(&c.MaxFiles, "max-files", envInt("CIPHERSIGHT_MAX_FILES", 50000), "maximum files per snapshot")
	maxTotal := fs.Int64("max-total-bytes", int64(envInt("CIPHERSIGHT_MAX_TOTAL_BYTES", 512<<20)), "maximum bytes per snapshot")
	fs.StringVar(&c.PoliciesDir, "policies-dir", env("CIPHERSIGHT_POLICIES_DIR", ""), "directory with custom policy YAML files")
	remoteHosts := fs.String("remote-hosts", env("CIPHERSIGHT_REMOTE_HOSTS", ""), "enable read-only HTTPS import for these Git hosts (comma-separated host or host:port); empty disables")
	fs.BoolVar(&c.Remote.AllowPrivate, "remote-allow-private", envBool("CIPHERSIGHT_REMOTE_ALLOW_PRIVATE"), "allow remote hosts that resolve to private/loopback addresses (self-hosted Git)")
	fs.Int64Var(&c.Remote.MaxBytes, "remote-max-bytes", int64(envInt("CIPHERSIGHT_REMOTE_MAX_BYTES", 1<<30)), "size limit per remote clone")
	remoteTimeout := fs.String("remote-timeout", env("CIPHERSIGHT_REMOTE_TIMEOUT", "10m"), "time limit per clone/fetch")
	fs.StringVar(&c.Remote.CAFile, "remote-ca-file", env("CIPHERSIGHT_REMOTE_CA_FILE", ""), "extra CA bundle (PEM) for private Git servers")
	fs.StringVar(&c.Remote.CredentialsFile, "remote-credentials-file", env("CIPHERSIGHT_REMOTE_CREDENTIALS_FILE", ""), `file with "host user token" lines; read at fetch time, never stored`)
	autoInterval := fs.String("auto-scan-interval", env("CIPHERSIGHT_AUTO_SCAN_INTERVAL", ""), "re-scan all repositories on this interval (e.g. 24h); empty disables")
	fs.StringVar(&c.WebhookURL, "webhook-url", env("CIPHERSIGHT_WEBHOOK_URL", ""), "HTTP POST endpoint for scan-completed events")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *autoInterval != "" {
		d, err := time.ParseDuration(*autoInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid auto-scan-interval: %w", err)
		}
		c.AutoScanInterval = d
	}
	d, err := time.ParseDuration(*timeout)
	if err != nil {
		return nil, fmt.Errorf("invalid scan timeout: %w", err)
	}
	c.ScanTimeout, c.MaxFileBytes, c.MaxTotalBytes = d, *maxFile, *maxTotal
	rt, err := time.ParseDuration(*remoteTimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid remote timeout: %w", err)
	}
	c.Remote.Timeout = rt
	c.Remote.AllowedHosts = splitList(*remoteHosts)
	c.WorkspaceRoots = splitList(*roots)
	c.AllowedHosts = splitList(*hosts)
	return c, nil
}

// CheckBind refuses non-loopback binds without authentication.
func CheckBind(addr, token string, allowInsecure bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid addr %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if token != "" || allowInsecure {
		return nil
	}
	return fmt.Errorf("refusing to bind %s without authentication: set CIPHERSIGHT_API_TOKEN (and terminate TLS in front of CipherSight), or bind to 127.0.0.1", addr)
}

func canonicalRoots(in []string) ([]string, error) {
	var out []string
	for _, r := range in {
		abs, err := filepath.Abs(r)
		if err != nil {
			return nil, err
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("workspace root %s: %w", r, err)
		}
		out = append(out, real)
	}
	return out, nil
}

// Run starts the server and blocks until ctx is cancelled.
func Run(ctx context.Context, c *Config, log *slog.Logger) error {
	if err := CheckBind(c.Addr, c.Token, c.AllowInsecureBind); err != nil {
		return err
	}
	if c.AllowInsecureBind && c.Token == "" {
		log.Warn("non-loopback bind without authentication explicitly allowed; ensure the port is only published on 127.0.0.1")
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return err
	}
	svc, err := app.New()
	if err != nil {
		return err
	}
	svc.Limits = scanner.Limits{MaxFileBytes: c.MaxFileBytes, MaxFiles: c.MaxFiles, MaxTotalBytes: c.MaxTotalBytes, Concurrency: scanner.DefaultLimits().Concurrency}
	if c.PoliciesDir != "" {
		pols, err := policy.LoadDir(os.DirFS(c.PoliciesDir), "custom")
		if err != nil {
			return fmt.Errorf("custom policies: %w", err)
		}
		for _, p := range pols {
			svc.AddPolicy(p)
		}
	}
	roots := c.WorkspaceRoots
	if len(roots) == 0 {
		wd, _ := os.Getwd()
		roots = []string{wd}
	}
	demoDir := filepath.Join(c.DataDir, "demo")
	if c.Demo {
		if err := os.MkdirAll(demoDir, 0o755); err != nil {
			return err
		}
		roots = append(roots, demoDir)
	}
	croots, err := canonicalRoots(roots)
	if err != nil {
		return err
	}
	st, err := store.OpenSQLite(existingPath(c.DataDir, "ciphersight.db", "cryptolens.db"))
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	remoteDir := filepath.Join(c.DataDir, "remotes")
	jcfg := jobs.Config{Workers: c.Workers, QueueSize: c.QueueSize, ScanTimeout: c.ScanTimeout, RetentionDays: c.RetentionDays}
	if c.WebhookURL != "" {
		webhookURL := c.WebhookURL
		jcfg.OnScanComplete = func(sc *domain.Scan) {
			fireWebhook(context.Background(), webhookURL, sc, log)
		}
		log.Info("webhook enabled", "url", webhookURL)
	}
	if c.Remote.Enabled() {
		if err := os.MkdirAll(remoteDir, 0o700); err != nil {
			return err
		}
		absRemote, _ := filepath.Abs(remoteDir)
		rc := c.Remote
		jcfg.Sync = func(ctx context.Context, repo *domain.Repository) error {
			dir, _ := filepath.Abs(repo.LocalPath)
			if filepath.Dir(dir) != absRemote { // never let a stored path point a clone elsewhere
				return fmt.Errorf("remote clone path outside %s", absRemote)
			}
			return rc.Sync(ctx, repo.Origin, dir)
		}
		log.Info("remote import enabled", "hosts", strings.Join(c.Remote.AllowedHosts, ","), "allow_private", c.Remote.AllowPrivate)
	}
	jm := jobs.New(svc, st, log, jcfg)
	wctx, cancelWorkers := context.WithCancel(context.Background())
	defer cancelWorkers()
	jm.Start(wctx)
	if c.AutoScanInterval > 0 {
		interval := c.AutoScanInterval
		go func() {
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-wctx.Done():
					return
				case <-t.C:
					autoScanAll(wctx, st, jm, log)
				}
			}
		}()
		log.Info("auto-scan enabled", "interval", c.AutoScanInterval)
	}

	absData, _ := filepath.Abs(c.DataDir)
	absRemoteDir, _ := filepath.Abs(remoteDir)
	srv := &api.Server{Svc: svc, Store: st, Jobs: jm, Log: log, Roots: croots, UI: web.FS(), StartedAt: time.Now(), Remote: &c.Remote, RemoteDir: absRemoteDir,
		Sec: api.Security{Token: c.Token, AllowedHosts: c.AllowedHosts, MaxBodyBytes: 1 << 20, RatePerSec: 50, Burst: 200},
		Settings: api.Settings{Version: app.Version, RulepackVersion: svc.Pack.Version, RuleCount: len(svc.Pack.Rules), Bind: c.Addr, AuthEnabled: c.Token != "",
			WorkspaceRoots: croots, DataDir: absData, Workers: c.Workers, QueueSize: c.QueueSize, ScanTimeout: c.ScanTimeout.String(),
			MaxFileBytes: c.MaxFileBytes, MaxFiles: c.MaxFiles, MaxTotalBytes: c.MaxTotalBytes, DefaultExcludes: scanner.DefaultExcludes,
			RetentionDays: c.RetentionDays, DemoMode: c.Demo, Telemetry: false, OutboundNetwork: c.Remote.Enabled(),
			AutoScanInterval: c.AutoScanInterval.String(), WebhookConfigured: c.WebhookURL != "",
			RemoteImport: api.RemoteImportSettings{Enabled: c.Remote.Enabled(), AllowedHosts: c.Remote.AllowedHosts, AllowPrivate: c.Remote.AllowPrivate,
				MaxBytes: c.Remote.MaxBytes, Timeout: c.Remote.Timeout.String(), CustomCA: c.Remote.CAFile != "", CredentialFile: c.Remote.CredentialsFile != ""}}}
	if c.Demo {
		if err := seedDemo(ctx, demoDir, st, jm, log); err != nil {
			log.Error("demo setup failed", "err", err)
		}
	}
	httpSrv := &http.Server{Addr: c.Addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	ln, err := net.Listen("tcp", c.Addr)
	if err != nil {
		return err
	}
	log.Info("CipherSight listening", "url", "http://"+ln.Addr().String(), "auth", c.Token != "", "workspace_roots", strings.Join(croots, ","), "ui_built", srv.UI != nil, "demo", c.Demo)
	errc := make(chan error, 1)
	go func() { errc <- httpSrv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shCtx)
	cancelWorkers()
	jm.Wait()
	log.Info("shut down")
	return nil
}

func autoScanAll(ctx context.Context, st store.Store, jm *jobs.Manager, log *slog.Logger) {
	repos, err := st.ListRepos(ctx)
	if err != nil {
		log.Error("auto-scan: list repos", "err", err)
		return
	}
	for _, r := range repos {
		rCopy := r
		if _, err := jm.Enqueue(ctx, &rCopy, domain.ScanOptions{Mode: domain.ModeCurrent}); err != nil {
			log.Warn("auto-scan: enqueue", "repo", r.Name, "err", err)
		} else {
			log.Info("auto-scan: enqueued", "repo", r.Name)
		}
	}
}

func fireWebhook(ctx context.Context, url string, sc *domain.Scan, log *slog.Logger) {
	if !strings.HasPrefix(url, "https://") {
		log.Warn("webhook: URL must use https://; ignoring", "url", url)
		return
	}
	payload := map[string]any{
		"event":    "scan.completed",
		"scan_id":  sc.ID,
		"repo_id":  sc.RepoID,
		"repo":     sc.RepoName,
		"status":   string(sc.Status),
		"active":   sc.Counts.Active,
		"new":      sc.Counts.New,
		"resolved": sc.Counts.Resolved,
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		log.Warn("webhook: build request", "err", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Warn("webhook: send failed", "url", url, "err", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		log.Warn("webhook: non-2xx response", "status", resp.Status)
	} else {
		log.Info("webhook: sent", "scan", sc.ID, "status", resp.Status)
	}
}

func seedDemo(ctx context.Context, demoDir string, st store.Store, jm *jobs.Manager, log *slog.Logger) error {
	repoDir := filepath.Join(demoDir, demo.Name)
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); os.IsNotExist(err) {
		if err := demo.Create(repoDir); err != nil {
			return err
		}
		log.Info("created synthetic demo repository", "path", repoDir)
	}
	real, err := filepath.EvalSymlinks(repoDir)
	if err != nil {
		return err
	}
	repos, err := st.ListRepos(ctx)
	if err != nil {
		return err
	}
	for _, r := range repos {
		if r.LocalPath == real {
			return nil // already registered and scanned earlier
		}
	}
	repo := &domain.Repository{Name: demo.Name + " (synthetic)", Provider: "local", LocalPath: real, DefaultRef: "HEAD", IsGit: true}
	if err := st.CreateRepo(ctx, repo); err != nil {
		return err
	}
	if _, err := jm.Enqueue(ctx, repo, domain.ScanOptions{Mode: domain.ModeHistory, MaxCommits: 100}); err != nil {
		return err
	}
	_, err = jm.Enqueue(ctx, repo, domain.ScanOptions{Mode: domain.ModeCurrent})
	return err
}

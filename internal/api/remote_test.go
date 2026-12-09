package api

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/jobs"
	"github.com/kaanbozbek/ciphersight/internal/remote"
	"github.com/kaanbozbek/ciphersight/internal/store"
	"github.com/kaanbozbek/ciphersight/internal/testutil"
)

// Remote import end to end: register an https URL, the job clones it (bare, read-only) and scans it.
func TestRemoteImportEndToEnd(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	upstream := t.TempDir()
	testutil.BareFixture(t, upstream)
	gs := testutil.NewGitServer(t, upstream)
	rc := &remote.Config{AllowedHosts: []string{"git.test.invalid:" + gs.Port}, AllowPrivate: true, CAFile: gs.CAFile, Timeout: 30 * time.Second,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}

	svc, err := app.New()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	remoteDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	jm := jobs.New(svc, st, log, jobs.Config{Workers: 1, QueueSize: 4, ScanTimeout: time.Minute,
		Sync: func(ctx context.Context, repo *domain.Repository) error {
			return rc.Sync(ctx, repo.Origin, repo.LocalPath)
		}})
	ctx, cancel := context.WithCancel(context.Background())
	jm.Start(ctx)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	srv := &Server{Svc: svc, Store: st, Jobs: jm, Log: log, Roots: []string{root}, Remote: rc, RemoteDir: remoteDir,
		Sec: Security{MaxBodyBytes: 1 << 16, RatePerSec: 1000, Burst: 1000}, Settings: Settings{Version: "test"}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); cancel(); jm.Wait(); st.Close() })
	e := &env{t: t, ts: ts, srv: srv, root: root}

	base := "https://git.test.invalid:" + gs.Port
	e.json("POST", "/api/v1/repositories", map[string]any{"url": base + "/team/svc.git?x=1"}, 400)
	e.json("POST", "/api/v1/repositories", map[string]any{"url": "https://github.com/org/repo"}, 400) // not allowlisted
	e.json("POST", "/api/v1/repositories", map[string]any{"url": "http://git.test.invalid:" + gs.Port + "/team/svc.git"}, 400)

	repo := e.json("POST", "/api/v1/repositories", map[string]any{"url": base + "/team/svc.git"}, 201)
	if repo["provider"] != domain.ProviderRemote || repo["name"] != "svc" || !strings.HasPrefix(repo["local_path"].(string), remoteDir) {
		t.Fatalf("unexpected repo: %v", repo)
	}
	e.json("POST", "/api/v1/repositories", map[string]any{"url": base + "/team/svc.git"}, 409) // same URL twice

	// The initial scan is enqueued automatically and includes the clone.
	var scanID string
	deadline := time.Now().Add(30 * time.Second)
	for scanID == "" && time.Now().Before(deadline) {
		l := e.json("GET", "/api/v1/scans?repo_id="+repo["id"].(string), nil, 200)
		if items, _ := l["items"].([]any); len(items) > 0 {
			scanID = items[0].(map[string]any)["id"].(string)
		}
		time.Sleep(20 * time.Millisecond)
	}
	sc := e.waitScan(scanID)
	if sc["status"] != "completed" {
		t.Fatalf("remote scan: %v", sc)
	}
	sum := e.json("GET", "/api/v1/summary?repo_id="+repo["id"].(string), nil, 200)
	if n := sum["summary"].(map[string]any)["active"].(float64); n < 2 {
		t.Errorf("expected findings from the cloned repository, got %v", n)
	}
	// History and diff work on the bare clone, including the second branch.
	h := e.json("POST", "/api/v1/scans", map[string]any{"repo_id": repo["id"], "mode": "history"}, 202)
	if e.waitScan(h["id"].(string))["status"] != "completed" {
		t.Fatal("history scan on remote clone failed")
	}
	e.json("GET", "/api/v1/repositories/"+repo["id"].(string)+"/diff?base=feature&head=HEAD", nil, 200)
	if _, err := os.Stat(filepath.Join(repo["local_path"].(string), "HEAD")); err != nil {
		t.Errorf("bare clone missing: %v", err)
	}
}

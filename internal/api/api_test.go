package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/demo"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/jobs"
	"github.com/kaanbozbek/ciphersight/internal/store"
)

type env struct {
	t     *testing.T
	ts    *httptest.Server
	srv   *Server
	root  string
	token string
}

func newEnv(t *testing.T, token string) *env {
	t.Helper()
	svc, err := app.New()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	jm := jobs.New(svc, st, log, jobs.Config{Workers: 1, QueueSize: 4, ScanTimeout: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	jm.Start(ctx)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	srv := &Server{Svc: svc, Store: st, Jobs: jm, Log: log, Roots: []string{root}, Sec: Security{Token: token, MaxBodyBytes: 1 << 16, RatePerSec: 1000, Burst: 1000},
		Settings: Settings{Version: "test"}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); cancel(); jm.Wait(); st.Close() })
	return &env{t: t, ts: ts, srv: srv, root: root, token: token}
}

func (e *env) do(method, path string, body any, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, b
}

func (e *env) json(method, path string, body any, want int) map[string]any {
	e.t.Helper()
	resp, b := e.do(method, path, body, nil)
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s: status %d want %d: %s", method, path, resp.StatusCode, want, b)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func (e *env) waitScan(id string) map[string]any {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		sc := e.json("GET", "/api/v1/scans/"+id, nil, 200)
		switch sc["status"] {
		case "completed", "failed", "cancelled":
			return sc
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatal("scan did not finish")
	return nil
}

func TestScanLifecycleEndToEnd(t *testing.T) {
	e := newEnv(t, "")
	repoDir := filepath.Join(e.root, "payments-demo")
	if err := demo.Create(repoDir); err != nil {
		t.Fatal(err)
	}
	repo := e.json("POST", "/api/v1/repositories", map[string]any{"path": repoDir}, 201)
	id := repo["id"].(string)
	if repo["is_git"] != true {
		t.Fatal("git not detected")
	}
	e.json("POST", "/api/v1/repositories", map[string]any{"path": repoDir}, 409)

	hist := e.json("POST", "/api/v1/scans", map[string]any{"repo_id": id, "mode": "history", "max_commits": 50}, 202)
	if sc := e.waitScan(hist["id"].(string)); sc["status"] != "completed" {
		t.Fatalf("history scan: %v", sc)
	}
	cur := e.json("POST", "/api/v1/scans", map[string]any{"repo_id": id, "mode": "current"}, 202)
	sc := e.waitScan(cur["id"].(string))
	if sc["status"] != "completed" || sc["policy_result"] != "fail" {
		t.Fatalf("current scan: %v", sc)
	}
	counts := sc["counts"].(map[string]any)
	if counts["active"].(float64) < 20 || counts["new"].(float64) != 0 {
		t.Fatalf("second scan should see existing findings only: %v", counts)
	}
	// findings: filter, sort, paginate
	fl := e.json("GET", "/api/v1/findings?repo_id="+id+"&severity=high,critical&sort=severity&order=desc&limit=3", nil, 200)
	if fl["total"].(float64) < 5 || len(fl["items"].([]any)) != 3 {
		t.Fatalf("findings page: total=%v items=%d", fl["total"], len(fl["items"].([]any)))
	}
	hist2 := e.json("GET", "/api/v1/findings?repo_id="+id+"&status=historical", nil, 200)
	if hist2["total"].(float64) != 3 {
		t.Fatalf("historical findings: %v", hist2["total"])
	}
	re := e.json("GET", "/api/v1/findings?repo_id="+id+"&status=reintroduced", nil, 200)
	if re["total"].(float64) != 1 {
		t.Fatalf("reintroduced: %v", re["total"])
	}
	first := fl["items"].([]any)[0].(map[string]any)
	det := e.json("GET", "/api/v1/findings/"+first["id"].(string), nil, 200)
	if det["finding"] == nil || det["history"] == nil {
		t.Fatal("detail missing parts")
	}
	ev := e.json("GET", "/api/v1/history?repo_id="+id, nil, 200)
	if ev["total"].(float64) < 30 || ev["coverage"] == nil {
		t.Fatalf("history events: %v", ev["total"])
	}
	// exceptions: validation + create + suppress + audit
	e.json("POST", "/api/v1/findings/"+first["id"].(string)+"/exceptions", map[string]any{"reason": "short", "expires_at": "2020-01-01"}, 422)
	exp := time.Now().AddDate(0, 3, 0).Format("2006-01-02")
	ex := e.json("POST", "/api/v1/findings/"+first["id"].(string)+"/exceptions", map[string]any{"reason": "Accepted until partner migration completes", "expires_at": exp}, 201)
	d2 := e.json("GET", "/api/v1/findings/"+first["id"].(string), nil, 200)
	if d2["finding"].(map[string]any)["lifecycle_status"] != "suppressed" {
		t.Fatal("exception did not suppress")
	}
	if a := e.json("GET", "/api/v1/audit", nil, 200); a["total"].(float64) < 2 {
		t.Fatal("audit missing")
	}
	e.json("DELETE", "/api/v1/exceptions/"+ex["id"].(string), nil, 200)
	// aggregates
	sum := e.json("GET", "/api/v1/summary?repo_id="+id, nil, 200)
	s := sum["summary"].(map[string]any)
	if s["pqc_exposure"].(map[string]any)["denominator"].(float64) == 0 || len(sum["trend"].([]any)) != 2 {
		t.Fatalf("summary: %v", sum)
	}
	inv := e.json("GET", "/api/v1/inventory?repo_id="+id, nil, 200)
	if inv["total_assets"].(float64) < 10 || inv["unknown_algorithm"].(float64) != 1 {
		t.Fatalf("inventory: %v %v", inv["total_assets"], inv["unknown_algorithm"])
	}
	mig := e.json("GET", "/api/v1/migration?repo_id="+id, nil, 200)
	items := mig["items"].([]any)
	if len(items) == 0 {
		t.Fatal("no migration items")
	}
	gk := items[0].(map[string]any)["group_key"].(string)
	e.json("POST", "/api/v1/migration/items", map[string]any{"group_key": gk, "status": "done", "owner": "team-a"}, 200)
	mig2 := e.json("GET", "/api/v1/migration?repo_id="+id, nil, 200)
	for _, it := range mig2["items"].([]any) {
		m := it.(map[string]any)
		if m["group_key"] == gk && (m["status"] != "done" || m["verification"] != "pending_rescan") {
			t.Fatalf("done must not resolve findings without a rescan: %v", m)
		}
	}
	// reports
	for _, f := range []string{"html", "json", "sarif", "cbom"} {
		resp, b := e.do("GET", "/api/v1/reports/"+cur["id"].(string)+"?format="+f, nil, nil)
		if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") || len(b) < 500 {
			t.Fatalf("report %s: %d %s", f, resp.StatusCode, b[:min(200, len(b))])
		}
		if strings.Contains(string(b), "PRIVATE KEY-----\nMII") {
			t.Fatalf("private key leaked in %s report", f)
		}
	}
	resp, _ := e.do("GET", "/api/v1/reports/"+cur["id"].(string)+"?format=pdf", nil, nil)
	if resp.StatusCode != 400 {
		t.Fatalf("bad format: %d", resp.StatusCode)
	}
	e.json("GET", "/api/v1/policies", nil, 200)
	e.json("GET", "/api/v1/rules/CL-GO-RSA-001", nil, 200)
	e.json("GET", "/api/v1/repositories/"+id+"/refs", nil, 200)
}

func TestCancelQueuedScan(t *testing.T) {
	e := newEnv(t, "")
	d := filepath.Join(e.root, "r")
	os.MkdirAll(d, 0o755)
	for i := 0; i < 300; i++ {
		os.WriteFile(filepath.Join(d, "f"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+".py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644)
	}
	repo := e.json("POST", "/api/v1/repositories", map[string]any{"path": d}, 201)
	a := e.json("POST", "/api/v1/scans", map[string]any{"repo_id": repo["id"]}, 202)
	b := e.json("POST", "/api/v1/scans", map[string]any{"repo_id": repo["id"]}, 202)
	e.json("POST", "/api/v1/scans/"+b["id"].(string)+"/cancel", nil, 202)
	if sc := e.waitScan(b["id"].(string)); sc["status"] != "cancelled" {
		t.Fatalf("cancel: %v", sc["status"])
	}
	e.waitScan(a["id"].(string))
	e.json("POST", "/api/v1/scans/"+a["id"].(string)+"/cancel", nil, 409)
	e.json("POST", "/api/v1/scans", map[string]any{"repo_id": repo["id"], "mode": "history"}, 400) // not git
}

func TestWorkspaceAndTraversalGuards(t *testing.T) {
	e := newEnv(t, "")
	outside := t.TempDir()
	e.json("POST", "/api/v1/repositories", map[string]any{"path": outside}, 400)
	e.json("POST", "/api/v1/repositories", map[string]any{"path": e.root + "/../../etc"}, 400)
	e.json("POST", "/api/v1/repositories", map[string]any{"path": "../../../../etc"}, 400)
	os.Symlink(outside, filepath.Join(e.root, "escape"))
	e.json("POST", "/api/v1/repositories", map[string]any{"path": filepath.Join(e.root, "escape")}, 400)
	e.json("POST", "/api/v1/repositories", map[string]any{"url": "https://user:token@example.com/x.git"}, 403) // remote import disabled by default
	e.json("POST", "/api/v1/repositories", map[string]any{"path": e.root, "evil": 1}, 400)
}

func TestSecurityMiddleware(t *testing.T) {
	e := newEnv(t, "")
	// DNS rebinding: unexpected Host
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/repositories", nil)
	req.Host = "attacker.example"
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("host check: %d", resp.StatusCode)
	}
	// CSRF: cross-origin mutation
	r2, _ := e.do("POST", "/api/v1/repositories", map[string]any{"path": e.root}, map[string]string{"Origin": "https://evil.example"})
	if r2.StatusCode != 403 {
		t.Fatalf("origin check: %d", r2.StatusCode)
	}
	r3, _ := e.do("POST", "/api/v1/repositories", map[string]any{"path": e.root}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if r3.StatusCode != 403 {
		t.Fatalf("sec-fetch-site check: %d", r3.StatusCode)
	}
	// form posts are rejected (JSON only)
	req4, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/repositories", strings.NewReader("path=/"))
	req4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r4, _ := http.DefaultClient.Do(req4)
	if r4.StatusCode != 415 {
		t.Fatalf("content-type check: %d", r4.StatusCode)
	}
	// body limit
	big := map[string]any{"path": strings.Repeat("a", 1<<17)}
	r5, _ := e.do("POST", "/api/v1/repositories", big, nil)
	if r5.StatusCode != 413 {
		t.Fatalf("body limit: %d", r5.StatusCode)
	}
	// headers and error schema
	r6, b6 := e.do("GET", "/api/v1/nope", nil, nil)
	if r6.StatusCode != 404 || !strings.Contains(string(b6), `"code":"not_found"`) || r6.Header.Get("Content-Security-Policy") == "" || r6.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("error schema/headers: %d %s", r6.StatusCode, b6)
	}
	r7, _ := e.do("OPTIONS", "/api/v1/repositories", nil, map[string]string{"Origin": "https://evil.example"})
	if r7.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS must not be enabled")
	}
}

func TestTokenAuth(t *testing.T) {
	e := newEnv(t, "s3cret-token-value")
	e.json("GET", "/api/v1/repositories", nil, 200)
	e.token = "wrong"
	e.json("GET", "/api/v1/repositories", nil, 401)
	e.token = ""
	e.json("GET", "/api/v1/repositories", nil, 401)
	e.json("GET", "/healthz", nil, 200)
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, "")
	e.srv.Sec.RatePerSec, e.srv.Sec.Burst = 1, 3
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	got429 := false
	for i := 0; i < 10; i++ {
		resp, err := http.Get(ts.URL + "/api/v1/meta")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 429 {
				got429 = true
			}
		}
	}
	if !got429 {
		t.Fatal("rate limit never triggered")
	}
}

// Every registered route must be documented in openapi.yaml and vice versa.
func TestOpenAPIParity(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openapiYAML, &doc); err != nil {
		t.Fatal(err)
	}
	src, _ := os.ReadFile("api.go")
	re := regexp.MustCompile(`mux\.HandleFunc\("(GET|POST|DELETE|PUT) ([^"]+)"`)
	routes := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		p := strings.ReplaceAll(m[2], "{id}", "{id}")
		routes[strings.ToLower(m[1])+" "+p] = true
		ops, ok := doc.Paths[p]
		if !ok {
			t.Errorf("route %s %s missing from openapi.yaml", m[1], p)
			continue
		}
		if _, ok := ops[strings.ToLower(m[1])]; !ok {
			t.Errorf("method %s missing for %s in openapi.yaml", m[1], p)
		}
	}
	for p, ops := range doc.Paths {
		for method := range ops {
			if !routes[method+" "+p] {
				t.Errorf("openapi documents %s %s but no handler is registered", method, p)
			}
		}
	}
}

var _ = domain.ModeCurrent

func TestDiffEndpoint(t *testing.T) {
	e := newEnv(t, "")
	repoDir := filepath.Join(e.root, "d")
	if err := demo.Create(repoDir); err != nil {
		t.Fatal(err)
	}
	repo := e.json("POST", "/api/v1/repositories", map[string]any{"path": repoDir}, 201)
	d := e.json("GET", "/api/v1/repositories/"+repo["id"].(string)+"/diff?base=HEAD~2&head=HEAD", nil, 200)
	if len(d["new"].([]any)) == 0 || d["policy"].(map[string]any)["outcome"] != "fail" {
		t.Fatalf("diff: %v", d["policy"])
	}
	e.json("GET", "/api/v1/repositories/"+repo["id"].(string)+"/diff?base=--output=/tmp/x", nil, 400)
}

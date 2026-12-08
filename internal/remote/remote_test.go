package remote

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/testutil"
)

func TestValidate(t *testing.T) {
	c := &Config{AllowedHosts: []string{"github.com", "git.internal.example:8443"}}
	ok := map[string]string{
		"https://github.com/org/repo":                 "https://github.com/org/repo",
		"https://GitHub.com/org/repo.git":             "https://github.com/org/repo.git",
		"https://github.com/org/repo/":                "https://github.com/org/repo",
		"https://git.internal.example:8443/team/svc":  "https://git.internal.example:8443/team/svc",
		"https://github.com/group/sub/project-x_1.go": "https://github.com/group/sub/project-x_1.go",
	}
	for in, want := range ok {
		tg, err := c.Validate(in)
		if err != nil || tg.URL != want {
			t.Errorf("Validate(%q) = %v, %v; want %q", in, tg, err, want)
		}
	}
	bad := map[string]error{
		"http://github.com/org/repo":              ErrInvalidURL,
		"git@github.com:org/repo.git":             ErrInvalidURL,
		"ssh://github.com/org/repo":               ErrInvalidURL,
		"file:///etc/passwd":                      ErrInvalidURL,
		"ext::sh -c touch% /tmp/pwned":            ErrInvalidURL,
		"https://user:tok@github.com/org/repo":    ErrInvalidURL,
		"https://github.com/org/repo?x=1":         ErrInvalidURL,
		"https://github.com/org/repo#frag":        ErrInvalidURL,
		"https://github.com/org/../../etc/passwd": ErrInvalidURL,
		"https://github.com/--upload-pack=x/r":    ErrInvalidURL, // option-like characters rejected; URL also passed after "--"
		"https://gitlab.com/org/repo":             ErrHostNotAllow,
		"https://github.com:8443/org/repo":        ErrHostNotAllow,
		"https://git.internal.example/team/svc":   ErrHostNotAllow,
		"https://evil.com#@github.com/org/repo":   ErrInvalidURL,
		"https://github.com.evil.com/org/repo":    ErrHostNotAllow,
		"https://169.254.169.254/latest/meta":     ErrHostNotAllow,
	}
	for in, want := range bad {
		_, err := c.Validate(in)
		if want == nil {
			if err != nil {
				t.Errorf("Validate(%q) unexpected error %v", in, err)
			}
			continue
		}
		if !errors.Is(err, want) {
			t.Errorf("Validate(%q) = %v, want %v", in, err, want)
		}
	}
	if _, err := (&Config{}).Validate("https://github.com/a/b"); !errors.Is(err, ErrDisabled) {
		t.Errorf("empty allowlist must disable the feature, got %v", err)
	}
}

func TestIsPublicAndPin(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "224.0.0.1", "198.18.0.1", "2001:db8::1"} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s must not be public", s)
		}
	}
	for _, s := range []string{"140.82.121.4", "2606:4700:4700::1111", "8.8.8.8"} {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s must be public", s)
		}
	}
	c := &Config{AllowedHosts: []string{"git.example"}}
	tg, _ := c.Validate("https://git.example/a/b")
	// DNS answers mixing a public and a private address are rejected (rebinding / split-horizon tricks).
	c.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("140.82.121.4"), netip.MustParseAddr("10.0.0.5")}, nil
	}
	if _, err := c.Pin(context.Background(), tg); !errors.Is(err, ErrPrivateTarget) {
		t.Errorf("mixed public/private answers must be rejected, got %v", err)
	}
	c.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("140.82.121.4")}, nil
	}
	if ip, err := c.Pin(context.Background(), tg); err != nil || ip.String() != "140.82.121.4" {
		t.Errorf("Pin = %v, %v", ip, err)
	}
	c.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	c.AllowPrivate = true
	if _, err := c.Pin(context.Background(), tg); err != nil {
		t.Errorf("AllowPrivate must permit internal servers: %v", err)
	}
}

func localConfig(gs *testutil.GitServer) *Config {
	return &Config{
		AllowedHosts: []string{"git.test.invalid:" + gs.Port},
		AllowPrivate: true, // the test server listens on 127.0.0.1
		CAFile:       gs.CAFile,
		Timeout:      30 * time.Second,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
}

func noProxy(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}
}

func TestSyncCloneFetchAndLimits(t *testing.T) {
	noProxy(t)
	root := t.TempDir()
	testutil.BareFixture(t, root)
	gs := testutil.NewGitServer(t, root)
	c := localConfig(gs)
	u := "https://git.test.invalid:" + gs.Port + "/team/svc.git"
	dir := DirFor(t.TempDir(), u)

	if err := c.Sync(context.Background(), u, dir); err != nil {
		t.Fatalf("clone: %v", err)
	}
	refs, _ := exec.Command("git", "-C", dir, "for-each-ref", "--format=%(refname)").Output()
	for _, want := range []string{"refs/heads/feature", "refs/heads/"} {
		if !strings.Contains(string(refs), want) {
			t.Errorf("clone misses %s: %s", want, refs)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "hooks")); err == nil {
		t.Error("clone must not contain template hooks (init.templateDir is empty)")
	}
	if fi, err := os.Stat(filepath.Join(dir, "crypto.py")); err == nil || fi != nil {
		t.Error("bare clone must not have a working tree")
	}

	// Push a new commit upstream, then fetch updates the bare clone in place.
	work := t.TempDir()
	run := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run(work, "clone", "-q", filepath.Join(root, "team", "svc.git"), "w")
	run(filepath.Join(work, "w"), "commit", "-q", "--allow-empty", "-m", "three")
	run(filepath.Join(work, "w"), "push", "-q", "origin", "HEAD")
	before, _ := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err := c.Sync(context.Background(), u, dir); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	after, _ := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if string(before) == string(after) {
		t.Error("fetch did not update the default branch")
	}

	// Size limit: a tiny limit aborts the clone and leaves nothing behind.
	small := localConfig(gs)
	small.MaxBytes = 2048
	d2 := DirFor(t.TempDir(), u+"x")
	if err := small.Sync(context.Background(), u, d2); !errors.Is(err, ErrTooLarge) {
		t.Errorf("size limit: got %v", err)
	}
	if _, err := os.Stat(d2); err == nil {
		t.Error("oversized clone must be removed")
	}
	if _, err := os.Stat(d2 + ".partial"); err == nil {
		t.Error("partial clone must be removed")
	}
}

func TestSyncRefusesRedirectsUntrustedTLSAndPrivateTargets(t *testing.T) {
	noProxy(t)
	root := t.TempDir()
	testutil.BareFixture(t, root)
	gs := testutil.NewGitServer(t, root)
	u := "https://git.test.invalid:" + gs.Port + "/team/svc.git"

	// A redirect is not followed — even to a valid repository on the same trusted host, so this clone would
	// succeed only if redirects were followed.
	gs.Redirect.Store(true)
	moved := "https://git.test.invalid:" + gs.Port + "/moved/svc.git"
	if err := localConfig(gs).Sync(context.Background(), moved, DirFor(t.TempDir(), moved)); err == nil {
		t.Error("redirect was followed")
	}
	gs.Redirect.Store(false)

	// Without the CA file TLS verification fails (no insecure fallback).
	c := localConfig(gs)
	c.CAFile = ""
	if err := c.Sync(context.Background(), u, DirFor(t.TempDir(), u)); err == nil {
		t.Error("untrusted certificate was accepted")
	}

	// Private target without AllowPrivate: rejected before any connection.
	n := gs.Requests.Load()
	c = localConfig(gs)
	c.AllowPrivate = false
	if err := c.Sync(context.Background(), u, DirFor(t.TempDir(), u)); !errors.Is(err, ErrPrivateTarget) {
		t.Errorf("private target: got %v", err)
	}
	if gs.Requests.Load() != n {
		t.Error("a request reached the server although the target was rejected")
	}
}

func TestSyncCredentialsFileNeverPersisted(t *testing.T) {
	noProxy(t)
	root := t.TempDir()
	testutil.BareFixture(t, root)
	gs := testutil.NewGitServer(t, root)
	const user, token = "x-access-token", "tok_SYNTHETIC_0123456789"
	gs.Auth.Store("Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token)))
	u := "https://git.test.invalid:" + gs.Port + "/team/svc.git"

	c := localConfig(gs)
	if err := c.Sync(context.Background(), u, DirFor(t.TempDir(), u)); err == nil {
		t.Fatal("clone without credentials must fail against an authenticated server")
	} else if strings.Contains(err.Error(), token) {
		t.Fatal("error leaks token")
	}
	cred := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(cred, []byte("# host user token\ngit.test.invalid:"+gs.Port+" "+user+" "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.CredentialsFile = cred
	dir := DirFor(t.TempDir(), u)
	if err := c.Sync(context.Background(), u, dir); err != nil {
		t.Fatalf("authenticated clone: %v", err)
	}
	// The token must not be written anywhere inside the clone (config, FETCH_HEAD, packed-refs...).
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), token) || strings.Contains(string(b), base64.StdEncoding.EncodeToString([]byte(user+":"+token))) {
				t.Errorf("credential persisted in %s", p)
			}
		}
		return nil
	})
}

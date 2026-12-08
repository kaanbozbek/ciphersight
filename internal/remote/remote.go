// Package remote imports Git repositories over HTTPS, read-only, into a local bare clone that CipherSight then
// scans through the same plumbing-only code path as local repositories.
//
// Security properties (see docs/remote-import.md):
//   - HTTPS only; no user-info in URLs; query strings and fragments rejected.
//   - Host allowlist (exact host or host:port). Empty allowlist = feature disabled on the server.
//   - SSRF guard: the host is resolved once, every address must be public (unless AllowPrivate), and git/curl is
//     pinned to the checked address with http.curloptResolve, so a second DNS answer cannot redirect the clone.
//   - Redirects are not followed; only the https protocol is allowed; submodules, hooks, fsmonitor, LFS smudge,
//     templates and credential helpers are disabled; objects are fsck-checked on transfer.
//   - Clone size and duration are bounded; a partial clone is deleted.
//   - Credentials are never stored: optional per-host tokens are read from a file at fetch time and passed to
//     git through GIT_CONFIG_* environment variables (not argv), never logged and never persisted.
package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Errors returned by the package. Callers map them to user-facing messages; none of them embed credentials.
var (
	ErrDisabled      = errors.New("remote Git import is disabled (no allowed hosts configured)")
	ErrInvalidURL    = errors.New("invalid repository URL")
	ErrHostNotAllow  = errors.New("host is not in the remote import allowlist")
	ErrPrivateTarget = errors.New("host resolves to a private, loopback, link-local or reserved address")
	ErrTooLarge      = errors.New("repository exceeds the configured clone size limit")
)

// Config controls remote imports.
type Config struct {
	AllowedHosts    []string      // "github.com", "git.internal.example:8443"; compared case-insensitively
	AllowPrivate    bool          // allow RFC 1918 / loopback / ULA targets (self-hosted Git servers)
	MaxBytes        int64         // clone size limit (default 1 GiB)
	Timeout         time.Duration // per clone/fetch (default 10 minutes)
	CAFile          string        // extra CA bundle for private Git servers (http.sslCAInfo)
	CredentialsFile string        // optional: lines "host username token"; read at use time, never stored
	GitBin          string        // default: git from PATH
	// Resolve is replaceable for tests; default uses the system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Enabled reports whether at least one host is allowed.
func (c *Config) Enabled() bool { return c != nil && len(c.AllowedHosts) > 0 }

func (c *Config) maxBytes() int64 {
	if c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return 1 << 30
}

func (c *Config) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 10 * time.Minute
}

var rePath = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+){0,9}/?$`)

// Target is a validated remote.
type Target struct {
	URL  string // canonical https URL (no credentials)
	Host string // lower-case host without port
	Port string // "443" unless explicit
}

// Validate parses and checks a URL against the allowlist without network access.
func (c *Config) Validate(raw string) (*Target, error) {
	if !c.Enabled() {
		return nil, ErrDisabled
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, fmt.Errorf("%w: empty, too long or contains whitespace/backslashes", ErrInvalidURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: only https:// URLs are supported (got %q)", ErrInvalidURL, u.Scheme)
	case u.User != nil:
		return nil, fmt.Errorf("%w: credentials in the URL are not accepted; use the credentials file", ErrInvalidURL)
	case u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, fmt.Errorf("%w: query strings and fragments are not accepted", ErrInvalidURL)
	case u.Hostname() == "":
		return nil, fmt.Errorf("%w: missing host", ErrInvalidURL)
	case !rePath.MatchString(u.EscapedPath()) || strings.Contains(u.Path, ".."):
		return nil, fmt.Errorf("%w: unsupported repository path", ErrInvalidURL)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("%w: bad port", ErrInvalidURL)
	}
	if !c.allowed(host, port) {
		return nil, fmt.Errorf("%w: %s", ErrHostNotAllow, net.JoinHostPort(host, port))
	}
	hostport := host
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	}
	if port != "443" {
		hostport += ":" + port
	}
	canon := "https://" + hostport + strings.TrimSuffix(u.EscapedPath(), "/")
	return &Target{URL: canon, Host: host, Port: port}, nil
}

func (c *Config) allowed(host, port string) bool {
	for _, a := range c.AllowedHosts {
		a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
		if a == "" {
			continue
		}
		if h, p, err := net.SplitHostPort(a); err == nil {
			if strings.Trim(h, "[]") == host && p == port {
				return true
			}
			continue
		}
		if a == host && port == "443" {
			return true
		}
	}
	return false
}

// blocked IPv4/IPv6 ranges beyond what netip classifies.
var blockedPrefixes = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "64:ff9b:1::/48", "2001:db8::/32",
		"2002::/16", "100::/64",
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// IsPublic reports whether addr is a globally routable unicast address.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Pin resolves the target once and returns the address git must connect to.
func (c *Config) Pin(ctx context.Context, t *Target) (netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(t.Host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		resolve := c.Resolve
		if resolve == nil {
			resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			}
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		addrs, err = resolve(rctx, t.Host)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("resolve %s: %w", t.Host, err)
		}
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: no addresses", t.Host)
	}
	for _, a := range addrs { // every answer must be acceptable, not just the first
		if !c.AllowPrivate && !IsPublic(a) {
			return netip.Addr{}, fmt.Errorf("%w: %s → %s", ErrPrivateTarget, t.Host, a)
		}
	}
	return addrs[0].Unmap(), nil
}

// DirFor returns the deterministic clone directory for a URL under root.
func DirFor(root, canonicalURL string) string {
	h := sha256.Sum256([]byte(canonicalURL))
	return filepath.Join(root, hex.EncodeToString(h[:10])+".git")
}

// Sync clones the repository into dir (bare) or fetches updates when dir already holds a clone.
func (c *Config) Sync(ctx context.Context, rawURL, dir string) error {
	t, err := c.Validate(rawURL)
	if err != nil {
		return err
	}
	ip, err := c.Pin(ctx, t)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err == nil {
		return c.guarded(ctx, dir, false, func(ctx context.Context) error {
			return c.git(ctx, t, ip, dir, "fetch", "--prune", "--prune-tags", "--no-recurse-submodules", "--no-write-fetch-head", "origin")
		})
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	tmp := dir + ".partial"
	_ = os.RemoveAll(tmp)
	err = c.guarded(ctx, tmp, true, func(ctx context.Context) error {
		if err := c.git(ctx, t, ip, "", "clone", "--bare", "--no-recurse-submodules", "--template=", "--", t.URL, tmp); err != nil {
			return err
		}
		// Subsequent fetches update branches and tags in place (bare clones have no fetch refspec by default).
		for _, kv := range [][2]string{{"remote.origin.fetch", "+refs/heads/*:refs/heads/*"}, {"core.hooksPath", os.DevNull}} {
			if err := c.git(ctx, t, ip, tmp, "config", kv[0], kv[1]); err != nil {
				return err
			}
		}
		return c.git(ctx, t, ip, tmp, "config", "--add", "remote.origin.fetch", "+refs/tags/*:refs/tags/*")
	})
	if err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	return os.Rename(tmp, dir)
}

// guarded runs fn while watching the size of dir; exceeding MaxBytes cancels the git process.
func (c *Config) guarded(ctx context.Context, dir string, removeOnFail bool, fn func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tooBig := make(chan struct{})
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if dirSize(dir) > c.maxBytes() {
					close(tooBig)
					cancel()
					return
				}
			}
		}
	}()
	err := fn(ctx)
	close(done)
	select {
	case <-tooBig:
		if removeOnFail {
			_ = os.RemoveAll(dir)
		}
		return fmt.Errorf("%w (%d bytes)", ErrTooLarge, c.maxBytes())
	default:
	}
	if err == nil && dirSize(dir) > c.maxBytes() {
		if removeOnFail {
			_ = os.RemoveAll(dir)
		}
		return fmt.Errorf("%w (%d bytes)", ErrTooLarge, c.maxBytes())
	}
	return err
}

func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// git runs a hardened git command. Credentials (if any) travel in GIT_CONFIG_* environment variables.
func (c *Config) git(ctx context.Context, t *Target, ip netip.Addr, dir string, args ...string) error {
	bin := c.GitBin
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("git"); err != nil {
			return fmt.Errorf("git binary not found: %w", err)
		}
	}
	addr := ip.String()
	if ip.Is6() {
		addr = "[" + addr + "]"
	}
	base := []string{
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "http.followRedirects=false",
		"-c", "http.sslVerify=true",
		"-c", "http.curloptResolve=" + t.Host + ":" + t.Port + ":" + addr,
		"-c", "http.lowSpeedLimit=1024",
		"-c", "http.lowSpeedTime=60",
		"-c", "credential.helper=",
		"-c", "core.askPass=/bin/false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "init.templateDir=",
		"-c", "submodule.recurse=false",
		"-c", "fetch.recurseSubmodules=false",
		"-c", "transfer.fsckObjects=true",
		"-c", "lfs.fetchexclude=*",
	}
	if c.CAFile != "" {
		base = append(base, "-c", "http.sslCAInfo="+c.CAFile)
	}
	if dir != "" {
		base = append([]string{"-C", dir, "-c", "safe.directory=" + dir}, base...)
	}
	cmd := exec.CommandContext(ctx, bin, append(base, args...)...)
	cmd.Env = c.env(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("git %s: %s", args[0], sanitizeGitError(stderr.String()))
	}
	return nil
}

func (c *Config) env(t *Target) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.TempDir(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_LFS_SKIP_SMUDGE=1",
		"GIT_NO_LAZY_FETCH=1",
		"LC_ALL=C",
	}
	// Outbound proxies are an operator decision; when one is used it must enforce the egress policy itself
	// (DNS pinning applies to direct connections only).
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	if user, token, ok := c.credentialFor(t); ok {
		hdr := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
		env = append(env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http."+t.URL+".extraHeader", "GIT_CONFIG_VALUE_0="+hdr)
	}
	return env
}

// credentialFor reads "host[:port] username token" lines; comments (#) and blank lines are ignored.
func (c *Config) credentialFor(t *Target) (string, string, bool) {
	if c.CredentialsFile == "" {
		return "", "", false
	}
	f, err := os.Open(c.CredentialsFile)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		h := strings.ToLower(fs[0])
		if h == t.Host && t.Port == "443" || h == net.JoinHostPort(t.Host, t.Port) {
			return fs[1], fs[2], true
		}
	}
	return "", "", false
}

var reSecretish = regexp.MustCompile(`(?i)(authorization:\s*\S+\s+)\S+|https://[^/\s@]+@`)

// sanitizeGitError keeps the useful part of git's stderr while dropping anything credential-like.
func sanitizeGitError(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "fatal:"); i >= 0 {
		s = s[i:]
	}
	s = reSecretish.ReplaceAllString(s, "$1[REDACTED]")
	if len(s) > 300 {
		s = s[:300]
	}
	if s == "" {
		s = "failed"
	}
	return s
}

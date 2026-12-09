package cli

import (
	"context"
	"flag"
	"fmt"
	"github.com/kaanbozbek/ciphersight/internal/configenv"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/remote"
)

// remoteFlags are shared by scan and diff: a target given as an https:// URL is cloned read-only into a
// temporary directory, scanned and deleted. The URL's own host is the only allowed host for that run.
type remoteFlags struct {
	allowPrivate *bool
	caFile       *string
	credFile     *string
	maxBytes     *int64
}

func addRemoteFlags(fs *flag.FlagSet) remoteFlags {
	return remoteFlags{
		allowPrivate: fs.Bool("remote-allow-private", false, "remote URL: allow hosts that resolve to private/loopback addresses (self-hosted Git)"),
		caFile:       fs.String("remote-ca-file", configenv.Get("CIPHERSIGHT_REMOTE_CA_FILE"), "remote URL: extra CA bundle (PEM) for a private Git server"),
		credFile:     fs.String("remote-credentials-file", configenv.Get("CIPHERSIGHT_REMOTE_CREDENTIALS_FILE"), `remote URL: file with "host user token" lines (read only, never stored)`),
		maxBytes:     fs.Int64("remote-max-bytes", 1<<30, "remote URL: clone size limit in bytes"),
	}
}

func looksRemote(target string) bool {
	l := strings.ToLower(target)
	return strings.Contains(l, "://") || strings.HasPrefix(l, "git@")
}

// materialize returns a local path for target, cloning https:// URLs into a temporary directory.
func materialize(ctx context.Context, target string, rf remoteFlags, log *slog.Logger) (string, func(), error) {
	if !looksRemote(target) {
		return target, func() {}, nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" {
		return "", nil, fmt.Errorf("only https:// repository URLs are supported (ssh, git@ and http are refused)")
	}
	host := strings.ToLower(u.Hostname())
	allowed := host
	if p := u.Port(); p != "" && p != "443" {
		allowed = net.JoinHostPort(host, p)
	}
	cfg := &remote.Config{AllowedHosts: []string{allowed}, AllowPrivate: *rf.allowPrivate, CAFile: *rf.caFile,
		CredentialsFile: *rf.credFile, MaxBytes: *rf.maxBytes}
	tg, err := cfg.Validate(target)
	if err != nil {
		return "", nil, err
	}
	tmp, err := os.MkdirTemp("", "ciphersight-remote-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	dir := remote.DirFor(tmp, tg.URL)
	log.Info("cloning (read-only, bare)", "url", tg.URL)
	if err := cfg.Sync(ctx, tg.URL, dir); err != nil {
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kaanbozbek/ciphersight/internal/testutil"
)

func TestScanRemoteURL(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	root := t.TempDir()
	testutil.BareFixture(t, root)
	gs := testutil.NewGitServer(t, root)
	u := "https://127.0.0.1:" + gs.Port + "/team/svc.git"

	// Loopback target is refused unless explicitly allowed.
	if code, _, stderr := run("scan", u, "--remote-ca-file", gs.CAFile); code != ExitError || !strings.Contains(stderr, "private") {
		t.Fatalf("loopback remote accepted: code=%d %s", code, stderr)
	}
	for _, bad := range []string{"http://127.0.0.1:" + gs.Port + "/team/svc.git", "git@github.com:org/repo.git", "ssh://github.com/org/repo"} {
		if code, _, _ := run("scan", bad); code != ExitError {
			t.Errorf("%s must be refused", bad)
		}
	}
	code, stdout, stderr := run("scan", u, "--remote-allow-private", "--remote-ca-file", gs.CAFile, "--format", "json", "--quiet")
	if code != ExitOK {
		t.Fatalf("remote scan: code=%d %s", code, stderr)
	}
	var rep struct {
		Summary struct{ Active int } `json:"summary"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || rep.Summary.Active < 2 {
		t.Fatalf("unexpected report (%v): %.300s", err, stdout)
	}
	code, stdout, _ = run("diff", u, "--base", "feature", "--head", "HEAD", "--remote-allow-private", "--remote-ca-file", gs.CAFile, "--quiet")
	if code != ExitPolicyFail || !strings.Contains(stdout, "new: ") {
		t.Errorf("remote diff: code=%d %s", code, stdout)
	}
}

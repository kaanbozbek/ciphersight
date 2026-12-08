package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaanbozbek/ciphersight/internal/demo"
)

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := Run(args, &o, &e)
	return code, o.String(), e.String()
}

func TestExitCodesAndStdoutSeparation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	if err := demo.Create(dir); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("scan", dir, "--format", "json")
	if code != ExitOK {
		t.Fatalf("plain scan exit %d: %s", code, errOut)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("stdout is not clean JSON: %v", err)
	}
	if !strings.Contains(errOut, "level=INFO") {
		t.Error("logs should go to stderr")
	}
	if code, _, _ := run("scan", dir, "--policy", "default", "--format", "json", "--quiet"); code != ExitPolicyFail {
		t.Fatalf("policy gate should fail with exit 1, got %d", code)
	}
	if code, _, _ := run("scan", filepath.Join(dir, "does-not-exist")); code != ExitError {
		t.Fatalf("missing path should exit 2, got %d", code)
	}
	if code, _, _ := run("scan", dir, "--format", "pdf", "--quiet"); code != ExitError {
		t.Fatal("unknown format should exit 2")
	}
	if code, out, _ := run("scan", dir, "--history", "--max-commits", "100", "--format", "text", "--quiet"); code != ExitOK || !strings.Contains(out, "reintroduced=1") {
		t.Fatalf("history text output: %d %s", code, out)
	}
	if code, out, _ := run("diff", dir, "--base", "HEAD~2", "--head", "HEAD", "--quiet"); code != ExitPolicyFail || !strings.Contains(out, "REGRESSION") {
		t.Fatalf("diff should report regressions (exit 1): %d %s", code, out)
	}
	if code, out, _ := run("diff", dir, "--base", "HEAD", "--head", "HEAD", "--quiet"); code != ExitOK || !strings.Contains(out, "new: 0") {
		t.Fatalf("no-change diff should pass: %d %s", code, out)
	}
	if code, out, _ := run("rules", "test"); code != ExitOK || !strings.Contains(out, "passed") {
		t.Fatalf("rules test: %d %s", code, out)
	}
	if code, _, _ := run("nope"); code != ExitError {
		t.Fatal("unknown command should exit 2")
	}
}

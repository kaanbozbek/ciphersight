package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/report"
	"github.com/kaanbozbek/ciphersight/internal/testutil"
)

func svc(t *testing.T) *Service {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	return s
}

func find(fs []domain.Finding, path, rule string) []domain.Finding {
	var out []domain.Finding
	for _, f := range fs {
		if f.Location.Path == path && (rule == "" || f.RuleID == rule) {
			out = append(out, f)
		}
	}
	return out
}

func fixture(t *testing.T) string {
	p, err := filepath.Abs("../../testdata/fixtures/sample-app")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// P0 acceptance: legacy algorithm, PQC migration finding, safe usage and unknown example.
func TestFixtureAcceptanceAndNegatives(t *testing.T) {
	out, err := svc(t).ScanCurrent(context.Background(), fixture(t), domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := out.Findings
	legacy := find(fs, "src/main/java/com/example/Crypto.java", "CL-JAVA-CIPHER-001")
	if len(legacy) != 2 || legacy[0].Algorithm != "3DES" || legacy[0].Severity != domain.SeverityHigh {
		t.Fatalf("legacy 3DES not detected as high: %+v", legacy)
	}
	rsa := find(fs, "main.go", "CL-GO-RSA-001")
	if len(rsa) != 1 || rsa[0].KeyBits != 3072 || rsa[0].PQCStatus != domain.PQCVulnerable || rsa[0].Severity != domain.SeverityInfo || rsa[0].Recommendation == nil || rsa[0].Recommendation.Track != "pqc" {
		t.Fatalf("RSA-3072 PQC migration finding wrong: %+v", rsa)
	}
	if legacy[1].Algorithm != "AES" || legacy[1].Severity != domain.SeverityInfo || legacy[1].PQCStatus != domain.PQCResistantCandidate {
		t.Fatalf("AES-GCM safe usage wrong: %+v", legacy[1])
	}
	unk := find(fs, "app/crypto.py", "CL-PY-RSA-001")
	if len(unk) != 1 || unk[0].Severity != domain.SeverityUnknown || unk[0].KeyBitsKnown {
		t.Fatalf("unknown key size example wrong: %+v", unk)
	}
	// negatives
	for _, f := range fs {
		if strings.HasPrefix(f.Location.Path, "docs/") || f.Location.Path == "README.md" {
			t.Errorf("docs/readme example reported as finding: %s:%d", f.Location.Path, f.Location.Line)
		}
		if f.Location.Path == "app/crypto.py" && (f.Location.Line == 1 || f.Location.Line == 5) {
			t.Errorf("comment/docstring reported: line %d", f.Location.Line)
		}
		if f.Location.Path == "src/main/java/com/example/Crypto.java" && f.Location.Line == 7 {
			t.Error("Java comment reported")
		}
	}
	md5 := find(fs, "app/crypto.py", "CL-PY-HASH-001")
	var sawChecksum, sawPassword bool
	for _, f := range md5 {
		if f.Algorithm == "MD5" && f.Usage == "checksum" && f.Severity == domain.SeverityLow {
			sawChecksum = true
		}
		if f.Algorithm == "SHA-1" && f.Usage == "password" && f.Severity == domain.SeverityHigh {
			sawPassword = true
		}
	}
	if !sawChecksum || !sawPassword {
		t.Errorf("checksum vs security purpose not separated: %+v", md5)
	}
	if tf := find(fs, "tests/test_crypto.py", ""); len(tf) != 1 || tf[0].Scope != domain.ScopeTest || tf[0].Severity != domain.SeverityInfo {
		t.Errorf("test-scope finding wrong: %+v", tf)
	}
	curves := map[string]bool{}
	for _, f := range find(fs, "app/crypto.py", "CL-PY-EC-001") {
		curves[f.Facts["curve"]] = true
	}
	if !curves["P-256"] || !curves["secp256k1"] {
		t.Errorf("P-256 and secp256k1 must be distinct: %v", curves)
	}
	if v := find(fs, "vendor/lib/md5.go", ""); len(v) != 1 || v[0].Scope != domain.ScopeVendor {
		t.Errorf("vendor scope wrong: %+v", v)
	}
}

func TestCurrentVsHistoryLifecycleRenameReintroduce(t *testing.T) {
	r := testutil.NewRepo(t)
	r.Write("a.py", "import hashlib\n\ndef sign(token):\n    return hashlib.md5(token).hexdigest()\n")
	r.Write("b.go", "package b\nimport \"crypto/des\"\nfunc F(k []byte) { des.NewCipher(k) }\n")
	c1 := r.Commit("add md5 and des")
	r.Remove("b.go")
	r.Commit("remove des")
	r.Write("b.go", "package b\nimport \"crypto/des\"\nfunc F(k []byte) { des.NewCipher(k) }\n")
	r.Commit("re-add des")
	r.Git("mv", "a.py", "pkg_a.py")
	r.Write("pkg_a.py", "import hashlib\n\n# moved\n\ndef sign(token):\n    return hashlib.md5(token).hexdigest()\n")
	head := r.Commit("rename and shift lines")

	s := svc(t)
	cur, err := s.ScanCurrent(context.Background(), r.Dir, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cur.Events) != 0 || cur.Target.Commit != head {
		t.Fatalf("current scan must not produce history events")
	}
	h, err := s.ScanHistory(context.Background(), r.Dir, domain.ScanOptions{MaxCommits: 50}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Coverage.HistoryComplete || h.Coverage.CommitsScanned != 4 || !h.Coverage.FirstParentOnly {
		t.Fatalf("coverage: %+v", h.Coverage)
	}
	types := map[domain.HistoryEventType]int{}
	for _, e := range h.Events {
		types[e.Type]++
	}
	if types[domain.EventIntroduced] != 2 || types[domain.EventRemoved] != 1 || types[domain.EventReintroduced] != 1 || types[domain.EventObserved] != 0 {
		t.Fatalf("events: %v", types)
	}
	md5 := find(h.Findings, "pkg_a.py", "CL-PY-HASH-001")
	if len(md5) != 1 || md5[0].FirstSeenCommit != c1 || md5[0].RenamedFrom != "a.py" || md5[0].Location.Line != 6 {
		t.Fatalf("rename/line-shift identity not preserved: %+v", md5)
	}
	des := find(h.Findings, "b.go", "")
	if len(des) != 1 || des[0].Lifecycle != domain.LifecycleReintroduced {
		t.Fatalf("reintroduced lifecycle wrong: %+v", des)
	}
	// identity key of the current scan equals the history lineage's final key (store joins on it)
	if find(cur.Findings, "pkg_a.py", "")[0].IdentityKey != md5[0].IdentityKey {
		t.Fatal("current and history identity keys differ")
	}
}

func TestShallowCloneReportsObserved(t *testing.T) {
	r := testutil.NewRepo(t)
	r.Write("x.py", "import hashlib\nh = hashlib.sha1(b'x')\n")
	r.Commit("one")
	r.Write("y.py", "import hashlib\nh = hashlib.md5(b'y')\n")
	r.Commit("two")
	clone := filepath.Join(t.TempDir(), "shallow")
	cmd := exec.Command("git", "-c", "protocol.file.allow=always", "clone", "-q", "--depth", "1", "file://"+r.Dir, clone)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v %s", err, out)
	}
	h, err := svc(t).ScanHistory(context.Background(), clone, domain.ScanOptions{MaxCommits: 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Coverage.ShallowClone || h.Coverage.HistoryComplete {
		t.Fatalf("shallow clone not reported: %+v", h.Coverage)
	}
	for _, e := range h.Events {
		if e.Type != domain.EventObserved {
			t.Fatalf("shallow window must report 'observed', got %s", e.Type)
		}
	}
}

func TestDiffRegressionsAndRename(t *testing.T) {
	r := testutil.NewRepo(t)
	r.Write("old.py", "import hashlib\ndef etag(b):\n    return hashlib.md5(b).hexdigest()\n")
	r.Commit("base")
	r.Git("branch", "base")
	r.Git("mv", "old.py", "new.py")
	r.Write("tls.go", "package t\nimport \"crypto/tls\"\nvar C = &tls.Config{MinVersion: tls.VersionTLS10}\n")
	r.Commit("head")
	d, err := svc(t).Diff(context.Background(), r.Dir, "base", "HEAD", domain.ScanOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.New) != 1 || d.New[0].Location.Path != "tls.go" || len(d.Removed) != 0 || d.Unchanged != 1 {
		t.Fatalf("diff wrong: new=%d removed=%d unchanged=%d", len(d.New), len(d.Removed), d.Unchanged)
	}
	if d.Policy.Outcome != "fail" || len(d.Regressions) != 1 {
		t.Fatalf("expected TLS 1.0 regression, got %+v", d.Policy)
	}
}

func TestRepoCodeAndGitConfigNeverExecuted(t *testing.T) {
	r := testutil.NewRepo(t)
	marker := filepath.Join(t.TempDir(), "pwned")
	evil := filepath.Join(t.TempDir(), "evil.sh")
	if err := os.WriteFile(evil, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.Write(".gitattributes", "* filter=evil diff=evil\n")
	r.Write("a.py", "import hashlib\nhashlib.md5(b'x')\n")
	r.Write("setup.py", "import os\nos.system('touch "+marker+"')\n")
	r.Commit("c1")
	r.Write("a.py", "import hashlib\nhashlib.sha1(b'x')\n")
	r.Commit("c2")
	for k, v := range map[string]string{"core.fsmonitor": evil, "filter.evil.smudge": evil, "filter.evil.clean": evil, "diff.evil.textconv": evil, "core.hooksPath": filepath.Dir(evil)} {
		r.Git("config", k, v)
	}
	if err := os.WriteFile(filepath.Join(r.Dir, ".git", "hooks", "post-checkout"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := svc(t)
	if _, err := s.ScanCurrent(context.Background(), r.Dir, domain.ScanOptions{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScanHistory(context.Background(), r.Dir, domain.ScanOptions{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Diff(context.Background(), r.Dir, "HEAD~1", "HEAD", domain.ScanOptions{}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("repository-controlled command was executed")
	}
}

func TestPrivateKeyNeverInOutputs(t *testing.T) {
	r := testutil.NewRepo(t)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	r.Write("deploy/key.pem", keyPEM)
	r.Write("deploy/secret.yaml", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: s\nstringData:\n  tls.key: |\n"+indent(keyPEM, "    "))
	r.Write("app.py", "import hashlib\ntoken = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"; h = hashlib.md5(token.encode())\n")
	r.Commit("oops")
	s := svc(t)
	out, err := s.ScanHistory(context.Background(), r.Dir, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(find(out.Findings, "deploy/key.pem", "CL-KEY-001")) != 1 || len(find(out.Findings, "deploy/secret.yaml", "CL-K8S-SECRET-002")) != 1 {
		t.Fatalf("committed key not reported: %v", out.Findings)
	}
	rep := report.Build(report.Input{Version: "test", Findings: out.Findings, Historical: out.Historical, Events: out.Events, Coverage: out.Coverage, Now: time.Now(), Mode: out.Mode})
	var sb strings.Builder
	_ = report.WriteJSON(&sb, rep)
	_ = report.WriteHTML(&sb, rep)
	_ = report.WriteSARIF(&sb, rep, s.Pack)
	_ = report.WriteCBOM(&sb, rep)
	all := sb.String()
	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) > 20 && !strings.HasPrefix(line, "-----") && strings.Contains(all, line) {
			t.Fatalf("private key material leaked into exports: %q", line)
		}
	}
	if strings.Contains(all, "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatal("token leaked into exports")
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "ghp_abcdefghij") {
		t.Fatal("token leaked into outcome")
	}
}

func indent(s, p string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		b.WriteString(p + l + "\n")
	}
	return b.String()
}

func TestSymlinkOversizeArchiveAndTraversal(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.py"), []byte("import hashlib\nhashlib.sha1(b'x')\n"), 0o644)
	if err := os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(dir, "link.py")); err != nil {
		t.Skip("symlinks unsupported")
	}
	os.Symlink(outside, filepath.Join(dir, "linkdir"))
	big := strings.Repeat("hashlib.md5(b'x')\n", 200000)
	os.WriteFile(filepath.Join(dir, "big.py"), []byte("import hashlib\n"+big), 0o644)
	os.WriteFile(filepath.Join(dir, "bundle.zip"), []byte("PK\x03\x04not-really"), 0o644)
	s := svc(t)
	s.Limits.MaxFileBytes = 1 << 20
	out, err := s.ScanCurrent(context.Background(), dir, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		if f.Location.Path != "ok.py" {
			t.Errorf("unexpected finding outside safe set: %s", f.Location.Path)
		}
	}
	c := out.Coverage
	if c.FilesSkipped["symlink_not_followed"] != 2 || c.FilesSkipped["too_large"] != 1 || c.FilesSkipped["archive_not_extracted"] != 1 {
		t.Fatalf("coverage skips: %v", c.FilesSkipped)
	}
	// git tree with a symlink entry and a traversal-looking ref
	r := testutil.NewRepo(t)
	r.Write("ok.py", "import hashlib\nhashlib.sha1(b'x')\n")
	if err := os.Symlink("/etc/passwd", filepath.Join(r.Dir, "passwd.py")); err != nil {
		t.Skip("symlinks unsupported")
	}
	r.Commit("c")
	gout, err := s.ScanCurrent(context.Background(), r.Dir, domain.ScanOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gout.Coverage.FilesSkipped["symlink_not_followed"] != 1 || len(gout.Findings) != 1 {
		t.Fatalf("git symlink handling: %v %d", gout.Coverage.FilesSkipped, len(gout.Findings))
	}
	if _, err := s.ScanCurrent(context.Background(), r.Dir, domain.ScanOptions{Ref: "--upload-pack=touch /tmp/x"}, nil); err == nil {
		t.Fatal("option-like ref accepted")
	}
}

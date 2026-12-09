// Package gitintel reads Git repositories through read-only plumbing commands. It never checks out files,
// never runs hooks, filters, fsmonitor or LFS smudge, and never fetches submodules or talks to the network.
package gitintel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/scanner"
)

// ErrNotGit is returned when a directory is not a Git work tree / repository.
var ErrNotGit = errors.New("not a git repository")

// ErrBadRef is returned for refs that fail validation.
var ErrBadRef = errors.New("invalid git ref")

// Repo is a local repository opened read-only.
type Repo struct {
	Dir    string
	GitBin string
	mu     sync.Mutex
	batch  *catFile
}

var reOID = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

var reRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@{}~^+-]{0,254}$`)

// ValidateRef rejects option-like or unusual refs.
func ValidateRef(ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || !reRef.MatchString(ref) || strings.Contains(ref, "@{-") || strings.Contains(ref, "..") {
		return fmt.Errorf("%w: %q", ErrBadRef, ref)
	}
	return nil
}

// Open verifies dir is a git repository.
func Open(dir string) (*Repo, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("git binary not found: %w", err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	r := &Repo{Dir: abs, GitBin: bin}
	out, err := r.run(context.Background(), "rev-parse", "--git-dir")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil, ErrNotGit
	}
	return r, nil
}

// IsRepo reports whether dir contains a git repository (cheap check). Bare repositories (remote imports)
// are recognised by their HEAD file and objects directory.
func IsRepo(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		_, err := Open(dir)
		return err == nil
	}
	if fi, err := os.Stat(filepath.Join(dir, "objects")); err == nil && fi.IsDir() {
		if _, err := os.Stat(filepath.Join(dir, "HEAD")); err == nil {
			_, err := Open(dir)
			return err == nil
		}
	}
	return false
}

func (r *Repo) env() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.TempDir(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_LFS_SKIP_SMUDGE=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
		"LC_ALL=C",
	}
}

// baseArgs disable every code-execution hook point we know of. Plumbing commands used here do not invoke
// filters/textconv, but they are disabled defensively as well.
func (r *Repo) baseArgs() []string {
	return []string{
		"-C", r.Dir,
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.fsmonitor=false",
		"-c", "core.untrackedCache=false",
		"-c", "protocol.allow=never",
		"-c", "credential.helper=",
		"-c", "core.sshCommand=/bin/false",
		"-c", "diff.external=",
		"-c", "safe.directory=" + r.Dir,
		"--no-pager",
		"--no-replace-objects",
	}
}

func (r *Repo) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.GitBin, append(r.baseArgs(), args...)...)
	cmd.Env = r.env()
	cmd.Dir = r.Dir
	return cmd
}

func (r *Repo) run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := r.command(ctx, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// ResolveRef resolves a ref to a commit SHA.
func (r *Repo) ResolveRef(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if err := ValidateRef(ref); err != nil {
		return "", err
	}
	out, err := r.run(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%w: cannot resolve %q", ErrBadRef, ref)
	}
	return strings.TrimSpace(string(out)), nil
}

// CurrentBranch returns the symbolic HEAD branch name or "HEAD".
func (r *Repo) CurrentBranch(ctx context.Context) string {
	out, err := r.run(ctx, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil {
		return "HEAD"
	}
	return strings.TrimSpace(string(out))
}

// IsShallow reports whether the repository is a shallow clone.
func (r *Repo) IsShallow(ctx context.Context) bool {
	out, err := r.run(ctx, "rev-parse", "--is-shallow-repository")
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// Origin returns the configured origin URL (may contain credentials — caller must sanitize).
func (r *Repo) Origin(ctx context.Context) string {
	out, err := r.run(ctx, "config", "--get", "remote.origin.url")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Refs lists local branches and tags (for UI ref selection).
func (r *Repo) Refs(ctx context.Context) ([]string, error) {
	out, err := r.run(ctx, "for-each-ref", "--format=%(refname:short)", "--count=200", "refs/heads", "refs/tags")
	if err != nil {
		return nil, err
	}
	var refs []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			refs = append(refs, l)
		}
	}
	return refs, nil
}

// TreeEntry is one ls-tree record.
type TreeEntry struct {
	Mode, Type, SHA, Path string
	Size                  int64
}

// ListTree lists all entries of a commit's tree recursively.
func (r *Repo) ListTree(ctx context.Context, commit string) ([]TreeEntry, error) {
	out, err := r.run(ctx, "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var es []TreeEntry
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		f := strings.Fields(string(rec[:tab]))
		if len(f) < 4 {
			continue
		}
		size, _ := strconv.ParseInt(f[3], 10, 64)
		es = append(es, TreeEntry{Mode: f[0], Type: f[1], SHA: f[2], Size: size, Path: string(rec[tab+1:])})
	}
	return es, nil
}

// EntryFromTree converts a tree record to a scanner entry.
func EntryFromTree(t TreeEntry) scanner.Entry {
	e := scanner.Entry{Path: t.Path, Size: t.Size, BlobID: t.SHA}
	switch {
	case t.Mode == "120000":
		e.Kind = scanner.KindSymlink
	case t.Mode == "160000" || t.Type == "commit":
		e.Kind = scanner.KindSubmodule
	case t.Type == "blob":
		e.Kind = scanner.KindFile
	default:
		e.Kind = scanner.KindOther
	}
	return e
}

type catFile struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// ReadBlob returns blob content (at most max bytes) using a persistent `git cat-file --batch` process.
func (r *Repo) ReadBlob(ctx context.Context, sha string, max int64) ([]byte, error) {
	if !reOID.MatchString(sha) {
		return nil, fmt.Errorf("invalid object id %q", sha)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.batch == nil {
		cmd := r.command(context.Background(), "cat-file", "--batch")
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		r.batch = &catFile{cmd: cmd, in: in, out: bufio.NewReaderSize(out, 64<<10)}
	}
	b := r.batch
	if _, err := io.WriteString(b.in, sha+"\n"); err != nil {
		r.closeBatch()
		return nil, err
	}
	hdr, err := b.out.ReadString('\n')
	if err != nil {
		r.closeBatch()
		return nil, err
	}
	f := strings.Fields(hdr)
	if len(f) < 3 || f[1] != "blob" {
		return nil, fmt.Errorf("object %s is not a blob (%s)", sha, strings.TrimSpace(hdr))
	}
	size, _ := strconv.ParseInt(f[2], 10, 64)
	buf := make([]byte, size+1)
	if _, err := io.ReadFull(b.out, buf); err != nil {
		r.closeBatch()
		return nil, err
	}
	data := buf[:size]
	if size > max {
		return nil, fmt.Errorf("%w: blob %s", scanner.ErrTooLarge, sha)
	}
	return data, nil
}

func (r *Repo) closeBatch() {
	if r.batch != nil {
		_ = r.batch.in.Close()
		_ = r.batch.cmd.Wait()
		r.batch = nil
	}
}

// Close releases the cat-file process.
func (r *Repo) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeBatch()
}

// Commit metadata.
type Commit struct {
	SHA     string    `json:"sha"`
	Parents []string  `json:"parents"`
	Time    time.Time `json:"time"`
	Author  string    `json:"author"`
	Subject string    `json:"subject"`
}

// LogOptions bound a history walk.
type LogOptions struct {
	MaxCommits int
	Since      string // git date expression or RFC3339
	Until      string
	Paths      []string
}

var reDate = regexp.MustCompile(`^[0-9A-Za-z:.+ -]{1,40}$`)

// FirstParentLog returns commits on the first-parent chain of sha, newest first, plus the total count in range.
func (r *Repo) FirstParentLog(ctx context.Context, sha string, opt LogOptions) ([]Commit, int, error) {
	args := []string{"log", "--first-parent", "--no-show-signature", "--format=%H%x1f%P%x1f%ct%x1f%an%x1f%s%x1e"}
	countArgs := []string{"rev-list", "--first-parent", "--count"}
	if opt.Since != "" {
		if !reDate.MatchString(opt.Since) {
			return nil, 0, fmt.Errorf("invalid since %q", opt.Since)
		}
		args = append(args, "--since="+opt.Since)
		countArgs = append(countArgs, "--since="+opt.Since)
	}
	if opt.Until != "" {
		if !reDate.MatchString(opt.Until) {
			return nil, 0, fmt.Errorf("invalid until %q", opt.Until)
		}
		args = append(args, "--until="+opt.Until)
		countArgs = append(countArgs, "--until="+opt.Until)
	}
	if opt.MaxCommits > 0 {
		args = append(args, "--max-count="+strconv.Itoa(opt.MaxCommits))
	}
	args = append(args, sha, "--")
	countArgs = append(countArgs, sha, "--")
	for _, p := range opt.Paths {
		if err := scanner.SafeRelPath(strings.TrimSuffix(strings.TrimSuffix(p, "/**"), "/")); err == nil {
			args = append(args, p)
			countArgs = append(countArgs, p)
		}
	}
	out, err := r.run(ctx, args...)
	if err != nil {
		return nil, 0, err
	}
	var cs []Commit
	for _, rec := range strings.Split(string(out), "\x1e") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		f := strings.Split(rec, "\x1f")
		if len(f) < 5 {
			continue
		}
		ts, _ := strconv.ParseInt(f[2], 10, 64)
		var parents []string
		if f[1] != "" {
			parents = strings.Fields(f[1])
		}
		cs = append(cs, Commit{SHA: f[0], Parents: parents, Time: time.Unix(ts, 0).UTC(), Author: f[3], Subject: f[4]})
	}
	total := len(cs)
	if cout, err := r.run(ctx, countArgs...); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(cout))); err == nil {
			total = n
		}
	}
	return cs, total, nil
}

// Change is one diff-tree record.
type Change struct {
	Status  byte // A M D R C T
	OldPath string
	NewPath string
	OldSHA  string
	NewSHA  string
	NewMode string
}

// DiffTrees returns changes between two commits with rename detection.
func (r *Repo) DiffTrees(ctx context.Context, from, to string) ([]Change, error) {
	out, err := r.run(ctx, "diff-tree", "-r", "-M", "--no-commit-id", "--raw", "-z", "--no-ext-diff", "--no-textconv", from, to)
	if err != nil {
		return nil, err
	}
	parts := bytes.Split(out, []byte{0})
	var cs []Change
	for i := 0; i < len(parts); i++ {
		meta := string(parts[i])
		if !strings.HasPrefix(meta, ":") {
			continue
		}
		f := strings.Fields(meta[1:])
		if len(f) < 5 {
			continue
		}
		c := Change{NewMode: f[1], OldSHA: f[2], NewSHA: f[3], Status: f[4][0]}
		if i+1 >= len(parts) {
			break
		}
		c.OldPath = string(parts[i+1])
		c.NewPath = c.OldPath
		i++
		if c.Status == 'R' || c.Status == 'C' {
			if i+1 >= len(parts) {
				break
			}
			c.NewPath = string(parts[i+1])
			i++
		}
		cs = append(cs, c)
	}
	return cs, nil
}

// Renames returns old->new path renames between two commits.
func (r *Repo) Renames(ctx context.Context, from, to string) (map[string]string, error) {
	cs, err := r.DiffTrees(ctx, from, to)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, c := range cs {
		if c.Status == 'R' {
			m[c.OldPath] = c.NewPath
		}
	}
	return m, nil
}

// CommitExists reports whether a commit object exists locally.
func (r *Repo) CommitExists(ctx context.Context, sha string) bool {
	if sha == "" {
		return false
	}
	_, err := r.run(ctx, "cat-file", "-e", sha+"^{commit}")
	return err == nil
}

// TreeSource is a scanner.Source over a commit snapshot.
type TreeSource struct {
	Repo   *Repo
	Commit string
}

// Describe implements scanner.Source.
func (t *TreeSource) Describe() string { return "git " + t.Commit }

// List implements scanner.Source.
func (t *TreeSource) List(ctx context.Context) ([]scanner.Entry, error) {
	tes, err := t.Repo.ListTree(ctx, t.Commit)
	if err != nil {
		return nil, err
	}
	out := make([]scanner.Entry, 0, len(tes))
	for _, te := range tes {
		out = append(out, EntryFromTree(te))
	}
	return out, nil
}

// Read implements scanner.Source.
func (t *TreeSource) Read(ctx context.Context, e scanner.Entry, max int64) ([]byte, error) {
	return t.Repo.ReadBlob(ctx, e.BlobID, max)
}

// Package scanner enumerates files from a source (directory or Git snapshot), enforces safety limits,
// runs the detection engine and records coverage.
package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/kaanbozbek/ciphersight/internal/analyzers"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/engine"
)

// Limits bound the work done for one snapshot.
type Limits struct {
	MaxFileBytes  int64 `json:"max_file_bytes"`
	MaxFiles      int   `json:"max_files"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
	Concurrency   int   `json:"concurrency"`
}

// DefaultLimits are conservative defaults.
func DefaultLimits() Limits {
	return Limits{MaxFileBytes: 2 << 20, MaxFiles: 50000, MaxTotalBytes: 512 << 20, Concurrency: runtime.NumCPU()}
}

// DefaultExcludes are skipped unless explicitly included.
var DefaultExcludes = []string{"node_modules/", "bower_components/", ".git/", ".venv/", "venv/", "__pycache__/", "*.min.js", "*.map", ".ciphersight/", ".cryptolens/"}

// EntryKind classifies a source entry.
type EntryKind int

// Entry kinds.
const (
	KindFile EntryKind = iota
	KindSymlink
	KindSubmodule
	KindOther
)

// Entry is a file in a snapshot.
type Entry struct {
	Path   string
	Size   int64
	Kind   EntryKind
	BlobID string // git blob sha (empty for filesystem)
}

// Source enumerates and reads snapshot entries.
type Source interface {
	List(ctx context.Context) ([]Entry, error)
	Read(ctx context.Context, e Entry, max int64) ([]byte, error)
	Describe() string
}

// Options for a scan.
type Options struct {
	Include  []string
	Exclude  []string
	Limits   Limits
	Progress func(done, total int)
}

// Result of scanning one snapshot.
type Result struct {
	Findings []domain.Finding
	Coverage *domain.Coverage
}

var archiveExt = map[string]bool{".zip": true, ".jar": true, ".war": true, ".ear": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true, ".rar": true, ".whl": true, ".apk": true, ".aar": true, ".nupkg": true}

// ErrUnsafePath is returned for paths that would escape the snapshot root.
var ErrUnsafePath = errors.New("unsafe path")

// SafeRelPath validates a repository-relative path (no absolute paths, no traversal, no NUL).
func SafeRelPath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") {
		return fmt.Errorf("%w: %q", ErrUnsafePath, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return fmt.Errorf("%w: %q", ErrUnsafePath, p)
		}
	}
	return nil
}

// Matcher applies include/exclude globs.
type Matcher struct {
	include, exclude []*regexp.Regexp
	inc, exc         []string
}

// NewMatcher compiles globs. Supports **, *, ? and trailing "/" for directories.
func NewMatcher(include, exclude []string, useDefaults bool) *Matcher {
	m := &Matcher{}
	ex := append([]string{}, exclude...)
	if useDefaults {
		ex = append(ex, DefaultExcludes...)
	}
	for _, g := range include {
		if g = strings.TrimSpace(g); g != "" {
			m.include = append(m.include, globRe(g))
			m.inc = append(m.inc, g)
		}
	}
	for _, g := range ex {
		if g = strings.TrimSpace(g); g != "" {
			m.exclude = append(m.exclude, globRe(g))
			m.exc = append(m.exc, g)
		}
	}
	return m
}

func globRe(g string) *regexp.Regexp {
	g = strings.TrimPrefix(g, "./")
	dir := strings.HasSuffix(g, "/")
	g = strings.TrimSuffix(g, "/")
	var b strings.Builder
	if !strings.Contains(g, "/") {
		b.WriteString(`(^|.*/)`)
	} else {
		b.WriteString(`^`)
	}
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				b.WriteString(`.*`)
				i++
				if i+1 < len(g) && g[i+1] == '/' {
					i++
					b.WriteString(`/?`)
				}
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if dir {
		b.WriteString(`(/.*)?$`)
	} else {
		b.WriteString(`(/.*)?$`)
	}
	return regexp.MustCompile(b.String())
}

// Match reports whether p should be scanned.
func (m *Matcher) Match(p string) bool {
	if len(m.include) > 0 {
		ok := false
		for _, re := range m.include {
			if re.MatchString(p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, re := range m.exclude {
		if re.MatchString(p) {
			return false
		}
	}
	return true
}

// Scanner runs the engine over a source.
type Scanner struct {
	Engine *engine.Engine
}

// Prepared is an entry that passed filtering and limits.
type Prepared struct {
	Entry Entry
	Lang  string
}

// Plan filters entries, applies limits, and records skip reasons in coverage.
func Plan(entries []Entry, m *Matcher, lim Limits, cov *domain.Coverage) []Entry {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var out []Entry
	var total int64
	for _, e := range entries {
		cov.FilesSeen++
		if err := SafeRelPath(e.Path); err != nil {
			cov.FilesSkipped["unsafe_path"]++
			cov.AddUnsupported(e.Path, "unsafe path rejected")
			continue
		}
		switch e.Kind {
		case KindSymlink:
			cov.FilesSkipped["symlink_not_followed"]++
			continue
		case KindSubmodule:
			cov.FilesSkipped["submodule_not_fetched"]++
			cov.AddUnsupported(e.Path, "git submodule not fetched")
			continue
		case KindOther:
			cov.FilesSkipped["special_file"]++
			continue
		}
		if !m.Match(e.Path) {
			cov.FilesSkipped["excluded"]++
			continue
		}
		ext := strings.ToLower(path.Ext(e.Path))
		if archiveExt[ext] {
			cov.FilesSkipped["archive_not_extracted"]++
			cov.AddUnsupported(e.Path, "archive not extracted (decompression-bomb safe default)")
			continue
		}
		if e.Size > lim.MaxFileBytes {
			cov.FilesSkipped["too_large"]++
			cov.AddUnsupported(e.Path, fmt.Sprintf("file exceeds max_file_bytes (%d > %d)", e.Size, lim.MaxFileBytes))
			continue
		}
		if lim.MaxFiles > 0 && len(out) >= lim.MaxFiles {
			cov.FilesSkipped["limit_max_files"]++
			cov.Truncated = true
			continue
		}
		if lim.MaxTotalBytes > 0 && total+e.Size > lim.MaxTotalBytes {
			cov.FilesSkipped["limit_max_total_bytes"]++
			cov.Truncated = true
			continue
		}
		total += e.Size
		out = append(out, e)
	}
	if cov.Truncated {
		cov.AddNote("Scan truncated by configured limits; results are incomplete.")
	}
	return out
}

// AnalyzeContent runs the engine on content already read, updating coverage. Returns nil findings for skipped content.
func (s *Scanner) AnalyzeContent(p string, data []byte, cov *domain.Coverage, mu *sync.Mutex) []domain.Finding {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	lang := analyzers.DetectLanguage(p, head)
	skip := func(reason string) []domain.Finding {
		mu.Lock()
		cov.FilesSkipped[reason]++
		mu.Unlock()
		return nil
	}
	if bytes.HasPrefix(data, []byte("version https://git-lfs.github.com/spec/v1")) {
		mu.Lock()
		cov.FilesSkipped["lfs_pointer_not_fetched"]++
		cov.AddUnsupported(p, "Git LFS pointer: content not fetched (LFS smudge disabled)")
		mu.Unlock()
		return nil
	}
	if analyzers.IsBinary(data) && lang != analyzers.LangPEM && lang != analyzers.LangKeystore {
		return skip("binary")
	}
	if lang == analyzers.LangUnknown && !bytes.Contains(data, []byte("-----BEGIN ")) {
		return skip("unsupported_type")
	}
	res := s.Engine.AnalyzeFile(p, data)
	mu.Lock()
	defer mu.Unlock()
	cov.FilesScanned++
	cov.BytesScanned += int64(len(data))
	l := res.Language
	if l == "" {
		l = "other"
	}
	cov.ByLanguage[l]++
	for _, a := range res.Analyzers {
		cov.ByAnalyzer[a]++
	}
	for _, u := range res.Unsupported {
		cov.AddUnsupported(u.Path, u.Reason)
	}
	for _, n := range res.Notes {
		cov.AddNote(n)
	}
	return res.Findings
}

// Scan scans a source snapshot.
func (s *Scanner) Scan(ctx context.Context, src Source, opt Options) (*Result, error) {
	cov := domain.NewCoverage()
	lim := opt.Limits
	if lim.MaxFileBytes == 0 {
		lim = DefaultLimits()
	}
	if lim.Concurrency < 1 {
		lim.Concurrency = 1
	}
	entries, err := src.List(ctx)
	if err != nil {
		return nil, err
	}
	m := NewMatcher(opt.Include, opt.Exclude, true)
	planned := Plan(entries, m, lim, cov)
	var (
		mu       sync.Mutex
		findings []domain.Finding
		done     int
		firstErr error
		wg       sync.WaitGroup
	)
	jobs := make(chan Entry)
	for w := 0; w < lim.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range jobs {
				if ctx.Err() != nil {
					continue
				}
				data, err := src.Read(ctx, e, lim.MaxFileBytes)
				if err != nil {
					mu.Lock()
					if errors.Is(err, ErrUnsafePath) || errors.Is(err, ErrTooLarge) {
						cov.FilesSkipped["read_rejected"]++
						cov.AddUnsupported(e.Path, err.Error())
					} else if firstErr == nil && ctx.Err() == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				fs := s.AnalyzeContent(e.Path, data, cov, &mu)
				mu.Lock()
				findings = append(findings, fs...)
				done++
				d := done
				mu.Unlock()
				if opt.Progress != nil {
					opt.Progress(d, len(planned))
				}
			}
		}()
	}
	for _, e := range planned {
		if ctx.Err() != nil {
			break
		}
		jobs <- e
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstErr != nil {
		return nil, firstErr
	}
	SortFindings(findings)
	return &Result{Findings: findings, Coverage: cov}, nil
}

// SortFindings orders findings deterministically.
func SortFindings(fs []domain.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line < b.Location.Line
		}
		return a.RuleID < b.RuleID
	})
}

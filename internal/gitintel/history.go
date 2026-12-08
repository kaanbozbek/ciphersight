package gitintel

import (
	"context"
	"fmt"
	"sync"

	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/engine"
	"github.com/kaanbozbek/ciphersight/internal/scanner"
)

// Event is a drift event produced by the history walk. Key is the finding identity at the time of the
// event; FinalKey is the identity the finding lineage had when last seen (rename-aware).
type Event struct {
	Type     domain.HistoryEventType
	Commit   Commit
	Key      string
	FinalKey string
	Finding  domain.Finding
	tracked  *Tracked
}

// Tracked is a finding lineage across the walked window.
type Tracked struct {
	OriginKey  string
	FinalKey   string
	Finding    domain.Finding // last seen snapshot
	Active     bool
	FirstSeen  Commit
	FirstKind  domain.HistoryEventType // introduced | observed
	LastSeen   Commit
	RenamedOld string
}

// HistoryResult is the outcome of a history scan.
type HistoryResult struct {
	Head     Commit
	Commits  []Commit // oldest -> newest
	Events   []Event
	Tracked  []*Tracked
	Coverage *domain.Coverage
}

// HistoryOptions configure the walk.
type HistoryOptions struct {
	Ref      string
	Log      LogOptions
	Include  []string
	Exclude  []string
	Limits   scanner.Limits
	Progress func(phase string, frac float64)
}

type fileState struct {
	blob     string
	findings []domain.Finding // with IdentityKey for current path
}

// Walker performs first-parent history scans with a blob-level cache.
type Walker struct {
	Repo   *Repo
	Engine *engine.Engine
	cache  map[string][]domain.Finding
	hits   int
}

const maxCacheEntries = 20000

func (w *Walker) analyzeBlob(ctx context.Context, path, blob string, size int64, lim scanner.Limits, cov *domain.Coverage, mu *sync.Mutex) []domain.Finding {
	key := blob + "|" + path
	if fs, ok := w.cache[key]; ok {
		w.hits++
		return cloneFindings(fs)
	}
	if size > lim.MaxFileBytes {
		cov.FilesSkipped["too_large"]++
		return nil
	}
	data, err := w.Repo.ReadBlob(ctx, blob, lim.MaxFileBytes)
	if err != nil {
		cov.AddUnsupported(path, "blob read failed: "+err.Error())
		return nil
	}
	s := scanner.Scanner{Engine: w.Engine}
	fs := s.AnalyzeContent(path, data, cov, mu)
	if len(w.cache) < maxCacheEntries {
		w.cache[key] = cloneFindings(fs)
	}
	return fs
}

func cloneFindings(in []domain.Finding) []domain.Finding {
	out := make([]domain.Finding, len(in))
	copy(out, in)
	return out
}

// Walk scans the first-parent history of opt.Ref (oldest commit in the window fully, then diffs).
func (w *Walker) Walk(ctx context.Context, opt HistoryOptions) (*HistoryResult, error) {
	w.cache = map[string][]domain.Finding{}
	lim := opt.Limits
	if lim.MaxFileBytes == 0 {
		lim = scanner.DefaultLimits()
	}
	head, err := w.Repo.ResolveRef(ctx, opt.Ref)
	if err != nil {
		return nil, err
	}
	cs, total, err := w.Repo.FirstParentLog(ctx, head, opt.Log)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("no commits in the selected range")
	}
	// reverse to oldest -> newest
	for i, j := 0, len(cs)-1; i < j; i, j = i+1, j-1 {
		cs[i], cs[j] = cs[j], cs[i]
	}
	cov := domain.NewCoverage()
	cov.FirstParentOnly = true
	cov.CommitsInRange = total
	cov.ShallowClone = w.Repo.IsShallow(ctx)
	cov.OldestCommit, cov.NewestCommit = cs[0].SHA, cs[len(cs)-1].SHA
	windowStartsAtRoot := len(cs[0].Parents) == 0 && !cov.ShallowClone && len(opt.Log.Paths) == 0
	cov.HistoryComplete = windowStartsAtRoot && total == len(cs) && opt.Log.Since == ""
	cov.AddNote("History walks the first-parent chain only: changes made on merged branches are attributed to the merge commit.")
	if !cov.HistoryComplete {
		cov.AddNote("History window is limited (max-commits/since/shallow clone/path filter): findings present at the window start are reported as 'first observed', not as introduced.")
	}
	if cov.ShallowClone {
		cov.AddNote("Repository is a shallow clone; earlier history is unavailable.")
	}
	m := scanner.NewMatcher(opt.Include, opt.Exclude, true)
	var mu sync.Mutex
	res := &HistoryResult{Head: cs[len(cs)-1], Commits: cs, Coverage: cov}

	state := map[string]*fileState{} // path -> state
	lineage := map[string]*Tracked{} // current identity key -> lineage
	removed := map[string]*Tracked{} // identity key at removal -> lineage (for reintroduction)
	var all []*Tracked

	emit := func(t domain.HistoryEventType, c Commit, key string, f domain.Finding, tr *Tracked) {
		res.Events = append(res.Events, Event{Type: t, Commit: c, Key: key, Finding: f, tracked: tr})
	}
	add := func(c Commit, f domain.Finding, initial bool) {
		key := f.IdentityKey
		if tr, ok := removed[key]; ok {
			delete(removed, key)
			tr.Active, tr.Finding, tr.LastSeen, tr.FinalKey = true, f, c, key
			lineage[key] = tr
			emit(domain.EventReintroduced, c, key, f, tr)
			return
		}
		kind := domain.EventIntroduced
		if initial && !windowStartsAtRoot {
			kind = domain.EventObserved
		}
		tr := &Tracked{OriginKey: key, FinalKey: key, Finding: f, Active: true, FirstSeen: c, FirstKind: kind, LastSeen: c}
		lineage[key] = tr
		all = append(all, tr)
		emit(kind, c, key, f, tr)
	}
	remove := func(c Commit, key string) {
		tr, ok := lineage[key]
		if !ok {
			return
		}
		delete(lineage, key)
		tr.Active = false
		removed[key] = tr
		emit(domain.EventRemoved, c, key, tr.Finding, tr)
	}
	progress := func(i int) {
		if opt.Progress != nil {
			opt.Progress("history", float64(i+1)/float64(len(cs)))
		}
	}

	// Initial snapshot (full scan of the oldest commit in the window)
	first := cs[0]
	tes, err := w.Repo.ListTree(ctx, first.SHA)
	if err != nil {
		return nil, err
	}
	var ents []scanner.Entry
	for _, te := range tes {
		ents = append(ents, EntryFromTree(te))
	}
	planned := scanner.Plan(ents, m, lim, cov)
	for _, e := range planned {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fs := w.analyzeBlob(ctx, e.Path, e.BlobID, e.Size, lim, cov, &mu)
		state[e.Path] = &fileState{blob: e.BlobID, findings: fs}
		for _, f := range fs {
			add(first, f, true)
		}
	}
	cov.CommitsScanned = 1
	progress(0)

	for i := 1; i < len(cs); i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		prev, cur := cs[i-1], cs[i]
		changes, err := w.Repo.DiffTrees(ctx, prev.SHA, cur.SHA)
		if err != nil {
			return nil, err
		}
		for _, ch := range changes {
			switch ch.Status {
			case 'D':
				if st, ok := state[ch.OldPath]; ok {
					for _, f := range st.findings {
						remove(cur, f.IdentityKey)
					}
					delete(state, ch.OldPath)
				}
			case 'R':
				old := state[ch.OldPath]
				delete(state, ch.OldPath)
				oldByFP := map[string]domain.Finding{}
				if old != nil {
					for _, f := range old.findings {
						oldByFP[f.Fingerprint] = f
					}
				}
				var fs []domain.Finding
				if okPath(ch.NewPath, m) && ch.NewMode != "120000" && ch.NewMode != "160000" {
					fs = w.analyzeBlob(ctx, ch.NewPath, ch.NewSHA, 0, lim, cov, &mu)
				}
				newByFP := map[string]bool{}
				for _, f := range fs {
					newByFP[f.Fingerprint] = true
					if of, ok := oldByFP[f.Fingerprint]; ok {
						// carry lineage across the rename
						if tr, ok := lineage[of.IdentityKey]; ok {
							delete(lineage, of.IdentityKey)
							f.RenamedFrom = ch.OldPath
							tr.Finding, tr.FinalKey, tr.LastSeen, tr.RenamedOld = f, f.IdentityKey, cur, ch.OldPath
							lineage[f.IdentityKey] = tr
							continue
						}
					}
					add(cur, f, false)
				}
				for fp, of := range oldByFP {
					if !newByFP[fp] {
						remove(cur, of.IdentityKey)
					}
				}
				state[ch.NewPath] = &fileState{blob: ch.NewSHA, findings: fs}
			default: // A, M, T, C
				p := ch.NewPath
				var fs []domain.Finding
				if okPath(p, m) && ch.NewMode != "120000" && ch.NewMode != "160000" {
					fs = w.analyzeBlob(ctx, p, ch.NewSHA, 0, lim, cov, &mu)
				}
				oldKeys := map[string]bool{}
				if st, ok := state[p]; ok {
					for _, f := range st.findings {
						oldKeys[f.IdentityKey] = true
					}
				}
				newKeys := map[string]bool{}
				for _, f := range fs {
					newKeys[f.IdentityKey] = true
					if oldKeys[f.IdentityKey] {
						if tr, ok := lineage[f.IdentityKey]; ok {
							tr.Finding, tr.LastSeen = f, cur // line may have shifted
						}
						continue
					}
					add(cur, f, false)
				}
				for k := range oldKeys {
					if !newKeys[k] {
						remove(cur, k)
					}
				}
				if len(fs) == 0 && ch.Status == 'D' {
					delete(state, p)
				} else {
					state[p] = &fileState{blob: ch.NewSHA, findings: fs}
				}
			}
		}
		// mark still-active lineages as seen at this commit
		for _, tr := range lineage {
			tr.LastSeen = cur
		}
		cov.CommitsScanned++
		progress(i)
	}
	cov.BlobCacheHits = w.hits
	// Final keys for events (rename-aware): every event points at its lineage.
	for i := range res.Events {
		res.Events[i].FinalKey = res.Events[i].Key
		if tr := res.Events[i].tracked; tr != nil {
			res.Events[i].FinalKey = tr.FinalKey
		}
	}
	res.Tracked = all
	return res, nil
}

func okPath(p string, m *scanner.Matcher) bool {
	return scanner.SafeRelPath(p) == nil && m.Match(p)
}

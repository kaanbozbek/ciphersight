// Package cli implements the ciphersight command line. Machine-readable output goes to stdout;
// logs and progress go to stderr. Exit codes: 0 success/policy pass, 1 policy fail, 2 execution error.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/kaanbozbek/ciphersight/internal/app"
	"github.com/kaanbozbek/ciphersight/internal/demo"
	"github.com/kaanbozbek/ciphersight/internal/domain"
	"github.com/kaanbozbek/ciphersight/internal/engine"
	"github.com/kaanbozbek/ciphersight/internal/policy"
	"github.com/kaanbozbek/ciphersight/internal/report"
	"github.com/kaanbozbek/ciphersight/internal/rules"
	"github.com/kaanbozbek/ciphersight/internal/server"
)

// Exit codes.
const (
	ExitOK         = 0
	ExitPolicyFail = 1
	ExitError      = 2
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

const usage = `CipherSight — cryptographic discovery & post-quantum readiness

Usage:
  ciphersight scan <path> [flags]        scan a repository (current snapshot or --history)
  ciphersight diff <path> --base REF --head REF [flags]
  ciphersight serve [flags]              start the API + web UI (loopback by default)
  ciphersight rules [list|test] [--rules-dir DIR]
  ciphersight demo init <dir>            create the synthetic demo repository
  ciphersight version

Exit codes: 0 success / policy pass, 1 policy fail, 2 execution error.
Run 'ciphersight <command> -h' for flags.
`

// Run executes the CLI and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return ExitError
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	switch args[0] {
	case "scan":
		return cmdScan(ctx, args[1:], stdout, stderr)
	case "diff":
		return cmdDiff(ctx, args[1:], stdout, stderr)
	case "serve":
		return cmdServe(ctx, args[1:], stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "demo":
		return cmdDemo(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "ciphersight %s (%s/%s)\n", app.Version, runtime.GOOS, runtime.GOARCH)
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return ExitError
}

func logger(stderr io.Writer, quiet bool) *slog.Logger {
	lvl := slog.LevelInfo
	if quiet {
		lvl = slog.LevelWarn
	}
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: lvl}))
}

// splitArgs allows flags after the positional path (ciphersight scan ./repo --format json).
func splitArgs(args []string) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isBoolFlag(a) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return
}

func isBoolFlag(a string) bool {
	switch strings.TrimLeft(a, "-") {
	case "history", "quiet", "stats", "fail-on-policy", "h", "help", "demo", "no-default-excludes", "remote-allow-private":
		return true
	}
	return false
}

func newService(rulesDir string, policyArg string, log *slog.Logger) (*app.Service, string, error) {
	svc, err := app.New()
	if err != nil {
		return nil, "", err
	}
	if rulesDir != "" {
		p, err := rules.Load(os.DirFS(rulesDir))
		if err != nil {
			return nil, "", fmt.Errorf("custom rules: %w", err)
		}
		svc.Pack = p
		svc.Engine = engine.New(p)
		log.Info("loaded custom rule pack", "dir", rulesDir, "rules", len(p.Rules), "version", p.Version)
	}
	policyID := "default"
	if policyArg != "" {
		if st, err := os.Stat(policyArg); err == nil && !st.IsDir() {
			p, err := policy.LoadFile(policyArg)
			if err != nil {
				return nil, "", err
			}
			svc.AddPolicy(p)
			policyID = p.ID
		} else if _, ok := svc.Policies[policyArg]; ok {
			policyID = policyArg
		} else {
			return nil, "", fmt.Errorf("policy %q is neither a file nor a built-in policy id", policyArg)
		}
	}
	return svc, policyID, nil
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: json | html | sarif | cbom | text")
	output := fs.String("output", "", "write output to file instead of stdout")
	history := fs.Bool("history", false, "walk first-parent git history (limited by --max-commits)")
	maxCommits := fs.Int("max-commits", 100, "maximum commits for --history")
	since := fs.String("since", "", "history: only commits after this date (git date or YYYY-MM-DD)")
	until := fs.String("until", "", "history: only commits before this date")
	ref := fs.String("ref", "", "git ref to scan (default HEAD)")
	pol := fs.String("policy", "", "policy file or built-in id; enables the policy gate (exit 1 on fail)")
	failOnPolicy := fs.Bool("fail-on-policy", false, "exit 1 when the default policy fails even without --policy")
	rulesDir := fs.String("rules-dir", "", "load a custom rule pack directory instead of the built-in one")
	maxFile := fs.Int64("max-file-bytes", 0, "skip files larger than this (default 2 MiB)")
	quiet := fs.Bool("quiet", false, "only warnings on stderr")
	stats := fs.Bool("stats", false, "print scan statistics (files, bytes, duration, peak memory) to stderr")
	var include, exclude multi
	fs.Var(&include, "include", "include glob (repeatable)")
	fs.Var(&exclude, "exclude", "exclude glob (repeatable)")
	rf := addRemoteFlags(fs)
	pos, fl := splitArgs(args)
	if err := fs.Parse(fl); err != nil {
		return ExitError
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "usage: ciphersight scan <path | https://host/org/repo> [flags]")
		return ExitError
	}
	log := logger(stderr, *quiet)
	svc, policyID, err := newService(*rulesDir, *pol, log)
	if err != nil {
		log.Error("setup failed", "err", err)
		return ExitError
	}
	local, cleanup, err := materialize(ctx, pos[0], rf, log)
	if err != nil {
		log.Error("remote import failed", "err", err)
		return ExitError
	}
	defer cleanup()
	pos[0] = local
	if *maxFile > 0 {
		svc.Limits.MaxFileBytes = *maxFile
	}
	opt := domain.ScanOptions{Ref: *ref, MaxCommits: *maxCommits, Since: *since, Until: *until, IncludePaths: include, ExcludePaths: exclude, PolicyID: policyID}
	start := time.Now()
	lastLog := time.Now()
	prog := func(phase string, f float64) {
		if time.Since(lastLog) > 2*time.Second {
			lastLog = time.Now()
			log.Info("progress", "phase", phase, "percent", int(f*100))
		}
	}
	var out *app.Outcome
	if *history {
		log.Info("history scan", "path", pos[0], "max_commits", *maxCommits)
		out, err = svc.ScanHistory(ctx, pos[0], opt, prog)
	} else {
		log.Info("scan", "path", pos[0])
		out, err = svc.ScanCurrent(ctx, pos[0], opt, prog)
	}
	if err != nil {
		log.Error("scan failed", "err", err)
		return ExitError
	}
	pr, err := svc.ApplyPolicy(out, policyID, nil, "", nil)
	if err != nil {
		log.Error("policy failed", "err", err)
		return ExitError
	}
	baseline := "none (standalone scan: lifecycle is relative to an empty baseline)"
	if *history {
		baseline = "history window start"
	}
	rep := report.Build(report.Input{Version: app.Version, RulepackVer: svc.Pack.Version, Repo: repoInfo(out.Target), Mode: out.Mode, Options: out.Options,
		Started: out.StartedAt, Finished: out.FinishedAt, Baseline: baseline, Findings: out.Findings, Historical: out.Historical, Events: out.Events,
		Coverage: out.Coverage, Policy: pr, Now: time.Now()})
	w, closeFn, err := openOut(*output, stdout)
	if err != nil {
		log.Error("output", "err", err)
		return ExitError
	}
	defer closeFn()
	switch *format {
	case "json":
		err = report.WriteJSON(w, rep)
	case "html":
		err = report.WriteHTML(w, rep)
	case "sarif":
		err = report.WriteSARIF(w, rep, svc.Pack)
	case "cbom":
		err = report.WriteCBOM(w, rep)
	case "text":
		writeText(w, rep)
	default:
		log.Error("unknown format", "format", *format)
		return ExitError
	}
	if err != nil {
		log.Error("write output", "err", err)
		return ExitError
	}
	if *stats {
		printStats(stderr, rep, time.Since(start))
	}
	log.Info("done", "active", rep.Summary.Active, "policy", pr.Outcome, "duration", time.Since(start).Round(time.Millisecond))
	if (*pol != "" || *failOnPolicy) && pr.Outcome == "fail" {
		return ExitPolicyFail
	}
	return ExitOK
}

func repoInfo(t app.Target) report.RepoInfo {
	return report.RepoInfo{Name: t.Name, Path: t.Path, Origin: t.Origin, IsGit: t.IsGit, Ref: t.Ref, Branch: t.Branch, Commit: t.Commit, Snapshot: t.Snapshot, Shallow: t.Shallow}
}

func openOut(p string, stdout io.Writer) (io.Writer, func(), error) {
	if p == "" || p == "-" {
		return stdout, func() {}, nil
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

func printStats(w io.Writer, r *report.Report, d time.Duration) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "stats: files_scanned=%d files_seen=%d bytes=%d commits=%d duration_ms=%d peak_rss_kb=%d heap_sys_kb=%d findings=%d unsupported=%d blob_cache_hits=%d\n",
		r.Coverage.FilesScanned, r.Coverage.FilesSeen, r.Coverage.BytesScanned, r.Coverage.CommitsScanned, d.Milliseconds(), peakRSSKB(), ms.HeapSys/1024,
		len(r.Findings)+len(r.Historical), r.Coverage.UnsupportedTotal, r.Coverage.BlobCacheHits)
}

func writeText(w io.Writer, r *report.Report) {
	s := r.Summary
	fmt.Fprintf(w, "CipherSight %s — %s (%s", r.Tool.Version, r.Repository.Name, r.Scan.Mode)
	if r.Repository.Commit != "" {
		fmt.Fprintf(w, " @ %.12s", r.Repository.Commit)
	}
	fmt.Fprintf(w, ")\n\nActive findings: %d  high/critical: %d  unknown severity: %d  suppressed: %d\n", s.Active, s.HighCritical, s.UnknownSeverity, s.Suppressed)
	fmt.Fprintf(w, "PQC exposure: %d vulnerable / %d assessed (%d unknown, %d resistant candidates)\n", s.PQCExposure.Vulnerable, s.PQCExposure.Denominator, s.PQCExposure.Unknown, s.PQCExposure.ResistantCandidate)
	fmt.Fprintf(w, "Coverage: %d/%d files scanned, %d unsupported", r.Coverage.FilesScanned, r.Coverage.FilesSeen, r.Coverage.UnsupportedTotal)
	if r.Scan.Mode == domain.ModeHistory {
		fmt.Fprintf(w, ", %d/%d commits (complete=%v, first-parent)", r.Coverage.CommitsScanned, r.Coverage.CommitsInRange, r.Coverage.HistoryComplete)
	}
	fmt.Fprintln(w)
	if r.Policy != nil {
		fmt.Fprintf(w, "Policy %s v%d: %s (%d violations)\n", r.Policy.PolicyID, r.Policy.PolicyVersion, strings.ToUpper(r.Policy.Outcome), r.Policy.Violations)
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tPQC\tCONF\tALGORITHM\tLOCATION\tRULE")
	fs := append([]domain.Finding{}, r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool {
		return domain.SeverityRank(fs[i].Severity) > domain.SeverityRank(fs[j].Severity)
	})
	for _, f := range fs {
		alg := f.Algorithm
		if f.KeyBitsKnown {
			alg += fmt.Sprintf("-%d", f.KeyBits)
		}
		if f.Parameter != "" {
			alg += " (" + f.Parameter + ")"
		}
		if len(alg) > 48 {
			alg = alg[:47] + "…"
		}
		sev := string(f.Severity)
		if f.Suppressed {
			sev += "*"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s:%d\t%s\n", sev, f.PQCStatus, f.Confidence, alg, f.Location.Path, f.Location.Line, f.RuleID)
	}
	tw.Flush()
	if len(r.History) > 0 {
		fmt.Fprintf(w, "\nHistory events: %d (resolved in window: %d)\n", len(r.History), len(r.Historical))
		counts := map[domain.HistoryEventType]int{}
		for _, e := range r.History {
			counts[e.Type]++
		}
		fmt.Fprintf(w, "  introduced=%d observed=%d removed=%d reintroduced=%d\n", counts[domain.EventIntroduced], counts[domain.EventObserved], counts[domain.EventRemoved], counts[domain.EventReintroduced])
	}
	for _, n := range r.Coverage.Notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
}

func cmdDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "base ref (e.g. main)")
	head := fs.String("head", "HEAD", "head ref")
	pol := fs.String("policy", "", "policy file or built-in id (default: default)")
	format := fs.String("format", "text", "json | text | sarif")
	output := fs.String("output", "", "output file")
	quiet := fs.Bool("quiet", false, "only warnings on stderr")
	var include, exclude multi
	fs.Var(&include, "include", "include glob (repeatable)")
	fs.Var(&exclude, "exclude", "exclude glob (repeatable)")
	rf := addRemoteFlags(fs)
	pos, fl := splitArgs(args)
	if err := fs.Parse(fl); err != nil {
		return ExitError
	}
	if len(pos) != 1 || *base == "" {
		fmt.Fprintln(stderr, "usage: ciphersight diff <path | https://host/org/repo> --base REF [--head REF]")
		return ExitError
	}
	log := logger(stderr, *quiet)
	svc, policyID, err := newService("", *pol, log)
	if err != nil {
		log.Error("setup failed", "err", err)
		return ExitError
	}
	local, cleanup, err := materialize(ctx, pos[0], rf, log)
	if err != nil {
		log.Error("remote import failed", "err", err)
		return ExitError
	}
	defer cleanup()
	pos[0] = local
	d, err := svc.Diff(ctx, pos[0], *base, *head, domain.ScanOptions{IncludePaths: include, ExcludePaths: exclude}, policyID)
	if err != nil {
		log.Error("diff failed", "err", err)
		return ExitError
	}
	w, closeFn, err := openOut(*output, stdout)
	if err != nil {
		log.Error("output", "err", err)
		return ExitError
	}
	defer closeFn()
	switch *format {
	case "json":
		err = report.WriteDiffJSON(w, d)
	case "sarif":
		rep := report.Build(report.Input{Version: app.Version, RulepackVer: svc.Pack.Version, Repo: repoInfo(d.Target), Mode: domain.ModeCurrent,
			Findings: d.New, Coverage: d.Coverage, Policy: d.Policy, Now: time.Now(), Started: time.Now(), Finished: time.Now(), Baseline: "base " + d.Base})
		err = report.WriteSARIF(w, rep, svc.Pack)
	default:
		fmt.Fprintf(w, "CipherSight diff %s (%.12s) → %s (%.12s)\n", d.Base, d.BaseCommit, d.Head, d.HeadCommit)
		fmt.Fprintf(w, "new: %d  removed: %d  unchanged: %d  renamed paths: %d\n", len(d.New), len(d.Removed), d.Unchanged, len(d.Renamed))
		fmt.Fprintf(w, "policy %s: %s (%d regressions, gate scope: new findings only)\n", d.Policy.PolicyID, strings.ToUpper(d.Policy.Outcome), len(d.Regressions))
		for _, f := range d.Regressions {
			fmt.Fprintf(w, "  REGRESSION %s %s %s:%d — %s\n", f.Severity, f.Algorithm, f.Location.Path, f.Location.Line, f.Violations[0].Message)
		}
		for _, f := range d.New {
			fmt.Fprintf(w, "  + %s %s %s:%d (%s)\n", f.Severity, f.Algorithm, f.Location.Path, f.Location.Line, f.RuleID)
		}
		for _, f := range d.Removed {
			fmt.Fprintf(w, "  - %s %s %s:%d (%s)\n", f.Severity, f.Algorithm, f.Location.Path, f.Location.Line, f.RuleID)
		}
	}
	if err != nil {
		log.Error("write output", "err", err)
		return ExitError
	}
	if d.Policy.Outcome == "fail" {
		return ExitPolicyFail
	}
	return ExitOK
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("rules-dir", "", "custom rule pack directory")
	pos, fl := splitArgs(args)
	if err := fs.Parse(fl); err != nil {
		return ExitError
	}
	var pack *rules.Pack
	var err error
	if *dir != "" {
		pack, err = rules.Load(os.DirFS(*dir))
	} else {
		var svc *app.Service
		svc, err = app.New()
		if svc != nil {
			pack = svc.Pack
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "rule pack invalid:", err)
		return ExitError
	}
	sub := "list"
	if len(pos) > 0 {
		sub = pos[0]
	}
	switch sub {
	case "list":
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintf(tw, "ID\tCATEGORY\tLANGUAGES\tMATCHER\tCONFIDENCE\tTITLE\n")
		for _, r := range pack.Rules {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Category, strings.Join(r.Languages, ","), r.Matcher.Type, r.Confidence, r.Title)
		}
		tw.Flush()
		fmt.Fprintf(stdout, "\n%d rules, rule pack %s\n", len(pack.Rules), pack.Version)
		return ExitOK
	case "test":
		failed := engine.SelfTest(pack, func(msg string) { fmt.Fprintln(stdout, msg) })
		if failed > 0 {
			fmt.Fprintf(stdout, "%d rule test(s) failed\n", failed)
			return ExitPolicyFail
		}
		fmt.Fprintf(stdout, "all %d rules passed their positive/negative tests\n", len(pack.Rules))
		return ExitOK
	}
	fmt.Fprintln(stderr, "usage: ciphersight rules [list|test] [--rules-dir DIR]")
	return ExitError
}

func cmdDemo(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "init" {
		fmt.Fprintln(stderr, "usage: ciphersight demo init <dir>")
		return ExitError
	}
	if err := demo.Create(args[1]); err != nil {
		fmt.Fprintln(stderr, "demo:", err)
		return ExitError
	}
	fmt.Fprintf(stdout, "synthetic demo repository created at %s\n", args[1])
	return ExitOK
}

func cmdServe(ctx context.Context, args []string, stderr io.Writer) int {
	cfg, err := server.ParseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		fmt.Fprintln(stderr, "serve:", err)
		return ExitError
	}
	if err := server.Run(ctx, cfg, logger(stderr, false)); err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return ExitError
	}
	return ExitOK
}

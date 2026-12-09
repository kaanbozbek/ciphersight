package report

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"

	"github.com/kaanbozbek/ciphersight/internal/domain"
)

type bar struct {
	Label string
	Count int
	Pct   float64
	Class string
}

type htmlView struct {
	*Report
	SevBars   []bar
	PQCBars   []bar
	ConfBars  []bar
	Skipped   []bar
	Langs     []bar
	Narrative []string
	MaxShown  int
	Truncated bool
	Shown     []domain.Finding
}

func bars(m map[string]int, order []string, cls func(string) string) []bar {
	total := 0
	for _, v := range m {
		total += v
	}
	keys := order
	if keys == nil {
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] })
	}
	var out []bar
	for _, k := range keys {
		v := m[k]
		p := 0.0
		if total > 0 {
			p = float64(v) * 100 / float64(total)
		}
		c := ""
		if cls != nil {
			c = cls(k)
		}
		out = append(out, bar{Label: k, Count: v, Pct: p, Class: c})
	}
	return out
}

var funcs = template.FuncMap{
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
	"join": strings.Join,
	"date": func(t interface{ Format(string) string }) string { return t.Format("2006-01-02 15:04 UTC") },
	"pct":  func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"inc":  func(i int) int { return i + 1 },
}

// WriteHTML renders a self-contained HTML report (no external assets, no scripts). All untrusted
// content is escaped by html/template.
func WriteHTML(w io.Writer, r *Report) error {
	v := htmlView{Report: r, MaxShown: 2000}
	sevCls := func(k string) string { return "sev-" + k }
	v.SevBars = bars(r.Summary.BySeverity, []string{"critical", "high", "medium", "low", "info", "unknown"}, sevCls)
	v.PQCBars = bars(r.Summary.ByPQC, []string{"vulnerable", "resistant_candidate", "unknown", "not_applicable"}, func(k string) string { return "pqc-" + k })
	v.ConfBars = bars(r.Summary.ByConfidence, []string{"high", "medium", "low"}, nil)
	if r.Coverage != nil {
		v.Skipped = bars(r.Coverage.FilesSkipped, nil, nil)
		v.Langs = bars(r.Coverage.ByLanguage, nil, nil)
	}
	s := r.Summary
	v.Narrative = append(v.Narrative,
		fmt.Sprintf("%d active cryptographic findings were identified (%d suppressed by policy exceptions).", s.Active, s.Suppressed),
		fmt.Sprintf("%d are high or critical classical-security issues that should be remediated irrespective of post-quantum plans.", s.HighCritical),
		fmt.Sprintf("%d of %d PQC-assessable items are quantum-vulnerable; %d have unknown PQC status. This is an exposure count, not a risk score.", s.PQCExposure.Vulnerable, s.PQCExposure.Denominator, s.PQCExposure.Unknown),
	)
	if s.UnknownSeverity > 0 {
		v.Narrative = append(v.Narrative, fmt.Sprintf("%d findings have unknown classical severity (dynamic parameters or missing integrity context) and need manual review.", s.UnknownSeverity))
	}
	if r.Policy != nil {
		v.Narrative = append(v.Narrative, fmt.Sprintf("Policy %q (v%d): %s — %d findings violate it (gate scope: %s).", r.Policy.PolicyID, r.Policy.PolicyVersion, strings.ToUpper(r.Policy.Outcome), r.Policy.Violations, r.Policy.GateScope))
	}
	v.Shown = r.Findings
	if len(v.Shown) > v.MaxShown {
		v.Shown, v.Truncated = v.Shown[:v.MaxShown], true
	}
	t, err := template.New("r").Funcs(funcs).Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return t.Execute(w, v)
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>CipherSight report — {{.Repository.Name}}</title>
<style>
:root{--bg:#f7f8fa;--fg:#1b2230;--muted:#5b6475;--card:#fff;--line:#e3e6ec;--accent:#2f6feb;--crit:#b42318;--high:#d92d20;--med:#b54708;--low:#8a6d00;--info:#667085;--unk:#7a5af8;--ok:#067647}
@media (prefers-color-scheme:dark){:root{--bg:#0e131b;--fg:#e6e9ef;--muted:#9aa4b5;--card:#151c27;--line:#263042;--accent:#6ea0ff;--info:#98a2b3}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:24px 32px;border-bottom:1px solid var(--line);background:var(--card)}h1{margin:0 0 4px;font-size:22px}h2{font-size:17px;margin:28px 0 10px}
main{max-width:1200px;margin:0 auto;padding:8px 32px 48px}.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px}.kpi{font-size:26px;font-weight:600}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid currentColor}
.sev-critical{color:var(--crit)}.sev-high{color:var(--high)}.sev-medium{color:var(--med)}.sev-low{color:var(--low)}.sev-info{color:var(--info)}.sev-unknown{color:var(--unk)}
.pqc-vulnerable{color:var(--high)}.pqc-resistant_candidate{color:var(--ok)}.pqc-unknown{color:var(--unk)}.pqc-not_applicable{color:var(--info)}
.bar{display:flex;align-items:center;gap:8px;margin:4px 0}.bar .l{width:170px}.bar .t{flex:1;background:var(--line);height:10px;border-radius:5px;overflow:hidden}.bar .f{height:10px;background:currentColor}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:6px 0;padding:8px 12px}summary{cursor:pointer}
.note{border-left:3px solid var(--accent);padding:6px 12px;background:var(--card);margin:6px 0}.warn{border-left-color:var(--med)}
ul{margin:4px 0 4px 18px;padding:0}@media print{details{break-inside:avoid}header{border:0}}
</style>
</head>
<body>
<header>
<h1>CipherSight — Cryptographic Discovery &amp; PQC Readiness Report</h1>
<div class="muted">{{.Repository.Name}} · {{if .Repository.IsGit}}{{.Repository.Ref}} @ <span class="mono">{{short .Repository.Commit}}</span>{{else}}directory snapshot{{end}} · mode: {{.Scan.Mode}} · generated {{date .GeneratedAt}} · CipherSight {{.Tool.Version}} · rule pack {{.Tool.RulepackVersion}}</div>
</header>
<main>
<h2 id="summary">Executive summary</h2>
<div class="grid">
<div class="card"><div class="muted">Active findings</div><div class="kpi">{{.Summary.Active}}</div></div>
<div class="card"><div class="muted">High / critical (classical)</div><div class="kpi sev-high">{{.Summary.HighCritical}}</div></div>
<div class="card"><div class="muted">PQC-vulnerable items</div><div class="kpi">{{.Summary.PQCExposure.Vulnerable}} <span class="muted" style="font-size:14px">of {{.Summary.PQCExposure.Denominator}} assessed · {{.Summary.PQCExposure.Unknown}} unknown</span></div></div>
<div class="card"><div class="muted">Unknown severity</div><div class="kpi sev-unknown">{{.Summary.UnknownSeverity}}</div></div>
<div class="card"><div class="muted">Policy</div><div class="kpi">{{if .Policy}}{{if eq .Policy.Outcome "pass"}}<span style="color:var(--ok)">PASS</span>{{else}}<span class="sev-high">FAIL</span>{{end}}{{else}}—{{end}}</div>{{if .Policy}}<div class="muted">{{.Policy.PolicyID}} v{{.Policy.PolicyVersion}} · {{.Policy.Violations}} violations</div>{{end}}</div>
</div>
<ul>{{range .Narrative}}<li>{{.}}</li>{{end}}</ul>

<h2 id="scope">Scan scope &amp; coverage</h2>
<div class="grid">
<div class="card"><div class="muted">Files scanned / seen</div><div class="kpi">{{.Coverage.FilesScanned}} / {{.Coverage.FilesSeen}}</div><div class="muted">{{.Coverage.BytesScanned}} bytes</div></div>
<div class="card"><div class="muted">Snapshot</div><div>{{.Repository.Snapshot}}{{if .Repository.Branch}} · branch {{.Repository.Branch}}{{end}}</div>{{if .Repository.Origin}}<div class="mono muted">{{.Repository.Origin}}</div>{{end}}</div>
{{if eq (printf "%s" .Scan.Mode) "history"}}<div class="card"><div class="muted">History window</div><div class="kpi">{{.Coverage.CommitsScanned}} / {{.Coverage.CommitsInRange}}</div><div class="muted">commits scanned / in range · {{if .Coverage.HistoryComplete}}complete{{else}}<b>partial</b>{{end}} · first-parent only{{if .Coverage.ShallowClone}} · shallow clone{{end}}</div></div>{{end}}
<div class="card"><div class="muted">Unsupported items</div><div class="kpi">{{.Coverage.UnsupportedTotal}}</div>{{if .Coverage.Truncated}}<div class="sev-medium">Truncated by limits</div>{{end}}</div>
</div>
{{range .Coverage.Notes}}<div class="note warn">{{.}}</div>{{end}}
<div class="grid" style="margin-top:12px">
<div class="card"><b>Files by language</b>{{range .Langs}}<div class="bar"><span class="l">{{.Label}}</span><span class="t"><span class="f" style="display:block;width:{{pct .Pct}}%"></span></span><span>{{.Count}}</span></div>{{else}}<div class="muted">none</div>{{end}}</div>
<div class="card"><b>Skipped files</b>{{range .Skipped}}<div class="bar"><span class="l">{{.Label}}</span><span class="t"><span class="f" style="display:block;width:{{pct .Pct}}%"></span></span><span>{{.Count}}</span></div>{{else}}<div class="muted">none</div>{{end}}</div>
</div>
{{if .Coverage.Unsupported}}<details><summary>Unsupported / not analysed ({{.Coverage.UnsupportedTotal}})</summary><table><tr><th>Path</th><th>Reason</th></tr>{{range .Coverage.Unsupported}}<tr><td class="mono">{{.Path}}</td><td>{{.Reason}}</td></tr>{{end}}</table></details>{{end}}

<h2 id="risk">Risk distribution</h2>
<div class="grid">
<div class="card" role="img" aria-label="Classical severity distribution"><b>Classical severity</b>{{range .SevBars}}<div class="bar {{.Class}}"><span class="l">{{.Label}}</span><span class="t"><span class="f" style="display:block;width:{{pct .Pct}}%"></span></span><span>{{.Count}}</span></div>{{end}}</div>
<div class="card" role="img" aria-label="PQC status distribution"><b>PQC status</b>{{range .PQCBars}}<div class="bar {{.Class}}"><span class="l">{{.Label}}</span><span class="t"><span class="f" style="display:block;width:{{pct .Pct}}%"></span></span><span>{{.Count}}</span></div>{{end}}</div>
<div class="card" role="img" aria-label="Detection confidence distribution"><b>Detection confidence</b>{{range .ConfBars}}<div class="bar"><span class="l">{{.Label}}</span><span class="t"><span class="f" style="display:block;width:{{pct .Pct}}%;color:var(--accent)"></span></span><span>{{.Count}}</span></div>{{end}}</div>
</div>

<h2 id="pqc">Post-quantum exposure</h2>
<table><tr><th>Assessed (denominator)</th><th>Vulnerable</th><th>Resistant candidate</th><th>Unknown</th></tr>
<tr><td>{{.Summary.PQCExposure.Denominator}}</td><td class="pqc-vulnerable">{{.Summary.PQCExposure.Vulnerable}}</td><td class="pqc-resistant_candidate">{{.Summary.PQCExposure.ResistantCandidate}}</td><td class="pqc-unknown">{{.Summary.PQCExposure.Unknown}}</td></tr></table>
<p class="muted">Counts only. "Resistant candidate" applies to the specific primitive, never to the whole application. Items whose PQC status is not applicable (e.g. hashes broken classically) are excluded from the denominator.</p>

<h2 id="inventory">Cryptographic inventory</h2>
<p class="muted">An inventory entry is not, by itself, a risk.</p>
<table><tr><th>Algorithm</th><th>Primitive</th><th>Operation</th><th>Key size</th><th>Parameter</th><th>Count</th><th>Files</th><th>PQC</th><th>Worst severity</th></tr>
{{range .Inventory}}<tr><td>{{.Algorithm}}</td><td>{{.Primitive}}</td><td>{{.Operation}}</td><td>{{if .KeyBitsKnown}}{{.KeyBits}}{{else}}<span class="sev-unknown">unknown</span>{{end}}</td><td>{{.Parameter}}</td><td>{{.Count}}</td><td>{{.Files}}</td><td class="pqc-{{.PQCStatus}}">{{.PQCStatus}}</td><td class="sev-{{.WorstSev}}">{{.WorstSev}}</td></tr>{{else}}<tr><td colspan="9" class="muted">No cryptographic assets found.</td></tr>{{end}}
</table>

<h2 id="backlog">Migration backlog</h2>
<p class="muted">Classical remediation and PQC migration are separate tracks. No migration date is implied before vendor/HSM/library/protocol support and interoperability are verified. Impact is unknown unless provided by the system owner.</p>
{{range .Backlog}}<details><summary><span class="badge">{{.Track}}</span> <b>{{.Algorithm}}</b> · {{.Operation}} · {{.Count}} finding(s) · <span class="sev-{{.WorstSeverity}}">{{.WorstSeverity}}</span> — {{.Summary}}</summary>
{{if .Approach}}<b>Approach</b><ul>{{range .Approach}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Prerequisites}}<b>Prerequisites</b><ul>{{range .Prerequisites}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Tests}}<b>Validation tests</b><ul>{{range .Tests}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Caveats}}<b>Caveats</b><ul>{{range .Caveats}}<li>{{.}}</li>{{end}}</ul>{{end}}
<div class="muted">Impact: {{.Impact}}</div><div class="mono muted">{{join .SampleLocation ", "}}</div></details>{{else}}<p class="muted">No backlog items.</p>{{end}}

<h2 id="history">History</h2>
{{if .History}}<table><tr><th>Event</th><th>Commit</th><th>Date</th><th>Algorithm</th><th>Rule</th><th>Location</th></tr>
{{range .History}}<tr><td><span class="badge">{{.Type}}</span></td><td class="mono">{{short .Commit}}</td><td>{{date .CommitTime}}</td><td>{{.Algorithm}}</td><td class="mono">{{.RuleID}}</td><td class="mono">{{.Path}}:{{.Line}}</td></tr>{{end}}</table>
<p class="muted">"observed" means first observed inside a limited window, not the date of first use. {{len .Historical}} finding(s) were resolved within the window.</p>
{{else}}<p class="muted">No history scan in this report (current snapshot only).</p>{{end}}

<h2 id="findings">Findings ({{len .Findings}})</h2>
{{if .Truncated}}<div class="note warn">Only the first {{.MaxShown}} findings are shown in HTML; use the JSON export for the full list.</div>{{end}}
{{range .Shown}}<details><summary><span class="badge sev-{{.Severity}}">{{.Severity}}</span> <span class="badge pqc-{{.PQCStatus}}">PQC: {{.PQCStatus}}</span> <b>{{.Algorithm}}</b>{{if .KeyBitsKnown}} {{.KeyBits}}{{end}}{{if .Parameter}} ({{.Parameter}}){{end}} — {{.RuleTitle}} · <span class="mono">{{.Location.Path}}:{{.Location.Line}}</span>{{if .Suppressed}} · <i>suppressed</i>{{end}}</summary>
<table>
<tr><th>Rule</th><td class="mono">{{.RuleID}}</td><th>Confidence</th><td>{{.Confidence}} ({{.DetectionMethod}})</td></tr>
<tr><th>Operation</th><td>{{.Operation}}</td><th>Scope / usage</th><td>{{.Scope}} / {{.Usage}}</td></tr>
<tr><th>Lifecycle</th><td>{{.Lifecycle}}</td><th>Fingerprint</th><td class="mono">{{.Fingerprint}}</td></tr>
<tr><th>Evidence (redacted)</th><td colspan="3"><code>{{.EvidenceRedacted}}</code></td></tr>
</table>
<b>Rationale</b><ul>{{range .Rationale}}<li>{{.}}</li>{{end}}</ul>
{{with .Recommendation}}<b>Recommendation ({{.Track}})</b>: {{.Summary}}{{if .Approach}}<ul>{{range .Approach}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}
{{if .Violations}}<b>Policy violations</b><ul>{{range .Violations}}<li>{{.Constraint}}: {{.Message}}</li>{{end}}</ul>{{end}}
{{if .SuppressedReason}}<div class="note">{{.SuppressedReason}}</div>{{end}}
{{if .References}}<b>References</b><ul>{{range .References}}<li><a href="{{.URL}}" rel="noopener noreferrer">{{.Title}}</a> ({{.Status}})</li>{{end}}</ul>{{end}}
</details>{{else}}<p class="muted">No findings.</p>{{end}}

<h2 id="methodology">Methodology &amp; limitations</h2>
<ul>{{range .Methodology}}<li>{{.}}</li>{{end}}</ul>
<ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul>
<p class="muted">Report schema {{.Schema}}. Generated offline; this file loads no external resources.</p>
</main>
</body>
</html>
`

import { useState, type ReactNode } from "react";
import { Activity, ArrowRight, Code2, Command, FileCheck2, GitCommitHorizontal, HardDrive, RefreshCw, ShieldAlert, ShieldCheck, TriangleAlert, Zap, type LucideIcon } from "lucide-react";
import { NewScanDialog } from "../components/NewScanDialog";
import { Link } from "react-router-dom";
import { qs } from "../api/client";
import type { Finding, Page, Repository, Scan, SummaryResponse } from "../api/types";
import { TrendChart } from "../components/charts";
import { Empty, ErrorState, Modal, Notice, SeverityBadge, Skeleton } from "../components/ui";
import { useApp, useLinkTo } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { fmtDuration, relTime, shortSha } from "../lib/format";

function MetricCard({ label, value, helper, icon: Icon, tone, to }: {
  label: string; value: string | number; helper: string; icon: LucideIcon; tone: string; to: string;
}) {
  return <Link className={`metric-card tone-${tone}`} to={to} aria-label={`${label}: ${value}. ${helper}`}>
    <div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={18} /></span></div>
    <div className="metric-value">{value}</div><div className="metric-helper">{helper}</div>
  </Link>;
}

function SectionCard({ title, subtitle, action, children }: { title: string; subtitle: string; action?: ReactNode; children: ReactNode }) {
  return <section className="section-card"><div className="section-heading"><div><h2>{title}</h2><p>{subtitle}</p></div>{action}</div>{children}</section>;
}

function CoverageRow({ repo, top }: { repo: Repository; top?: SummaryResponse["top_repositories"][number] }) {
  const link = useLinkTo();
  const { data: scan } = useApi<Scan>(repo.last_scan_id ? `/api/v1/scans/${repo.last_scan_id}` : null);
  const cov = scan?.coverage;
  const pct = cov && cov.files_seen ? Math.round((cov.files_scanned / cov.files_seen) * 100) : undefined;
  const lang = cov ? Object.entries(cov.files_by_language).filter(([k]) => k !== "docs").sort((x, y) => y[1] - x[1])[0]?.[0] : undefined;
  const pill = !repo.last_scan_at ? ["Not scanned", "pill-muted"] : top?.high_critical ? [`${top.high_critical} high`, "pill-danger"] : top?.active ? [`${top.active} active`, "pill-warning"] : ["Clean", "pill-success"];
  const detail = [lang && lang[0].toUpperCase() + lang.slice(1), cov && `${cov.files_scanned} of ${cov.files_seen} files`, repo.last_scan_at ? relTime(repo.last_scan_at) : "never scanned"];
  return <Link className="coverage-row" to={link("/findings", { repo: repo.id })}>
    <span className="repo-symbol"><Code2 size={15} /></span>
    <span className="row-main"><strong>{repo.name}</strong><span>{detail.filter(Boolean).join(" · ")}</span></span>
    <span className="coverage-progress" title="Files analysed in the latest scan"><span className="progress-track"><span className={"progress-fill" + (pct === undefined ? " muted" : "")} style={{ width: `${pct ?? 0}%` }} /></span><span>{pct === undefined ? "—" : `${pct}%`}</span></span>
    <span className={`status-pill ${pill[1]}`}>{pill[0]}</span>
  </Link>;
}

export default function Overview() {
  const { repoId, repo, repos, reposLoading, reposError, reloadRepos, running } = useApp();
  const link = useLinkTo();
  const [actions, setActions] = useState(false);
  const [chooseRepo, setChooseRepo] = useState(false);
  const [scanRepo, setScanRepo] = useState<Repository>();
  const poll = running.length ? 2500 : 10000;
  const { data, error, loading, reload } = useApi<SummaryResponse>(`/api/v1/summary${qs({ repo_id: repoId })}`, { poll });
  const queue = useApi<Page<Finding>>(`/api/v1/findings${qs({ repo_id: repoId, status: "active", sort: "severity", order: "desc", limit: 3 })}`, { poll });
  const startScan = () => {
    if (repo || repos.length === 1) setScanRepo(repo ?? repos[0]);
    else setChooseRepo(true);
  };
  if (reposError) return <ErrorState error={reposError} onRetry={reloadRepos} />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (reposLoading || loading || !data) return <Skeleton rows={8} />;
  const s = data.summary;
  const pe = s.pqc_exposure;
  const totalRepos = repoId ? Number(Boolean(repo)) : data.repositories_total;

  return (
    <div className="space-y-5">
      <div className="page-header"><div><div className="eyebrow">Security posture</div>
        <h1>Overview</h1><p>Cryptographic findings and migration priorities for {repo?.name ?? "your workspace"}.</p></div>
        <div className="page-actions"><button className="btn" onClick={() => setActions(true)}><Command size={16} />Quick actions</button>
          {repos.length ? <button className="btn btn-primary" onClick={startScan}><RefreshCw size={16} />Run scan</button>
            : <Link className="btn btn-primary" to="/repositories">Add a repository</Link>}</div>
      </div>
      <Modal title="Quick actions" open={actions} onOpenChange={setActions}>
        <div className="grid gap-2">{[["/repositories", "Manage repositories"], ["/findings", "Review findings"], ["/migration", "Open migration planner"], ["/reports", "Export a report"]].map(([path, label]) =>
          <Link key={path} to={link(path)} className="btn justify-between">{label}<ArrowRight size={16} /></Link>)}</div>
      </Modal>
      <Modal title="Choose a repository to scan" open={chooseRepo} onOpenChange={setChooseRepo}>
        <div className="grid gap-2">{repos.map(r => <button key={r.id} className="btn justify-start" onClick={() => { setChooseRepo(false); setScanRepo(r); }}><HardDrive size={16} />{r.name}</button>)}</div>
      </Modal>
      {scanRepo && <NewScanDialog key={scanRepo.id} repo={scanRepo} open onOpenChange={open => { if (!open) { setScanRepo(undefined); reload(); queue.reload(); } }} />}
      <div className="posture-banner"><span className="posture-icon"><ShieldCheck size={22} /></span>
        <div className="posture-copy"><strong>{s.active ? "Action required" : data.repositories_scanned ? "No active findings" : "Awaiting first scan"}</strong>
          <span>{s.active ? `${s.active} active findings · ${s.high_critical_classical} critical or high · ${pe.vulnerable} PQC vulnerable.`
            : data.repositories_scanned ? "See the latest scan for coverage details." : "Scan a repository to build your cryptographic inventory."}</span></div>
        <Link className="text-button" to={link(s.active ? "/findings" : "/repositories")}>{s.active ? "Review findings" : "Repositories"} <ArrowRight size={16} /></Link>
      </div>
      {running.length > 0 && <Notice>{running.length} scan(s) in progress — figures refresh automatically.</Notice>}
      <div className="metric-grid">
        <MetricCard label="Repositories scanned" value={`${data.repositories_scanned} / ${totalRepos}`} helper={`${Math.max(0, totalRepos - data.repositories_scanned)} awaiting scan`} icon={HardDrive} tone="accent" to={link("/repositories")} />
        <MetricCard label="Active findings" value={s.active} helper={`${s.suppressed} suppressed · ${s.historical_resolved} resolved`} icon={ShieldAlert} tone="danger" to={link("/findings")} />
        <MetricCard label="Critical & high" value={s.high_critical_classical} helper="Classical severity" icon={TriangleAlert} tone="warning" to={link("/findings", { severity: "high,critical" })} />
        <MetricCard label="PQC migration items" value={pe.vulnerable} helper={`${pe.resistant_candidate} resistant candidates · ${pe.unknown} unknown`} icon={Zap} tone="accent" to={link("/findings", { pqc_status: "vulnerable" })} />
      </div>
      <div className="overview-grid">
        <SectionCard title="Priority queue" subtitle="Active findings ranked by severity" action={<Link className="text-button" to={link("/findings")}>View all <ArrowRight size={14} /></Link>}>
          {queue.error ? <ErrorState error={queue.error} onRetry={queue.reload} /> : queue.loading ? <Skeleton rows={3} /> : queue.data?.items.length ?
            <ol className="priority-list">{queue.data.items.map((f, i) => <li key={f.id}><Link className="priority-row" to={link("/findings", { focus: f.id })}>
              <span className="rank">{String(i + 1).padStart(2, "0")}</span><span className="row-main"><strong>{f.rule_title}</strong>
              <span>{repos.find(r => r.id === f.repo_id)?.name} · {f.location.path}:{f.location.line}</span></span><SeverityBadge s={f.severity} /></Link></li>)}</ol> :
            <Empty title="No active findings" />}
        </SectionCard>
        <SectionCard title="Posture trend" subtitle="Active and resolved findings per completed scan">
          <div className="p-4">{data.trend.length ? <TrendChart points={data.trend} /> : <Empty title="No completed scans yet" />}</div>
        </SectionCard>
      </div>
      <div className="overview-grid">
        <SectionCard title="Coverage by repository" subtitle="Files analysed in the latest completed scan">
          {repos.length ? <div className="coverage-list">{(repoId ? repos.filter(r => r.id === repoId) : repos).map(r =>
            <CoverageRow key={r.id} repo={r} top={data.top_repositories.find(t => t.repo_id === r.id)} />)}</div>
            : <Empty title="No repositories yet" action={<Link className="btn" to={link("/repositories")}>Add a repository</Link>} />}
        </SectionCard>
        <SectionCard title="Recent activity" subtitle="The latest scans in your workspace" action={<Link className="text-button" to={link("/repositories")}>All scans <ArrowRight size={14} /></Link>}>
          {data.recent_scans.length ? <div className="activity-list">{data.recent_scans.slice(0, 5).map(sc => {
            const Icon = sc.status === "failed" ? TriangleAlert : sc.mode === "history" ? GitCommitHorizontal : sc.policy_result === "fail" ? FileCheck2 : Activity;
            const what = sc.status === "completed" ? `${sc.counts.active} active · ${sc.counts.new} new${sc.policy_result === "fail" ? " · policy failed" : ""}` : sc.status === "failed" ? (sc.error ?? "failed") : sc.phase || sc.status;
            return <div key={sc.id} className="activity-row">
              <span className="activity-icon"><Icon size={15} /></span>
              <span className="row-main"><strong>{sc.mode === "history" ? "History scan" : "Scan"} {sc.status}</strong><span>{sc.repo_name} · <span className="mono">{shortSha(sc.commit_sha)}</span> · {what} · {fmtDuration(sc.duration_ms)}</span></span>
              <time dateTime={sc.created_at}>{relTime(sc.created_at)}</time>
            </div>;
          })}</div> : <Empty title="No scans yet" action={<Link className="btn" to={link("/repositories")}>Start a scan</Link>} />}
        </SectionCard>
      </div>
    </div>
  );
}

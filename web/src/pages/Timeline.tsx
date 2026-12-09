import { useMemo, useState, type FormEvent } from "react";
import { GitBranch } from "lucide-react";
import { ApiError, apiGet, apiSend, qs } from "../api/client";
import type { Coverage, DiffResult, HistoryEvent } from "../api/types";
import { FindingDrawer } from "../components/FindingDrawer";
import { Card, Empty, ErrorState, Field, Notice, SeverityBadge, Skeleton } from "../components/ui";
import { useApp } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { fmtDate, shortSha } from "../lib/format";

interface HistoryResp {
  items: HistoryEvent[];
  total: number;
  limit: number;
  offset: number;
  history_scan_id: string;
  coverage: Coverage | null;
}

const evClass: Record<string, string> = {
  introduced: "bg-sev-high/15 text-sev-high",
  observed: "bg-surface-2 text-muted",
  removed: "bg-ok/15 text-ok",
  reintroduced: "bg-sev-critical/15 text-sev-critical",
};

function DiffPanel({ repoId }: { repoId: string }) {
  const [base, setBase] = useState("HEAD~1");
  const [head, setHead] = useState("HEAD");
  const [res, setRes] = useState<DiffResult>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const run = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(undefined);
    try {
      setRes(await apiGet<DiffResult>(`/api/v1/repositories/${repoId}/diff${qs({ base, head })}`));
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Base / head comparison">
      <form onSubmit={run} className="flex flex-wrap items-end gap-3">
        <Field label="Base ref" htmlFor="d-base">
          <input id="d-base" className="input mono w-40" value={base} onChange={(e) => setBase(e.target.value)} />
        </Field>
        <Field label="Head ref" htmlFor="d-head">
          <input id="d-head" className="input mono w-40" value={head} onChange={(e) => setHead(e.target.value)} />
        </Field>
        <div className="mb-3">
          <button className="btn btn-primary" disabled={busy}>
            {busy ? "Comparing…" : "Compare"}
          </button>
        </div>
      </form>
      {err && <div role="alert" className="text-sm text-sev-high">{err}</div>}
      {res && (
        <div className="space-y-2 text-sm">
          <div className="flex flex-wrap gap-4">
            <span>
              <b>{res.new.length}</b> new
            </span>
            <span>
              <b>{res.removed.length}</b> removed
            </span>
            <span>
              <b>{res.unchanged_count}</b> unchanged
            </span>
            <span>
              policy <b className={res.policy.outcome === "fail" ? "text-sev-high" : "text-ok"}>{res.policy.outcome}</b> ({res.policy_regressions.length} regressions; new findings only)
            </span>
          </div>
          <ul className="space-y-1">
            {res.new.map((f) => (
              <li key={"n" + f.fingerprint + f.location.path} className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-sev-high">+ new</span>
                <SeverityBadge s={f.severity} />
                <span>{f.algorithm}</span>
                <span className="mono text-xs text-muted">
                  {f.location.path}:{f.location.line}
                </span>
                {f.policy_violations?.length > 0 && <span className="text-xs text-sev-high">policy regression</span>}
              </li>
            ))}
            {res.removed.map((f) => (
              <li key={"r" + f.fingerprint + f.location.path} className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-ok">− removed</span>
                <span>{f.algorithm}</span>
                <span className="mono text-xs text-muted">
                  {f.location.path}:{f.location.line}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

export default function Timeline() {
  const { repoId, repo, repos, setRepoId, reloadRunning } = useApp();
  const [type, setType] = useState("");
  const [focus, setFocus] = useState<string | null>(null);
  const { data, error, loading, reload } = useApi<HistoryResp>(repoId ? `/api/v1/history${qs({ repo_id: repoId, type, limit: 500 })}` : null);
  const byCommit = useMemo(() => {
    const m = new Map<string, HistoryEvent[]>();
    for (const e of data?.items ?? []) m.set(e.commit, [...(m.get(e.commit) ?? []), e]);
    return [...m.entries()];
  }, [data]);
  const [startErr, setStartErr] = useState<string>();
  const startHistory = async () => {
    try {
      await apiSend("POST", "/api/v1/scans", { repo_id: repoId, mode: "history", max_commits: 100 });
      reloadRunning();
    } catch (x) {
      setStartErr(x instanceof Error ? x.message : String(x));
    }
  };

  if (!repoId) {
    return (
      <div className="space-y-4">
        <div className="eyebrow">Investigate / source history</div>
        <h1 className="text-xl font-semibold">Git Timeline</h1>
        <Card>
          <Empty title="Select a repository" action={repos.length ? <div className="flex flex-wrap justify-center gap-2">{repos.map(r => <button key={r.id} type="button" className="btn" onClick={() => setRepoId(r.id)}><GitBranch size={15} />{r.name}</button>)}</div> : undefined}>Timeline shows crypto drift across one repository's Git history.</Empty>
        </Card>
      </div>
    );
  }
  const cov = data?.coverage;
  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Investigate / source history</div>
        <h1 className="text-xl font-semibold">Git Timeline</h1>
        <p className="text-sm text-muted">Crypto drift on the first-parent history of {repo?.name}. Removed findings do not count as active risk.</p>
      </div>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading || !data ? (
        <Skeleton rows={6} />
      ) : !data.history_scan_id ? (
        <Card>
          <Empty title="No history scan yet" action={repo?.is_git ? <button className="btn btn-primary" onClick={startHistory}>Run history scan (100 commits)</button> : undefined}>
            {repo?.is_git ? "A history scan walks the first-parent chain with a commit limit and records introduced, removed and reintroduced findings." : "History requires a Git repository."}
          </Empty>
          {startErr && <div role="alert" className="text-sm text-sev-high">{startErr}</div>}
        </Card>
      ) : (
        <>
          {cov && (
            <Notice tone={cov.history_complete ? "info" : "warn"}>
              <b>History coverage:</b> {cov.commits_scanned} of {cov.commits_in_range} commits in range scanned
              {cov.history_complete ? " (complete to the root commit)" : " — partial window: findings present at the window start are shown as “observed”, not introduced"}
              {cov.shallow_clone && " · shallow clone"} · first-parent only (merged-branch changes are attributed to the merge commit)
              {cov.oldest_commit && (
                <>
                  {" "}· window <span className="mono">{shortSha(cov.oldest_commit)}</span>…<span className="mono">{shortSha(cov.newest_commit)}</span>
                </>
              )}
            </Notice>
          )}
          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label className="label" htmlFor="ev-type">
                Event type
              </label>
              <select id="ev-type" className="input w-auto" value={type} onChange={(e) => setType(e.target.value)}>
                <option value="">All events</option>
                <option value="introduced">Introduced</option>
                <option value="observed">First observed</option>
                <option value="removed">Removed</option>
                <option value="reintroduced">Reintroduced</option>
              </select>
            </div>
            <span className="mb-2 text-sm text-muted">{data.total} event(s)</span>
          </div>
          {byCommit.length === 0 ? (
            <Card>
              <Empty title="No events for this filter" />
            </Card>
          ) : (
            <ol className="relative space-y-3 border-l border-border pl-5">
              {byCommit.map(([commit, evs]) => (
                <li key={commit} className="relative">
                  <span aria-hidden className="absolute -left-[26px] top-3 h-3 w-3 rounded-full border-2 border-surface bg-accent" />
                  <div className="card p-3">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      <span className="mono font-semibold">{shortSha(commit)}</span>
                      <span className="text-muted">{fmtDate(evs[0].commit_time)}</span>
                      <span className="truncate">{evs[0].subject}</span>
                      {evs[0].author && <span className="text-xs text-muted">· {evs[0].author}</span>}
                    </div>
                    <ul className="mt-2 space-y-1">
                      {evs.map((e) => (
                        <li key={e.id}>
                          <button className="flex w-full flex-wrap items-center gap-2 rounded px-1 py-0.5 text-left text-sm hover:bg-surface-2" onClick={() => setFocus(e.finding_id)}>
                            <span className={`rounded px-1.5 text-xs font-medium ${evClass[e.type]}`}>{e.type === "observed" ? "first observed" : e.type}</span>
                            <SeverityBadge s={e.severity} />
                            <span className="font-medium">{e.algorithm}</span>
                            <span className="mono text-xs text-muted">
                              {e.path}:{e.line}
                            </span>
                            <span className="mono text-xs text-muted">{e.rule_id}</span>
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </>
      )}
      {repo?.is_git && <DiffPanel repoId={repoId} />}
      <FindingDrawer id={focus} onClose={() => setFocus(null)} />
    </div>
  );
}

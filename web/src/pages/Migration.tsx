import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, apiSend, qs } from "../api/client";
import type { MigrationItem } from "../api/types";
import { Card, Empty, ErrorState, List, Notice, SeverityBadge, Skeleton } from "../components/ui";
import { useApp, useLinkTo } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { humanize } from "../lib/format";

const verif: Record<string, { label: string; cls: string }> = {
  open: { label: "open", cls: "text-muted" },
  pending_rescan: { label: "done — awaiting rescan verification", cls: "text-sev-medium" },
  verified_by_rescan: { label: "verified by rescan", cls: "text-ok" },
  no_active_findings: { label: "no active findings", cls: "text-muted" },
};

function ItemCard({ it, onSaved }: { it: MigrationItem; onSaved: () => void }) {
  const link = useLinkTo();
  const [status, setStatus] = useState(it.status);
  const [owner, setOwner] = useState(it.owner);
  const [notes, setNotes] = useState(it.notes);
  const [msg, setMsg] = useState<string>();
  const [saving, setSaving] = useState(false);
  const dirty = status !== it.status || owner !== it.owner || notes !== it.notes;
  const id = it.group_key.replace(/[^a-zA-Z0-9]/g, "-");
  const save = async () => {
    setSaving(true);
    setMsg(undefined);
    try {
      await apiSend("POST", "/api/v1/migration/items", { group_key: it.group_key, status, owner, notes });
      onSaved();
      setMsg("Saved");
    } catch (x) {
      setMsg(x instanceof ApiError ? x.message : String(x));
    } finally {
      setSaving(false);
    }
  };
  return (
    <article className="card p-3" aria-labelledby={`mi-${id}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id={`mi-${id}`} className="font-semibold">
            {it.algorithm} <span className="font-normal text-muted">· {humanize(it.operation)}</span>
          </h3>
          <div className="text-xs text-muted">{it.repo_name}</div>
        </div>
        <div className="flex items-center gap-2">
          {it.active_findings > 0 && <SeverityBadge s={it.worst_severity} />}
          <Link className="text-xs text-accent hover:underline" to={link("/findings", { algorithm: it.algorithm, operation: it.operation })}>
            {it.active_findings} active →
          </Link>
        </div>
      </div>
      {it.summary && <p className="mt-2 text-sm">{it.summary}</p>}
      <p className={`mt-1 text-xs ${verif[it.verification]?.cls}`}>Verification: {verif[it.verification]?.label}</p>
      {(it.approach?.length || it.tests?.length) && (
        <details className="mt-2 text-sm">
          <summary className="cursor-pointer text-accent">Approach, prerequisites & validation tests</summary>
          <div className="mt-2 space-y-2">
            {it.approach && it.approach.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold">Approach</h4>
                <List items={it.approach} />
              </div>
            )}
            {it.prerequisites && it.prerequisites.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold">Prerequisites</h4>
                <List items={it.prerequisites} />
              </div>
            )}
            {it.tests && it.tests.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold">Validation tests</h4>
                <List items={it.tests} />
              </div>
            )}
            {it.caveats && it.caveats.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold">Caveats</h4>
                <List items={it.caveats} />
              </div>
            )}
            <p className="text-xs text-muted">Impact: {it.impact || "unknown"}</p>
            {it.sample_locations && <p className="mono text-xs text-muted">{it.sample_locations.join(", ")}</p>}
          </div>
        </details>
      )}
      <div className="mt-3 grid gap-2 sm:grid-cols-[9rem_1fr]">
        <div>
          <label className="label" htmlFor={`st-${id}`}>
            Status
          </label>
          <select id={`st-${id}`} className="input" value={status} onChange={(e) => setStatus(e.target.value as MigrationItem["status"])}>
            <option value="planned">Planned</option>
            <option value="in_progress">In progress</option>
            <option value="done">Done</option>
          </select>
        </div>
        <div>
          <label className="label" htmlFor={`ow-${id}`}>
            Owner
          </label>
          <input id={`ow-${id}`} className="input" value={owner} maxLength={120} onChange={(e) => setOwner(e.target.value)} placeholder="team or person" />
        </div>
      </div>
      <label className="label mt-2" htmlFor={`no-${id}`}>
        Notes
      </label>
      <textarea id={`no-${id}`} className="input" rows={2} maxLength={4000} value={notes} onChange={(e) => setNotes(e.target.value)} />
      <div className="mt-2 flex items-center gap-2">
        <button className="btn btn-primary py-1 text-xs" disabled={!dirty || saving} onClick={save}>
          {saving ? "Saving…" : "Save"}
        </button>
        {msg && <span role="status" className="text-xs text-muted">{msg}</span>}
      </div>
    </article>
  );
}

function ProgressBar({ done, total, label, color }: { done: number; total: number; label: string; color: string }) {
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="font-medium">{label}</span>
        <span className="text-muted">{done}/{total} done ({pct}%)</span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-surface-2">
        <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export default function Migration() {
  const { repoId } = useApp();
  const { data, error, loading, reload } = useApi<{ items: MigrationItem[] }>(`/api/v1/migration${qs({ repo_id: repoId })}`);
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (loading || !data) return <Skeleton rows={6} />;
  const classical = data.items.filter((i) => i.track === "classical");
  const pqc = data.items.filter((i) => i.track === "pqc");

  const countStatus = (items: MigrationItem[], s: string) => items.filter((i) => i.status === s).length;
  const countVerified = (items: MigrationItem[]) => items.filter((i) => i.verification === "verified_by_rescan").length;
  const totalFindings = data.items.reduce((s, i) => s + i.active_findings, 0);
  const classDone = countVerified(classical);
  const pqcDone = countVerified(pqc);

  const groupByRepoOp = (items: MigrationItem[]) => {
    const m = new Map<string, MigrationItem[]>();
    for (const it of items) {
      const k = `${it.repo_name} · ${humanize(it.operation)}`;
      m.set(k, [...(m.get(k) ?? []), it]);
    }
    return [...m.entries()];
  };
  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Investigate / remediation</div>
        <h1 className="text-xl font-semibold">Migration Planner</h1>
        <p className="text-sm text-muted">Backlog grouped by repository and operation. Classical remediation and PQC migration are separate tracks.</p>
      </div>

      {data.items.length > 0 && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Remediation progress">
            <div className="space-y-3">
              <ProgressBar done={classDone} total={classical.length} label="Classical remediation" color="bg-amber-500" />
              <ProgressBar done={pqcDone} total={pqc.length} label="PQC migration" color="bg-purple-500" />
            </div>
            <dl className="mt-4 grid grid-cols-3 gap-2 text-center text-xs">
              {[
                { label: "Total items", value: data.items.length },
                { label: "Active findings", value: totalFindings },
                { label: "Verified done", value: classDone + pqcDone },
              ].map(({ label, value }) => (
                <div key={label} className="rounded-md bg-surface-2 px-2 py-2">
                  <div className="text-lg font-semibold tabular-nums">{value}</div>
                  <div className="text-muted">{label}</div>
                </div>
              ))}
            </dl>
          </Card>
          <Card title="Status breakdown">
            <div className="grid grid-cols-2 gap-3">
              {(["Classical", "PQC"] as const).map((track) => {
                const items = track === "Classical" ? classical : pqc;
                return (
                  <div key={track}>
                    <h3 className="mb-2 text-xs font-semibold text-muted">{track} ({items.length})</h3>
                    <div className="space-y-1">
                      {[
                        { label: "Planned",     count: countStatus(items, "planned"),     cls: "bg-surface-2 text-muted" },
                        { label: "In progress", count: countStatus(items, "in_progress"), cls: "bg-amber-100 text-amber-700 dark:bg-amber-950/40 dark:text-amber-400" },
                        { label: "Done",        count: countStatus(items, "done"),        cls: "bg-green-100 text-green-700 dark:bg-green-950/40 dark:text-green-400" },
                        { label: "Verified",    count: countVerified(items),              cls: "bg-blue-100 text-blue-700 dark:bg-blue-950/40 dark:text-blue-400" },
                      ].map(({ label, count, cls }) => (
                        <div key={label} className={`flex items-center justify-between rounded px-2 py-1 text-xs ${cls}`}>
                          <span>{label}</span>
                          <span className="font-semibold">{count}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>
      )}

      <Notice>
        Marking an item <b>done</b> never resolves findings — only a rescan that no longer detects them does. No migration date is implied before vendor, HSM, library and protocol support and interoperability have been verified.
      </Notice>
      {data.items.length === 0 ? (
        <Card>
          <Empty title="No migration backlog">No active production findings need remediation or migration.</Empty>
        </Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-2">
          {[
            { title: "Classical remediation", items: classical, desc: "Weak today, independent of quantum computing." },
            { title: "PQC migration", items: pqc, desc: "Quantum-vulnerable key establishment and signatures; plan by usage." },
          ].map((col) => (
            <section key={col.title} aria-labelledby={`col-${col.title}`} className="space-y-3">
              <div>
                <h2 id={`col-${col.title}`} className="font-semibold">
                  {col.title} <span className="text-sm font-normal text-muted">({col.items.length})</span>
                </h2>
                <p className="text-xs text-muted">{col.desc}</p>
              </div>
              {col.items.length === 0 ? (
                <div className="card p-4 text-sm text-muted">No items.</div>
              ) : (
                groupByRepoOp(col.items).map(([g, items]) => (
                  <div key={g} className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">{g}</h3>
                    {items.map((it) => (
                      <ItemCard key={it.group_key} it={it} onSaved={reload} />
                    ))}
                  </div>
                ))
              )}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

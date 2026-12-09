import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { download, qs } from "../api/client";
import type { Finding, Page } from "../api/types";
import { FindingDrawer } from "../components/FindingDrawer";
import { SortAscIcon, SortDescIcon } from "../components/icons";
import { Card, ConfidenceBadge, Empty, ErrorState, LifecycleBadge, Pagination, PQCBadge, SeverityBadge, Skeleton } from "../components/ui";
import { useApp } from "../context/AppContext";
import { useApi, useDebounced } from "../hooks/useApi";
import { algLabel, fmtDay, humanize } from "../lib/format";

const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
const PQCS = ["vulnerable", "resistant_candidate", "unknown", "not_applicable"];
const CONFS = ["high", "medium", "low"];
const OPS = ["", "encryption", "hash", "mac", "signature", "key_exchange", "key_generation", "key_encapsulation", "password_hashing", "protocol", "certificate", "key_material", "certificate_validation"];

function ChipGroup({ name, values, selected, onToggle }: { name: string; values: string[]; selected: string[]; onToggle: (v: string) => void }) {
  return (
    <fieldset>
      <legend className="label">{name}</legend>
      <div className="flex flex-wrap gap-1">
        {values.map((v) => {
          const on = selected.includes(v);
          return (
            <button key={v} type="button" aria-pressed={on} onClick={() => onToggle(v)} className={`rounded-full border px-2 py-0.5 text-xs transition-colors ${on ? "border-accent bg-accent/10 text-accent" : "border-border text-muted hover:text-fg"}`}>
              {humanize(v)}
            </button>
          );
        })}
      </div>
    </fieldset>
  );
}

export default function Findings() {
  const [params, setParams] = useSearchParams();
  const { repoId, repos, prefs } = useApp();
  const get = (k: string) => params.get(k) ?? "";
  const list = (k: string) => (params.get(k) ? params.get(k)!.split(",") : []);
  const set = (patch: Record<string, string | null>, keepOffset = false) => {
    const p = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) p.set(k, v);
      else p.delete(k);
    }
    if (!keepOffset) p.delete("offset");
    setParams(p, { replace: true });
  };
  const toggle = (k: string, v: string) => {
    const cur = list(k);
    set({ [k]: (cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]).join(",") || null });
  };
  const [q, setQ] = useState(get("q"));
  const dq = useDebounced(q);
  useEffect(() => {
    if (dq !== get("q")) set({ q: dq || null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq]);

  const limit = Number(get("limit") || prefs.findingsPageSize);
  const offset = Number(get("offset") || 0);
  const status = get("status") || "active";
  const path = `/api/v1/findings${qs({
    repo_id: repoId,
    q: get("q"),
    severity: list("severity"),
    pqc_status: list("pqc_status"),
    confidence: list("confidence"),
    status,
    algorithm: get("algorithm"),
    operation: get("operation"),
    rule_id: get("rule_id"),
    path: get("path"),
    sort: get("sort") || prefs.findingsSort,
    order: get("order") || (get("sort") ? "asc" : "desc"),
    limit,
    offset,
  })}`;
  const [exportError, setExportError] = useState<Error>();
  const exportUrl = `/api/v1/findings/export${qs({
    repo_id: repoId,
    q: get("q"),
    severity: list("severity"),
    pqc_status: list("pqc_status"),
    confidence: list("confidence"),
    status,
    algorithm: get("algorithm"),
    operation: get("operation"),
    rule_id: get("rule_id"),
    path: get("path"),
    sort: get("sort") || "severity",
    order: get("order") || (get("sort") ? "asc" : "desc"),
  })}`;
  const { data, error, loading, reload } = useApi<Page<Finding>>(path);
  const focus = get("focus") || null;
  const repoName = (id: string) => repos.find((r) => r.id === id)?.name ?? "";
  const active = [list("severity"), list("pqc_status"), list("confidence")].some((l) => l.length) || get("q") || get("algorithm") || get("operation") || get("rule_id") || get("path");
  const sortBy = (col: string) => set({ sort: col, order: get("sort") === col && get("order") === "asc" ? "desc" : "asc" }, true);
  const sortInd = (col: string): "ascending" | "descending" | "none" => (get("sort") === col ? (get("order") === "desc" ? "descending" : "ascending") : col === "severity" && !get("sort") ? "descending" : "none");

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <div className="eyebrow">Workspace / findings</div>
          <h1 className="text-xl font-semibold">Findings</h1>
          <p className="text-sm text-muted">Each finding has three independent axes — classical severity, PQC status and detection confidence.</p>
        </div>
        <button className="btn text-xs" onClick={async () => {
          setExportError(undefined);
          try { await download(exportUrl, "ciphersight-findings.csv"); }
          catch (e) { setExportError(e instanceof Error ? e : new Error(String(e))); }
        }}>Export CSV</button>
      </div>
      {exportError && <ErrorState error={exportError} />}
      <Card>
        <div className="grid gap-3 lg:grid-cols-4">
          <div className="lg:col-span-2">
            <label className="label" htmlFor="f-q">
              Search
            </label>
            <input id="f-q" type="search" className="input" placeholder="algorithm, path, rule, evidence…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <div>
            <label className="label" htmlFor="f-status">
              Status
            </label>
            <select id="f-status" className="input" value={status} onChange={(e) => set({ status: e.target.value })}>
              <option value="active">Active</option>
              <option value="new">New</option>
              <option value="reintroduced">Reintroduced</option>
              <option value="suppressed">Suppressed</option>
              <option value="historical">Historical (resolved)</option>
              <option value="all">All</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="f-op">
              Operation
            </label>
            <select id="f-op" className="input" value={get("operation")} onChange={(e) => set({ operation: e.target.value || null })}>
              {OPS.map((o) => (
                <option key={o} value={o}>
                  {o ? humanize(o) : "Any operation"}
                </option>
              ))}
            </select>
          </div>
          <ChipGroup name="Severity" values={SEVERITIES} selected={list("severity")} onToggle={(v) => toggle("severity", v)} />
          <ChipGroup name="PQC status" values={PQCS} selected={list("pqc_status")} onToggle={(v) => toggle("pqc_status", v)} />
          <ChipGroup name="Confidence" values={CONFS} selected={list("confidence")} onToggle={(v) => toggle("confidence", v)} />
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="label" htmlFor="f-alg">
                Algorithm
              </label>
              <input id="f-alg" className="input" value={get("algorithm")} onChange={(e) => set({ algorithm: e.target.value || null })} placeholder="e.g. RSA" />
            </div>
            <div>
              <label className="label" htmlFor="f-path">
                Path contains
              </label>
              <input id="f-path" className="input" value={get("path")} onChange={(e) => set({ path: e.target.value || null })} />
            </div>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted">
          {get("rule_id") && (
            <span className="rounded bg-surface-2 px-2 py-0.5">
              rule: <span className="mono">{get("rule_id")}</span>
            </span>
          )}
          {active && (
            <button className="btn py-0.5 text-xs" onClick={() => { setQ(""); setParams(repoId ? { repo: repoId } : {}); }}>
              Clear filters
            </button>
          )}
        </div>
      </Card>

      <div className="card">
        {error ? (
          <div className="p-4">
            <ErrorState error={error} onRetry={reload} />
          </div>
        ) : loading && !data ? (
          <Skeleton rows={8} />
        ) : !data || data.items.length === 0 ? (
          <Empty title={active ? "No findings match these filters" : "No findings"}>{active ? "Adjust or clear filters." : "Run a scan from the Repositories page."}</Empty>
        ) : (
          <>
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-sm" aria-busy={loading}>
                <caption className="sr-only">Findings, sortable by column</caption>
                <thead>
                  <tr>
                    {[
                      ["severity", "Severity"],
                      ["pqc", "PQC"],
                      ["algorithm", "Algorithm"],
                      ["path", "Location"],
                      ["rule", "Rule"],
                      ["confidence", "Confidence"],
                    ].map(([col, label]) => (
                      <th key={col} className="th" scope="col" aria-sort={sortInd(col)}>
                        <button className="flex items-center gap-1 hover:text-fg" onClick={() => sortBy(col)}>
                          {label}
                          {sortInd(col) !== "none" ? (sortInd(col) === "ascending" ? <SortAscIcon size={12} /> : <SortDescIcon size={12} />) : null}
                        </button>
                      </th>
                    ))}
                    <th className="th" scope="col">Status</th>
                    <th className="th" scope="col" aria-sort={sortInd("first_seen")}>
                      <button className="flex items-center gap-1 hover:text-fg" onClick={() => sortBy("first_seen")}>
                        First seen
                        {sortInd("first_seen") !== "none" ? (sortInd("first_seen") === "ascending" ? <SortAscIcon size={12} /> : <SortDescIcon size={12} />) : null}
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((f) => (
                    <tr
                      key={f.id}
                      tabIndex={0}
                      className="cursor-pointer hover:bg-surface-2 focus:bg-surface-2 transition-colors"
                      onClick={() => set({ focus: f.id }, true)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          set({ focus: f.id }, true);
                        }
                      }}
                      aria-label={`${f.severity} ${f.algorithm} at ${f.location.path} line ${f.location.line}`}
                    >
                      <td className="td">
                        <SeverityBadge s={f.severity} />
                      </td>
                      <td className="td">
                        <PQCBadge s={f.pqc_status} short />
                      </td>
                      <td className="td">
                        <div className="font-medium">{algLabel(f)}</div>
                        {f.parameter && <div className="max-w-[16rem] truncate text-xs text-muted" title={f.parameter}>{f.parameter}</div>}
                      </td>
                      <td className="td">
                        <div className="mono max-w-[22rem] truncate" title={f.location.path}>
                          {f.location.path}:{f.location.line}
                        </div>
                        {!repoId && <div className="text-xs text-muted">{repoName(f.repo_id)}</div>}
                      </td>
                      <td className="td mono text-xs">{f.rule_id}</td>
                      <td className="td">
                        <ConfidenceBadge c={f.confidence} />
                      </td>
                      <td className="td">
                        <LifecycleBadge l={f.lifecycle_status} />
                        {f.scope !== "production" && <div className="mt-0.5 text-xs text-muted">{f.scope}</div>}
                      </td>
                      <td className="td whitespace-nowrap text-xs text-muted">
                        {fmtDay(f.first_seen)}
                        {f.first_seen_kind === "observed" && <div title="First observed by CipherSight within the scanned window — not the date of first use">observed</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <ul className="divide-y divide-border md:hidden">
              {data.items.map((f) => (
                <li key={f.id}>
                  <button className="w-full p-3 text-left" onClick={() => set({ focus: f.id }, true)}>
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge s={f.severity} />
                      <PQCBadge s={f.pqc_status} short />
                      <span className="font-medium">{algLabel(f)}</span>
                    </div>
                    <div className="mono mt-1 break-all text-xs text-muted">
                      {f.location.path}:{f.location.line}
                    </div>
                    <div className="mt-1 flex items-center gap-2">
                      <LifecycleBadge l={f.lifecycle_status} />
                      <ConfidenceBadge c={f.confidence} />
                    </div>
                  </button>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-3">
              <Pagination total={data.total} limit={limit} offset={offset} onChange={(o) => set({ offset: String(o) }, true)} />
              <label className="flex items-center gap-2 text-xs text-muted">
                Rows
                <select className="input w-auto py-0.5" value={limit} onChange={(e) => set({ limit: e.target.value })}>
                  {[10, 25, 50, 100].map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
            </div>
          </>
        )}
      </div>
      <FindingDrawer id={focus} onClose={() => set({ focus: null }, true)} onChanged={reload} />
    </div>
  );
}

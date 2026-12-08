import { useState } from "react";
import { Link } from "react-router-dom";
import { SortAscIcon, SortDescIcon } from "../components/icons";
import { Card, Empty, ErrorState, Skeleton } from "../components/ui";
import { useLinkTo } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { relTime } from "../lib/format";

interface RepoStat {
  repo_id: string;
  name: string;
  active: number;
  critical: number;
  high: number;
  high_critical: number;
  pqc_vulnerable: number;
  risk_score: number;
  last_scan_at?: string;
  last_scan_status?: string;
}

type SortKey = "risk_score" | "critical" | "high" | "pqc_vulnerable" | "active" | "name";

function riskLevel(score: number): { label: string; cls: string } {
  if (score >= 30) return { label: "Critical",  cls: "bg-red-100 text-red-700 dark:bg-red-950/40 dark:text-red-400" };
  if (score >= 15) return { label: "High",      cls: "bg-amber-100 text-amber-700 dark:bg-amber-950/40 dark:text-amber-400" };
  if (score >= 5)  return { label: "Medium",    cls: "bg-yellow-100 text-yellow-700 dark:bg-yellow-950/30 dark:text-yellow-400" };
  if (score > 0)   return { label: "Low",       cls: "bg-blue-100 text-blue-700 dark:bg-blue-950/30 dark:text-blue-400" };
  return             { label: "Clean",           cls: "bg-green-100 text-green-700 dark:bg-green-950/30 dark:text-green-400" };
}

function RiskBadge({ score }: { score: number }) {
  const { label, cls } = riskLevel(score);
  return <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${cls}`}>{label}</span>;
}

function Bar({ value, max, cls }: { value: number; max: number; cls: string }) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div className="flex items-center gap-2">
      <span className="w-7 text-right tabular-nums text-xs">{value}</span>
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-surface-2">
        <div className={`h-full rounded-full ${cls}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export default function RiskMatrix() {
  const { data, error, loading, reload } = useApi<{ repos: RepoStat[] }>("/api/v1/stats/repos");
  const [sort, setSort] = useState<SortKey>("risk_score");
  const [asc, setAsc] = useState(false);
  const link = useLinkTo();

  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (loading || !data) return <Skeleton rows={8} />;

  const repos = [...data.repos].sort((a, b) => {
    const av = a[sort], bv = b[sort];
    const cmp = typeof av === "string" ? av.localeCompare(bv as string) : (av as number) - (bv as number);
    return asc ? cmp : -cmp;
  });

  const maxRisk = Math.max(...repos.map((r) => r.risk_score), 1);
  const maxCrit  = Math.max(...repos.map((r) => r.critical), 1);
  const maxHigh  = Math.max(...repos.map((r) => r.high), 1);
  const maxPqc   = Math.max(...repos.map((r) => r.pqc_vulnerable), 1);

  const toggleSort = (k: SortKey) => {
    if (sort === k) setAsc((v) => !v);
    else { setSort(k); setAsc(false); }
  };

  const critCount  = repos.filter((r) => r.risk_score >= 30).length;
  const highCount  = repos.filter((r) => r.risk_score >= 15 && r.risk_score < 30).length;
  const cleanCount = repos.filter((r) => r.risk_score === 0).length;

  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Investigate / exposure</div>
        <h1 className="text-xl font-semibold">Risk Matrix</h1>
        <p className="text-sm text-muted">All repositories ranked by composite risk score (Critical×10 + High×5 + PQC-vulnerable×2 + active).</p>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          { label: "Total repos",    value: repos.length,  cls: "" },
          { label: "Critical risk",  value: critCount,     cls: "text-sev-critical" },
          { label: "High risk",      value: highCount,     cls: "text-sev-high" },
          { label: "Clean",          value: cleanCount,    cls: "text-ok" },
        ].map(({ label, value, cls }) => (
          <div key={label} className="card p-3 text-center">
            <div className={`text-2xl font-semibold tabular-nums ${cls}`}>{value}</div>
            <div className="text-xs text-muted">{label}</div>
          </div>
        ))}
      </div>

      <Card>
        {repos.length === 0 ? (
          <Empty title="No repositories">Add a repository and run a scan.</Empty>
        ) : (
          <div className="-m-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr>
                  {(
                    [["name", "Repository"], ["risk_score", "Risk score"], ["critical", "Critical"], ["high", "High"], ["pqc_vulnerable", "PQC vuln"], ["active", "Active"]] as [SortKey, string][]
                  ).map(([k, label]) => (
                    <th key={k} className="th" scope="col" aria-sort={sort === k ? (asc ? "ascending" : "descending") : "none"}>
                      <button className="flex items-center gap-1 hover:text-fg" onClick={() => toggleSort(k)}>
                        {label}
                        {sort === k ? (asc ? <SortAscIcon size={12} /> : <SortDescIcon size={12} />) : null}
                      </button>
                    </th>
                  ))}
                  <th className="th" scope="col">Last scan</th>
                  <th className="th" scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {repos.map((r) => (
                  <tr key={r.repo_id} className="hover:bg-surface-2 transition-colors">
                    <td className="td font-medium">
                      <div>{r.name}</div>
                    </td>
                    <td className="td">
                      <div className="flex items-center gap-2">
                        <span className="w-8 tabular-nums font-semibold">{r.risk_score}</span>
                        <RiskBadge score={r.risk_score} />
                      </div>
                      <div className="mt-1 h-1.5 w-24 overflow-hidden rounded-full bg-surface-2">
                        <div
                          className={`h-full rounded-full ${r.risk_score >= 30 ? "bg-red-500" : r.risk_score >= 15 ? "bg-amber-500" : r.risk_score >= 5 ? "bg-yellow-400" : "bg-blue-400"}`}
                          style={{ width: `${Math.min(100, (r.risk_score / maxRisk) * 100)}%` }}
                        />
                      </div>
                    </td>
                    <td className="td"><Bar value={r.critical} max={maxCrit} cls="bg-red-500" /></td>
                    <td className="td"><Bar value={r.high} max={maxHigh} cls="bg-amber-500" /></td>
                    <td className="td"><Bar value={r.pqc_vulnerable} max={maxPqc} cls="bg-purple-500" /></td>
                    <td className="td tabular-nums text-muted">{r.active}</td>
                    <td className="td whitespace-nowrap text-xs text-muted">
                      {r.last_scan_at ? relTime(r.last_scan_at) : "never"}
                      {r.last_scan_status && r.last_scan_status !== "completed" && (
                        <span className="ml-1 text-sev-high">({r.last_scan_status})</span>
                      )}
                    </td>
                    <td className="td">
                      <div className="flex flex-wrap gap-2">
                        <Link
                          to={link("/findings", { repo: r.repo_id })}
                          className="text-xs text-accent hover:underline whitespace-nowrap"
                        >
                          Findings →
                        </Link>
                        <Link
                          to={link("/migration", { repo: r.repo_id })}
                          className="text-xs text-accent hover:underline whitespace-nowrap"
                        >
                          Migration →
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

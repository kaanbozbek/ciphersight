import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { qs } from "../api/client";
import type { InventoryItem } from "../api/types";
import { Card, Empty, ErrorState, Kpi, Notice, PQCBadge, SeverityBadge, Skeleton } from "../components/ui";
import { useApp, useLinkTo } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { humanize } from "../lib/format";

interface Inv {
  items: InventoryItem[];
  total_assets: number;
  total_occurrences: number;
  unknown_algorithm: number;
  unknown_key_size: number;
}

type GroupBy = "none" | "primitive" | "operation" | "algorithm";

export default function Inventory() {
  const { repoId } = useApp();
  const link = useLinkTo();
  const { data, error, loading, reload } = useApi<Inv>(`/api/v1/inventory${qs({ repo_id: repoId })}`);
  const [group, setGroup] = useState<GroupBy>("primitive");
  const groups = useMemo(() => {
    const m = new Map<string, InventoryItem[]>();
    for (const it of data?.items ?? []) {
      const k = group === "none" ? "All assets" : String(it[group] || "unknown");
      m.set(k, [...(m.get(k) ?? []), it]);
    }
    return [...m.entries()].sort((a, b) => b[1].reduce((s, x) => s + x.count, 0) - a[1].reduce((s, x) => s + x.count, 0));
  }, [data, group]);

  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (loading || !data) return <Skeleton rows={8} />;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <div className="eyebrow">Workspace / inventory</div>
          <h1 className="text-xl font-semibold">Crypto Inventory</h1>
          <p className="text-sm text-muted">Every cryptographic asset in use. An inventory entry is not, by itself, a risk.</p>
        </div>
        <div>
          <label className="label" htmlFor="inv-group">
            Group by
          </label>
          <select id="inv-group" className="input w-auto" value={group} onChange={(e) => setGroup(e.target.value as GroupBy)}>
            <option value="primitive">Primitive</option>
            <option value="operation">Operation</option>
            <option value="algorithm">Algorithm</option>
            <option value="none">No grouping</option>
          </select>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label="Distinct assets" value={data.total_assets} />
        <Kpi label="Occurrences" value={data.total_occurrences} to={link("/findings")} />
        <Kpi label="Unknown algorithm" value={data.unknown_algorithm} sub="dynamic identifiers" tone="text-sev-unknown" to={link("/findings", { algorithm: "unknown" })} />
        <Kpi label="Unknown key size" value={data.unknown_key_size} sub="RSA/DH/DSA with runtime size" tone="text-sev-unknown" />
      </div>
      {data.unknown_algorithm + data.unknown_key_size > 0 && <Notice tone="warn">Unknown entries could not be resolved statically. They are shown, not hidden — review them manually.</Notice>}
      {data.items.length === 0 ? (
        <Card>
          <Empty title="No cryptographic assets found">Run a scan to build the inventory.</Empty>
        </Card>
      ) : (
        groups.map(([g, items]) => (
          <Card key={g} className="overflow-hidden" title={`${humanize(g)} · ${items.reduce((s, x) => s + x.count, 0)} occurrence(s)`}>
            <div className="-m-4 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr>
                    <th className="th" scope="col">Algorithm</th>
                    <th className="th" scope="col">Primitive</th>
                    <th className="th" scope="col">Operation</th>
                    <th className="th" scope="col">Key size</th>
                    <th className="th" scope="col">Parameter</th>
                    <th className="th" scope="col">Count</th>
                    <th className="th" scope="col">Files</th>
                    <th className="th" scope="col">Repositories</th>
                    <th className="th" scope="col">PQC</th>
                    <th className="th" scope="col">Worst severity</th>
                    <th className="th" scope="col"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((it) => (
                    <tr key={it.key}>
                      <td className="td font-medium">{it.algorithm}</td>
                      <td className="td">{it.primitive}</td>
                      <td className="td">{humanize(it.operation)}</td>
                      <td className="td tabular-nums">{it.key_bits_known ? it.key_bits : <span className="text-sev-unknown">{it.unknown_parameters ? "unknown" : "—"}</span>}</td>
                      <td className="td">{it.parameter || "—"}</td>
                      <td className="td tabular-nums">{it.count}</td>
                      <td className="td tabular-nums">{it.files}</td>
                      <td className="td text-xs">{Object.entries(it.repositories).map(([r, n]) => `${r || "—"} (${n})`).join(", ")}</td>
                      <td className="td">
                        <PQCBadge s={it.pqc_status} short />
                      </td>
                      <td className="td">
                        <SeverityBadge s={it.worst_severity} />
                      </td>
                      <td className="td">
                        <Link className="whitespace-nowrap text-accent hover:underline" to={link("/findings", { algorithm: it.algorithm, operation: it.operation })}>
                          View findings →
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        ))
      )}
    </div>
  );
}

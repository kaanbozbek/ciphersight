import { useState } from "react";
import { ApiError, download, qs } from "../api/client";
import type { Page, Scan } from "../api/types";
import { Card, Empty, ErrorState, Notice, Skeleton, StatusBadge } from "../components/ui";
import { useApp } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { fmtDate, shortSha } from "../lib/format";

const FORMATS = [
  { f: "html", label: "HTML report", desc: "Self-contained, no external assets" },
  { f: "json", label: "JSON", desc: "Canonical schema ciphersight.report/v1" },
  { f: "sarif", label: "SARIF 2.1.0", desc: "Code-scanning tools" },
  { f: "cbom", label: "CycloneDX CBOM 1.6", desc: "Cryptographic bill of materials" },
];

export default function Reports() {
  const { repoId } = useApp();
  const scans = useApi<Page<Scan>>(`/api/v1/scans${qs({ repo_id: repoId, status: "completed", limit: 50 })}`);
  const [sel, setSel] = useState("");
  const [busy, setBusy] = useState<string>();
  const [err, setErr] = useState<string>();
  const [ok, setOk] = useState<string>();
  const scanId = sel || scans.data?.items[0]?.id || "";
  const get = async (f: string) => {
    setErr(undefined);
    setOk(undefined);
    setBusy(f);
    try {
      await download(`/api/v1/reports/${scanId}?format=${f}`, `ciphersight-report.${f}`);
      setOk(`${f.toUpperCase()} export downloaded.`);
    } catch (x) {
      setErr(x instanceof ApiError ? `${x.message} (${x.code})` : String(x));
    } finally {
      setBusy(undefined);
    }
  };
  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Govern / reporting</div>
        <h1 className="text-xl font-semibold">Reports</h1>
        <p className="text-sm text-muted">Exports never contain private keys, credentials or full file contents.</p>
      </div>
      {scans.error ? (
        <ErrorState error={scans.error} onRetry={scans.reload} />
      ) : !scans.data ? (
        <Skeleton rows={3} />
      ) : scans.data.items.length === 0 ? (
        <Card>
          <Empty title="No completed scans">Run a scan to generate reports.</Empty>
        </Card>
      ) : (
        <Card title="Export">
          <label className="label" htmlFor="rep-scan">
            Scan
          </label>
          <select id="rep-scan" className="input mb-4 max-w-xl" value={scanId} onChange={(e) => setSel(e.target.value)}>
            {scans.data.items.map((s) => (
              <option key={s.id} value={s.id}>
                {s.repo_name} · {s.mode} · {shortSha(s.commit_sha)} · {fmtDate(s.created_at)} · {s.counts.active} active
              </option>
            ))}
          </select>
          {(() => {
            const s = scans.data.items.find((x) => x.id === scanId);
            return s ? (
              <p className="mb-3 text-xs text-muted">
                Policy <StatusBadge s={s.policy_result} /> · rule pack {s.rulepack_version} · ref {s.ref}
              </p>
            ) : null;
          })()}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {FORMATS.map((x) => (
              <button key={x.f} className="card flex flex-col items-start gap-1 p-3 text-left hover:border-accent disabled:opacity-60" disabled={!!busy} onClick={() => get(x.f)}>
                <span className="font-medium">{busy === x.f ? "Preparing…" : `Download ${x.label}`}</span>
                <span className="text-xs text-muted">{x.desc}</span>
              </button>
            ))}
          </div>
          <div className="mt-3" aria-live="polite">
            {err && <Notice tone="danger">Export failed: {err}</Notice>}
            {ok && <p className="text-sm text-ok">{ok}</p>}
          </div>
        </Card>
      )}
      <Card title="CLI equivalents">
        <pre className="mono overflow-x-auto whitespace-pre text-xs">{`ciphersight scan ./repo --format json --output report.json
ciphersight scan ./repo --policy policies/default.yaml --format html --output report.html
ciphersight scan ./repo --format sarif --output ciphersight.sarif
ciphersight scan ./repo --format cbom --output cbom.cdx.json`}</pre>
      </Card>
    </div>
  );
}

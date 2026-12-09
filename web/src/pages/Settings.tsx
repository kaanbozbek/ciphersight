import type { ReactNode } from "react";
import { Card, Notice, Skeleton } from "../components/ui";
import { useApp, type DateFmt, type FindingsSort } from "../context/AppContext";
import { fmtBytes } from "../lib/format";

function Row({ k, v }: { k: string; v: ReactNode }) {
  return (
    <div className="contents">
      <dt className="text-muted">{k}</dt>
      <dd>{v}</dd>
    </div>
  );
}

export default function Settings() {
  const { settings: s, theme, setTheme, prefs, setPrefs } = useApp();
  if (!s) return <Skeleton rows={6} />;
  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Govern / workspace</div>
        <h1 className="text-xl font-semibold">Settings</h1>
        <p className="text-sm text-muted">Server settings are read-only here; configure them with flags or CIPHERSIGHT_* environment variables (docs/configuration.md).</p>
      </div>
      {s.demo_mode && <Notice tone="warn">Demo mode is on: the “payments-demo (synthetic)” repository is generated, synthetic test data with intentionally weak cryptography.</Notice>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Scan limits">
          <dl className="grid grid-cols-[12rem_1fr] gap-y-1.5 text-sm">
            <Row k="Max file size" v={fmtBytes(s.max_file_bytes)} />
            <Row k="Max files / snapshot" v={s.max_files.toLocaleString()} />
            <Row k="Max bytes / snapshot" v={fmtBytes(s.max_total_bytes)} />
            <Row k="Workers" v={s.workers} />
            <Row k="Queue size" v={s.queue_size} />
            <Row k="Per-scan timeout" v={s.scan_timeout} />
          </dl>
        </Card>
        <Card title="Ignore paths (defaults)">
          <ul className="flex flex-wrap gap-1.5">
            {s.default_excludes.map((x) => (
              <li key={x} className="mono rounded bg-surface-2 px-2 py-0.5 text-xs">
                {x}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">Add more per scan in the New scan form. Archives are never extracted; symlinks are never followed.</p>
        </Card>
        <Card title="Data & retention">
          <dl className="grid grid-cols-[12rem_1fr] gap-y-1.5 text-sm">
            <Row k="Retention" v={s.retention_days > 0 ? `${s.retention_days} days (latest scan per repo kept)` : "disabled"} />
            <Row k="Data directory" v={<span className="mono break-all text-xs">{s.data_dir}</span>} />
            <Row k="Workspace roots" v={<span className="mono break-all text-xs">{s.workspace_roots.join(", ")}</span>} />
          </dl>
        </Card>
        <Card title="Security model">
          <dl className="grid grid-cols-[12rem_1fr] gap-y-1.5 text-sm">
            <Row k="Bind address" v={<span className="mono">{s.bind}</span>} />
            <Row k="API token auth" v={s.auth_enabled ? "enabled" : "disabled (loopback only)"} />
            <Row k="Telemetry" v={s.telemetry ? "on" : "off"} />
            <Row k="Outbound network" v={s.outbound_network ? "on — HTTPS to allowed Git hosts only" : "off"} />
            <Row
              k="Remote Git import"
              v={
                s.remote_import.enabled ? (
                  <span>
                    enabled · hosts <span className="mono">{(s.remote_import.allowed_hosts ?? []).join(", ")}</span>
                    {s.remote_import.allow_private ? " · private addresses allowed" : " · public addresses only"} · limit {fmtBytes(s.remote_import.max_bytes)} / {s.remote_import.timeout}
                    {s.remote_import.custom_ca ? " · custom CA" : ""}
                    {s.remote_import.credentials_file ? " · credentials file configured" : ""}
                  </span>
                ) : (
                  "disabled (start with --remote-hosts to enable)"
                )
              }
            />
            <Row k="Version" v={`${s.version} · rule pack ${s.rulepack_version} (${s.rule_count} rules)`} />
          </dl>
        </Card>
        <Card title="Auto-scan scheduler">
          <dl className="grid grid-cols-[12rem_1fr] gap-y-1.5 text-sm">
            <Row k="Interval" v={s.auto_scan_interval && s.auto_scan_interval !== "0s" ? s.auto_scan_interval : "disabled"} />
          </dl>
          <p className="mt-2 text-xs text-muted">
            Set <span className="mono">CIPHERSIGHT_AUTO_SCAN_INTERVAL</span> (e.g. <span className="mono">24h</span>, <span className="mono">6h</span>) to re-scan all repos automatically.
          </p>
        </Card>
        <Card title="Webhook notifications">
          <dl className="grid grid-cols-[12rem_1fr] gap-y-1.5 text-sm">
            <Row k="Webhook" v={s.webhook_configured ? "configured" : "not configured"} />
          </dl>
          <p className="mt-2 text-xs text-muted">
            Set <span className="mono">CIPHERSIGHT_WEBHOOK_URL</span> to receive a JSON POST on each scan completion (<span className="mono">event: "scan.completed"</span>).
          </p>
        </Card>
        <Card title="Appearance">
          <fieldset>
            <legend className="label">Theme</legend>
            <div className="flex gap-4 text-sm">
              {(["system", "light", "dark"] as const).map((m) => (
                <label key={m} className="flex items-center gap-2">
                  <input type="radio" name="theme-setting" checked={theme === m} onChange={() => setTheme(m)} /> {m}
                </label>
              ))}
            </div>
          </fieldset>
        </Card>
        <Card title="Client preferences">
          <div className="space-y-4 text-sm">
            <div>
              <label className="label" htmlFor="pref-page-size">Default findings page size</label>
              <select
                id="pref-page-size"
                className="input mt-1"
                value={prefs.findingsPageSize}
                onChange={(e) => setPrefs({ findingsPageSize: Number(e.target.value) })}
              >
                {[10, 25, 50, 100].map((n) => (
                  <option key={n} value={n}>{n} per page</option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="pref-sort">Default findings sort</label>
              <select
                id="pref-sort"
                className="input mt-1"
                value={prefs.findingsSort}
                onChange={(e) => setPrefs({ findingsSort: e.target.value as FindingsSort })}
              >
                <option value="severity">Severity (critical → info)</option>
                <option value="date">Date (newest first)</option>
                <option value="algorithm">Algorithm (A → Z)</option>
              </select>
            </div>
            <fieldset>
              <legend className="label">Date display</legend>
              <div className="mt-1 flex gap-4">
                {([["relative", "Relative (3 days ago)"], ["absolute", "Absolute (2024-01-15)"]] as [DateFmt, string][]).map(([v, label]) => (
                  <label key={v} className="flex items-center gap-2">
                    <input type="radio" name="date-fmt" checked={prefs.dateFmt === v} onChange={() => setPrefs({ dateFmt: v })} />
                    {label}
                  </label>
                ))}
              </div>
            </fieldset>
          </div>
          <p className="mt-3 text-xs text-muted">Stored in this browser only. Affects display, not scan behaviour.</p>
        </Card>
      </div>
    </div>
  );
}

import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, apiSend } from "../api/client";
import type { Page, Policy, PolicyException, Rule } from "../api/types";
import { Card, ConfidenceBadge, Empty, ErrorState, Notice, Skeleton } from "../components/ui";
import { useLinkTo } from "../context/AppContext";
import { useApi, useDebounced } from "../hooks/useApi";
import { fmtDay, humanize } from "../lib/format";

const RULE_NOTES_KEY = "ciphersight.rule-notes";

function readRuleNotes(): Record<string, string> {
  try {
    const v = localStorage.getItem(RULE_NOTES_KEY);
    return v ? (JSON.parse(v) as Record<string, string>) : {};
  } catch { return {}; }
}

function RuleNote({ ruleId }: { ruleId: string }) {
  const [note, setNote] = useState(() => readRuleNotes()[ruleId] ?? "");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");

  const startEdit = () => { setDraft(note); setEditing(true); };
  const save = () => {
    const all = readRuleNotes();
    if (draft.trim()) all[ruleId] = draft.trim();
    else delete all[ruleId];
    try { localStorage.setItem(RULE_NOTES_KEY, JSON.stringify(all)); } catch { /* ignore */ }
    setNote(draft.trim());
    setEditing(false);
  };

  if (editing) {
    return (
      <div className="mt-2 space-y-1">
        <textarea
          className="input text-xs"
          rows={2}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="Local note (stored in this browser only)…"
          aria-label="Rule note"
        />
        <div className="flex gap-2">
          <button className="btn btn-primary py-0.5 text-xs" onClick={save}>Save note</button>
          <button className="btn py-0.5 text-xs" onClick={() => setEditing(false)}>Cancel</button>
        </div>
      </div>
    );
  }
  return (
    <button className="mt-1 text-xs text-accent hover:underline" onClick={startEdit}>
      {note ? <>Note: {note}</> : "+ Add local note"}
    </button>
  );
}

function Constraints({ c }: { c: Record<string, unknown> }) {
  const rows = Object.entries(c).filter(([, v]) => v !== "" && v !== null && v !== false && !(Array.isArray(v) && v.length === 0) && v !== 0);
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-sm sm:grid-cols-[14rem_1fr]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{humanize(k)}</dt>
          <dd className="mono break-all text-xs">{Array.isArray(v) ? v.join(", ") : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

function Exceptions({ policy, api, onRevoked }: { policy: Policy; api: PolicyException[]; onRevoked: () => void }) {
  const [err, setErr] = useState<string>();
  const [now] = useState(() => Date.now());
  const revoke = async (id: string) => {
    try {
      await apiSend("DELETE", `/api/v1/exceptions/${id}`);
      onRevoked();
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : String(x));
    }
  };
  const file = policy.exceptions ?? [];
  const mine = api.filter((e) => e.policy_id === policy.id);
  if (file.length + mine.length === 0) return <p className="text-sm text-muted">No exceptions.</p>;
  return (
    <div className="-mx-4 overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr>
            <th className="th">ID</th>
            <th className="th">Source</th>
            <th className="th">Match</th>
            <th className="th">Reason</th>
            <th className="th">Expires</th>
            <th className="th">State</th>
            <th className="th"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {file.map((e) => {
            const expired = new Date(e.expires).getTime() <= now;
            return (
              <tr key={e.id}>
                <td className="td mono text-xs">{e.id}</td>
                <td className="td text-xs">policy file</td>
                <td className="td mono text-xs">{[e.rule_id, e.path_glob, e.fingerprint].filter(Boolean).join(" · ")}</td>
                <td className="td">{e.reason}</td>
                <td className="td whitespace-nowrap">{e.expires}</td>
                <td className={`td text-xs ${expired ? "text-sev-high" : "text-ok"}`}>{expired ? "expired" : "active"}</td>
                <td className="td" />
              </tr>
            );
          })}
          {mine.map((e) => {
            const expired = e.expires_at ? new Date(e.expires_at).getTime() <= now : false;
            const state = e.revoked_at ? "revoked" : expired ? "expired" : "active";
            return (
              <tr key={e.id}>
                <td className="td mono text-xs">{e.id}</td>
                <td className="td text-xs">UI/API · {e.created_by}</td>
                <td className="td mono text-xs">{[e.rule_id, e.path_glob, e.fingerprint?.slice(0, 12)].filter(Boolean).join(" · ")}</td>
                <td className="td">{e.reason}</td>
                <td className="td whitespace-nowrap">{fmtDay(e.expires_at)}</td>
                <td className={`td text-xs ${state === "active" ? "text-ok" : "text-sev-high"}`}>{state}</td>
                <td className="td">
                  {state === "active" && (
                    <button className="btn btn-danger py-0.5 text-xs" onClick={() => revoke(e.id)}>
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {err && <div role="alert" className="px-4 text-sm text-sev-high">{err}</div>}
    </div>
  );
}

function RulesBrowser() {
  const { data, error, loading, reload } = useApi<{ items: Rule[]; rulepack_version: string }>("/api/v1/rules");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 150).toLowerCase();
  const items = useMemo(() => (data?.items ?? []).filter((r) => !dq || `${r.id} ${r.title} ${r.category} ${r.languages.join(" ")}`.toLowerCase().includes(dq)), [data, dq]);
  const link = useLinkTo();
  return (
    <Card title={`Rule pack ${data?.rulepack_version ?? ""}`} actions={<span className="text-xs text-muted">{data?.items.length ?? 0} rules · each has positive and negative tests</span>}>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading || !data ? (
        <Skeleton rows={4} />
      ) : (
        <>
          <label className="label" htmlFor="rule-q">
            Filter rules
          </label>
          <input id="rule-q" className="input mb-3" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="id, title, category, language" />
          <ul className="divide-y divide-border">
            {items.map((r) => (
              <li key={r.id}>
                <details className="py-2">
                  <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-sm">
                    <span className="mono text-xs">{r.id}</span>
                    <span className="font-medium">{r.title}</span>
                    <span className="text-xs text-muted">
                      {r.category} · {r.languages.join(", ")} · {r.matcher}
                    </span>
                    <ConfidenceBadge c={r.confidence} />
                  </summary>
                  <div className="mt-2 space-y-1 pl-4 text-sm">
                    <p>{r.description}</p>
                    <p>
                      <span className="text-muted">Remediation:</span> {r.remediation}
                    </p>
                    <p className="text-xs text-muted">
                      severity {r.severity} · PQC {r.pqc_status} · v{r.version} · {r.source} · {r.tests} inline tests
                    </p>
                    <ul className="text-xs">
                      {r.references.map((ref) => (
                        <li key={ref.url}>
                          <a className="text-accent hover:underline" href={ref.url} target="_blank" rel="noopener noreferrer">
                            {ref.title}
                          </a>{" "}
                          ({ref.status})
                        </li>
                      ))}
                    </ul>
                    <div className="flex flex-wrap items-center gap-3 pt-1">
                      <Link
                        to={link("/findings", { rule_id: r.id })}
                        className="text-xs text-accent hover:underline"
                      >
                        View findings →
                      </Link>
                      <RuleNote ruleId={r.id} />
                    </div>
                  </div>
                </details>
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

export default function Policies() {
  const pol = useApi<{ items: Policy[] }>("/api/v1/policies");
  const ex = useApi<Page<PolicyException>>("/api/v1/exceptions");
  const apiEx = (ex.data?.items ?? []).filter((e) => e.source === "api");
  const link = useLinkTo();
  return (
    <div className="space-y-4">
      <div>
        <div className="eyebrow">Govern / policies</div>
        <h1 className="text-xl font-semibold">Policies</h1>
        <p className="text-sm text-muted">Organisational policies decide what fails a gate. They are separate from the official standards cited by rules.</p>
      </div>
      <Notice>Built-in policies are opinionated defaults. Custom policies are loaded from YAML files (<code className="mono">--policies-dir</code>); see docs/policies.md.</Notice>
      {pol.error ? (
        <ErrorState error={pol.error} onRetry={pol.reload} />
      ) : !pol.data ? (
        <Skeleton rows={4} />
      ) : pol.data.items.length === 0 ? (
        <Empty title="No policies" />
      ) : (
        pol.data.items.map((p) => (
          <Card
            key={p.id}
            title={
              <span className="flex flex-wrap items-center gap-2">
                {p.name}
                <span className="rounded bg-surface-2 px-1.5 text-xs font-medium text-muted">{p.kind}</span>
                <span className="mono text-xs text-muted">
                  {p.id} v{p.version} · {p.source}
                </span>
              </span>
            }
            actions={
              <Link to={link("/findings", { status: "active" })} className="text-xs text-accent hover:underline">
                View violations →
              </Link>
            }
          >
            <p className="mb-3 text-sm text-muted">{p.description}</p>
            <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Constraints</h3>
            <Constraints c={p.constraints} />
            {p.notes && p.notes.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-muted">{p.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
            <h3 className="mb-1 mt-4 text-xs font-semibold uppercase tracking-wide text-muted">Exceptions (reason + expiry, audited)</h3>
            <Exceptions policy={p} api={apiEx} onRevoked={ex.reload} />
          </Card>
        ))
      )}
      <RulesBrowser />
    </div>
  );
}

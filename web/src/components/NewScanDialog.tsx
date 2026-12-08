import { useState, type FormEvent } from "react";
import { ApiError, apiSend } from "../api/client";
import type { Policy, Repository, Scan } from "../api/types";
import { useApp } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { Field, Modal } from "./ui";

export function NewScanDialog({ repo, open, onOpenChange }: { repo: Repository; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { reloadRunning, reloadRepos } = useApp();
  const refs = useApi<{ refs: string[] }>(open ? `/api/v1/repositories/${repo.id}/refs` : null);
  const policies = useApi<{ items: Policy[] }>(open ? "/api/v1/policies" : null);
  const [mode, setMode] = useState<"current" | "history">("current");
  const [ref, setRef] = useState(repo.default_ref);
  const [max, setMax] = useState(100);
  const [since, setSince] = useState("");
  const [policy, setPolicy] = useState("default");
  const [exclude, setExclude] = useState("");
  const [include, setInclude] = useState("");
  const [err, setErr] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(undefined);
    setBusy(true);
    const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);
    try {
      await apiSend<Scan>("POST", "/api/v1/scans", {
        repo_id: repo.id,
        mode,
        ref,
        max_commits: mode === "history" ? max : undefined,
        since: mode === "history" && since ? since : undefined,
        policy_id: policy,
        exclude_paths: lines(exclude),
        include_paths: lines(include),
      });
      reloadRunning();
      reloadRepos();
      onOpenChange(false);
    } catch (x) {
      setErr(x instanceof ApiError ? x : new ApiError(0, "error", String(x)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onOpenChange={onOpenChange} title={`New scan — ${repo.name}`} description="Scans run asynchronously; you can keep working while they progress." wide>
      <form onSubmit={submit}>
        <fieldset className="mb-3">
          <legend className="label">Scan mode</legend>
          <div className="flex flex-wrap gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="radio" name="mode" checked={mode === "current"} onChange={() => setMode("current")} /> Current snapshot (ref HEAD)
            </label>
            <label className={`flex items-center gap-2 ${repo.is_git ? "" : "opacity-50"}`}>
              <input type="radio" name="mode" disabled={!repo.is_git} checked={mode === "history"} onChange={() => setMode("history")} /> Git history (first-parent, limited)
            </label>
          </div>
          {!repo.is_git && <p className="mt-1 text-xs text-muted">History requires a Git repository.</p>}
        </fieldset>
        <div className="grid gap-x-4 sm:grid-cols-2">
          <Field label="Ref" htmlFor="scan-ref">
            <select id="scan-ref" className="input mono" value={ref} onChange={(e) => setRef(e.target.value)} disabled={!repo.is_git}>
              {(refs.data?.refs ?? [repo.default_ref]).map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Policy" htmlFor="scan-policy">
            <select id="scan-policy" className="input" value={policy} onChange={(e) => setPolicy(e.target.value)}>
              {(policies.data?.items ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.id})
                </option>
              ))}
            </select>
          </Field>
          {mode === "history" && (
            <>
              <Field label="Commit limit" htmlFor="scan-max" hint="Newest N first-parent commits.">
                <input id="scan-max" type="number" min={1} max={10000} className="input" value={max} onChange={(e) => setMax(Number(e.target.value))} />
              </Field>
              <Field label="Since (optional)" htmlFor="scan-since" hint="e.g. 2026-01-01">
                <input id="scan-since" className="input" value={since} onChange={(e) => setSince(e.target.value)} placeholder="YYYY-MM-DD" />
              </Field>
            </>
          )}
          <Field label="Exclude paths (one glob per line)" htmlFor="scan-exclude" hint="Defaults already exclude node_modules/, .git/, *.min.js …">
            <textarea id="scan-exclude" rows={3} className="input mono" value={exclude} onChange={(e) => setExclude(e.target.value)} placeholder={"vendor/\n**/*_gen.go"} />
          </Field>
          <Field label="Include paths (optional)" htmlFor="scan-include">
            <textarea id="scan-include" rows={3} className="input mono" value={include} onChange={(e) => setInclude(e.target.value)} placeholder="src/**" />
          </Field>
        </div>
        {err && (
          <div role="alert" className="mb-3 text-sm text-sev-high">
            {err.message}
          </div>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={() => onOpenChange(false)}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Queuing…" : "Start scan"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

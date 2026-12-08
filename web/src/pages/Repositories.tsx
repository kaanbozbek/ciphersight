import { NewScanDialog } from "../components/NewScanDialog";
import { useRef, useState, type FormEvent } from "react";
import { ApiError, apiSend, qs } from "../api/client";
import type { Page, Repository, Scan } from "../api/types";
import { ScanChanges } from "../components/ScanChanges";
import { ChangesIcon } from "../components/icons";
import { Card, Empty, ErrorState, Field, Modal, Notice, ProgressBar, Skeleton, StatusBadge } from "../components/ui";
import { useApp } from "../context/AppContext";
import { useApi } from "../hooks/useApi";
import { fmtDate, fmtDuration, relTime, shortSha } from "../lib/format";

function AddRepoDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { settings, reloadRepos, setRepoId } = useApp();
  const remoteOn = !!settings?.remote_import?.enabled;
  const [kind, setKind] = useState<"local" | "remote">("local");
  const [url, setUrl] = useState("");
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [ref, setRef] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const pathRef = useRef<HTMLInputElement>(null);

  const roots = settings?.workspace_roots ?? [];
  const activeRoot = roots.find((r) => path === r || path.startsWith(r.replace(/\/$/, "") + "/"));
  const hasBrowse = typeof window !== "undefined" && "showDirectoryPicker" in window;

  const pickRoot = (root: string) => {
    const sep = root.endsWith("/") ? "" : "/";
    const sub = activeRoot ? path.slice(activeRoot.length).replace(/^\/+/, "") : "";
    setPath(root + sep + sub);
    setTimeout(() => { const el = pathRef.current; if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); } }, 0);
  };

  const browseFolder = async () => {
    try {
      type DirHandle = { name: string };
      const picker = (window as Window & { showDirectoryPicker?: (o?: object) => Promise<DirHandle> }).showDirectoryPicker;
      if (!picker) return;
      const handle = await picker({ mode: "read" });
      const root = activeRoot ?? roots[0];
      if (root) setPath(root.replace(/\/$/, "") + "/" + handle.name);
    } catch { /* user cancelled */ }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(undefined);
    setBusy(true);
    try {
      const body = kind === "remote" ? { url, name: name || undefined } : { path, name: name || undefined, default_ref: ref || undefined };
      const r = await apiSend<Repository>("POST", "/api/v1/repositories", body);
      reloadRepos();
      setRepoId(r.id);
      onOpenChange(false);
      setPath("");
      setUrl("");
      setName("");
      setRef("");
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Add repository" description="Register a local repository under an allowed workspace root, or a read-only HTTPS remote. Code is read only; nothing is executed.">
      <form onSubmit={submit} noValidate>
        <fieldset className="mb-3">
          <legend className="mb-1 text-sm font-medium">Source</legend>
          <div className="flex flex-wrap gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="radio" name="repo-kind" checked={kind === "local"} onChange={() => { setKind("local"); setErr(undefined); }} /> Local repository
            </label>
            <label className={`flex items-center gap-2 ${remoteOn ? "" : "opacity-50"}`}>
              <input type="radio" name="repo-kind" disabled={!remoteOn} checked={kind === "remote"} onChange={() => { setKind("remote"); setErr(undefined); }} /> Remote (HTTPS, read-only)
            </label>
          </div>
        </fieldset>
        {kind === "local" ? (
          <>
            {roots.length > 0 && (
              <div className="mb-3">
                <p className="label mb-1.5">Workspace root</p>
                <div className="flex flex-wrap items-center gap-1.5">
                  {roots.map((root) => (
                    <button
                      key={root}
                      type="button"
                      onClick={() => pickRoot(root)}
                      className={`rounded border px-2 py-1 font-mono text-xs transition-colors ${
                        activeRoot === root
                          ? "border-accent bg-accent/10 text-accent"
                          : "border-border text-muted hover:border-accent hover:text-fg"
                      }`}
                    >
                      {root}
                    </button>
                  ))}
                  {hasBrowse && (
                    <button
                      type="button"
                      onClick={browseFolder}
                      className="btn text-xs"
                      title="Open a folder picker — the selected folder name will be appended to the active workspace root"
                    >
                      Browse folder…
                    </button>
                  )}
                </div>
                {hasBrowse && (
                  <p className="mt-1 text-xs text-muted">
                    Browse picks the folder name and appends it to the selected root. For nested paths, edit the field below.
                  </p>
                )}
              </div>
            )}
            <Field label="Local path" htmlFor="repo-path" error={err}>
              <input ref={pathRef} id="repo-path" className="input mono" required value={path} onChange={(e) => setPath(e.target.value)} placeholder={roots[0] ? `${roots[0].replace(/\/$/, "")}/my-service` : "/workspace/my-service"} aria-invalid={!!err} aria-describedby={err ? "repo-path-error" : undefined} />
            </Field>
          </>
        ) : (
          <Field
            label="Repository URL"
            htmlFor="repo-url"
            error={err}
            hint={<>HTTPS only, no credentials in the URL. Allowed hosts: {(settings?.remote_import.allowed_hosts ?? []).map((h) => <code key={h} className="mono mr-1">{h}</code>)}</>}
          >
            <input id="repo-url" className="input mono" required type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://git.example.com/team/service.git" aria-invalid={!!err} aria-describedby={err ? "repo-url-error" : "repo-url-hint"} />
          </Field>
        )}
        <Field label="Display name (optional)" htmlFor="repo-name">
          <input id="repo-name" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
        </Field>
        {kind === "local" && (
          <Field label="Default ref (optional)" htmlFor="repo-ref" hint="Branch, tag or commit; defaults to HEAD.">
            <input id="repo-ref" className="input mono" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="HEAD" />
          </Field>
        )}
        {kind === "remote" ? (
          <Notice>
            The repository is cloned bare (no checkout, no hooks) and scanned immediately. Updates are fetched before every scan.
            {" "}<strong>Private repos:</strong> add a PAT to the <code className="mono">git-credentials</code> file in the server's config directory, then restart.
            Format per line: <code className="mono">github.com  x-access-token  ghp_…</code>
          </Notice>
        ) : (
          !remoteOn && <Notice>Remote HTTPS import is disabled on this server. An administrator can enable it with <code className="mono">--remote-hosts</code>.</Notice>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className="btn" onClick={() => onOpenChange(false)}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || (kind === "local" ? !path : !url)}>
            {busy ? "Adding…" : "Add repository"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function ScanRow({ sc, onChanged }: { sc: Scan; onChanged: () => void }) {
  const active = sc.status === "running" || sc.status === "queued";
  const [err, setErr] = useState<string>();
  const cancel = async () => {
    try {
      await apiSend("POST", `/api/v1/scans/${sc.id}/cancel`);
      onChanged();
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : String(x));
    }
  };
  return (
    <li className="rounded-md border border-border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge s={sc.status} />
          <span className="font-medium">{sc.mode}</span>
          <span className="mono text-muted">{sc.ref}@{shortSha(sc.commit_sha)}</span>
          {sc.policy_result !== "none" && (
            <span className="text-xs">
              policy <StatusBadge s={sc.policy_result} />
            </span>
          )}
        </div>
        <div className="flex items-center gap-3 text-xs text-muted">
          <span>{fmtDate(sc.created_at)}</span>
          {sc.duration_ms > 0 && <span>{fmtDuration(sc.duration_ms)}</span>}
          {active && (
            <button className="btn btn-danger py-0.5 text-xs" onClick={cancel}>
              Cancel
            </button>
          )}
        </div>
      </div>
      {active && (
        <div className="mt-2 flex items-center gap-3 text-xs text-muted">
          <ProgressBar value={sc.progress} label={`Scan progress (${sc.phase})`} />
          <span className="w-28 shrink-0 text-right">
            {sc.phase} {Math.round(sc.progress * 100)}%
          </span>
        </div>
      )}
      {sc.status === "completed" && (
        <div className="mt-1 text-xs text-muted">
          {sc.counts.active} active · {sc.counts.new} new · {sc.counts.resolved} resolved · {sc.counts.reintroduced} reintroduced · {sc.counts.suppressed} suppressed
        </div>
      )}
      {sc.status === "failed" && (
        <details className="mt-1 text-xs">
          <summary className="cursor-pointer text-sev-high">Error details</summary>
          <pre className="mono mt-1 whitespace-pre-wrap text-muted">{sc.error}</pre>
        </details>
      )}
      {err && <div className="mt-1 text-xs text-sev-high">{err}</div>}
    </li>
  );
}

function CompactRepoRow({ repo, selected, onSelect, onShowChanges }: { repo: Repository; selected: boolean; onSelect: () => void; onShowChanges: () => void }) {
  const [scanOpen, setScanOpen] = useState(false);
  const { running } = useApp();
  const isRunning = running.some((s) => s.repo_id === repo.id);
  const sum = useApi<{ summary: { active: number; high_critical_classical: number; pqc_exposure: { vulnerable: number } } }>(`/api/v1/summary${qs({ repo_id: repo.id })}`, { poll: isRunning ? 3000 : false });
  return (
    <tr className={`hover:bg-surface-2 cursor-pointer transition-colors ${selected ? "ring-1 ring-inset ring-accent" : ""}`} onClick={onSelect} data-selected={selected}>
      <td className="td font-medium">
        <button className="text-left hover:underline" onClick={(e) => { e.stopPropagation(); onSelect(); }}>{repo.name}</button>
      </td>
      <td className="td mono text-muted text-xs truncate max-w-[180px]" title={repo.local_path}>{repo.local_path}</td>
      <td className="td text-xs">
        {repo.last_scan_at ? relTime(repo.last_scan_at) : "never"} {repo.last_scan_status && <StatusBadge s={repo.last_scan_status} />}
      </td>
      <td className="td tabular-nums text-xs">
        {sum.data?.summary.active ?? "—"} / <span className="text-sev-high">{sum.data?.summary.high_critical_classical ?? "—"}</span>
      </td>
      <td className="td tabular-nums text-xs">{sum.data?.summary.pqc_exposure.vulnerable ?? "—"}</td>
      <td className="td">
        <div className="flex gap-1" onClick={(e) => e.stopPropagation()}>
          <button className="btn btn-primary py-0.5 text-xs" onClick={() => setScanOpen(true)}>Scan</button>
          {repo.last_scan_id && <button className="btn px-2 py-0.5" title="What changed in the latest scan?" aria-label="What changed in the latest scan?" onClick={onShowChanges}><ChangesIcon size={13} /></button>}
        </div>
        <NewScanDialog repo={repo} open={scanOpen} onOpenChange={setScanOpen} />
      </td>
    </tr>
  );
}

function RepoCard({ repo, selected, onSelect, onShowChanges }: { repo: Repository; selected: boolean; onSelect: () => void; onShowChanges: () => void }) {
  const [scanOpen, setScanOpen] = useState(false);
  const { running } = useApp();
  const isRunning = running.some((s) => s.repo_id === repo.id);
  const sum = useApi<{ summary: { active: number; high_critical_classical: number; pqc_exposure: { vulnerable: number } } }>(`/api/v1/summary${qs({ repo_id: repo.id })}`, { poll: isRunning ? 3000 : false });
  const lastScan = useApi<Scan>(repo.last_scan_id ? `/api/v1/scans/${repo.last_scan_id}` : null, { poll: isRunning ? 3000 : false });
  const cov = lastScan.data?.coverage;
  return (
    <div className={`card p-4 ${selected ? "ring-2 ring-accent" : ""}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <button className="text-left font-semibold hover:underline" onClick={onSelect} aria-pressed={selected}>
            {repo.name}
          </button>
          <div className="mono truncate text-xs text-muted" title={repo.local_path}>
            {repo.local_path}
          </div>
          <div className="mt-1 text-xs text-muted">
            {repo.provider === "remote-https" ? "remote (read-only clone)" : repo.is_git ? "git" : "directory"} · ref <span className="mono">{repo.default_ref}</span>
            {repo.origin && <> · origin <span className="mono">{repo.origin}</span></>}
          </div>
        </div>
        <div className="flex gap-2">
          {repo.last_scan_id && (
            <button className="btn text-xs" title="What changed in the latest scan?" onClick={onShowChanges}>
              <ChangesIcon size={13} />
              Changes
            </button>
          )}
          <button className="btn btn-primary" onClick={() => setScanOpen(true)}>
            New scan
          </button>
        </div>
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
        <div>
          <dt className="text-muted">Last scan</dt>
          <dd>
            {repo.last_scan_at ? relTime(repo.last_scan_at) : "never"} {repo.last_scan_status && <StatusBadge s={repo.last_scan_status} />}
          </dd>
        </div>
        <div>
          <dt className="text-muted">Active / high+</dt>
          <dd className="tabular-nums">
            {sum.data?.summary.active ?? "—"} / <span className="text-sev-high">{sum.data?.summary.high_critical_classical ?? "—"}</span>
          </dd>
        </div>
        <div>
          <dt className="text-muted">PQC vulnerable</dt>
          <dd className="tabular-nums">{sum.data?.summary.pqc_exposure.vulnerable ?? "—"}</dd>
        </div>
        <div>
          <dt className="text-muted">Coverage (last scan)</dt>
          <dd>{cov ? `${cov.files_scanned}/${cov.files_seen} files · ${cov.unsupported_total} unsupported${cov.truncated ? " · truncated" : ""}` : "—"}</dd>
        </div>
      </dl>
      <NewScanDialog repo={repo} open={scanOpen} onOpenChange={setScanOpen} />
    </div>
  );
}

const PAGE_SIZE = 20;

export default function Repositories() {
  const { repos, reposLoading, reposError, reloadRepos, repoId, setRepoId, running } = useApp();
  const [addOpen, setAddOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [compact, setCompact] = useState(false);
  const [page, setPage] = useState(0);
  const [diffRepo, setDiffRepo] = useState<{ id: string; name: string } | null>(null);
  const scans = useApi<Page<Scan>>(`/api/v1/scans${qs({ repo_id: repoId, limit: 15 })}`, { poll: running.length ? 2000 : 10000 });

  const filtered = repos.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return r.name.toLowerCase().includes(q) || (r.local_path ?? "").toLowerCase().includes(q);
  });
  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);
  const paginated = filtered.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE);

  const handleSearch = (v: string) => { setSearch(v); setPage(0); };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <div className="eyebrow">Workspace / repositories</div>
          <h1 className="text-xl font-semibold">Repositories</h1>
          <p className="text-sm text-muted">Local repositories under allowed workspace roots. Select one to scope every page.</p>
        </div>
        <button className="btn btn-primary" onClick={() => setAddOpen(true)}>
          Add repository
        </button>
      </div>

      {repos.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input max-w-sm"
            placeholder="Search by name or path…"
            value={search}
            onChange={(e) => handleSearch(e.target.value)}
            aria-label="Search repositories"
          />
          {search && (
            <span className="text-sm text-muted">{filtered.length} of {repos.length}</span>
          )}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-sm text-muted">{repos.length} repo{repos.length !== 1 ? "s" : ""}</span>
            <button
              className={`btn px-2 py-1 text-xs ${compact ? "bg-accent text-accent-fg border-transparent" : ""}`}
              onClick={() => setCompact((c) => !c)}
              title="Toggle compact list view"
            >
              {compact ? "⊟ Compact" : "⊞ Cards"}
            </button>
          </div>
        </div>
      )}

      {reposError ? (
        <ErrorState error={reposError} onRetry={reloadRepos} />
      ) : reposLoading && repos.length === 0 ? (
        <Skeleton rows={3} />
      ) : repos.length === 0 ? (
        <Card>
          <Empty title="No repositories" action={<button className="btn btn-primary" onClick={() => setAddOpen(true)}>Add repository</button>}>
            Add a local Git repository or directory to start discovering cryptography.
          </Empty>
        </Card>
      ) : filtered.length === 0 ? (
        <Card>
          <Empty title="No results">No repositories match "{search}".</Empty>
        </Card>
      ) : compact ? (
        <Card>
          <table className="w-full text-sm">
            <thead>
              <tr>
                <th className="th" scope="col">Name</th>
                <th className="th" scope="col">Path</th>
                <th className="th" scope="col">Last scan</th>
                <th className="th" scope="col">Active / high+</th>
                <th className="th" scope="col">PQC vuln.</th>
                <th className="th" scope="col"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {paginated.map((r) => (
                <CompactRepoRow key={r.id} repo={r} selected={r.id === repoId} onSelect={() => setRepoId(r.id === repoId ? "" : r.id)} onShowChanges={() => setDiffRepo({ id: r.id, name: r.name })} />
              ))}
            </tbody>
          </table>
        </Card>
      ) : (
        <div className="grid gap-3 xl:grid-cols-2">
          {paginated.map((r) => (
            <RepoCard key={r.id} repo={r} selected={r.id === repoId} onSelect={() => setRepoId(r.id === repoId ? "" : r.id)} onShowChanges={() => setDiffRepo({ id: r.id, name: r.name })} />
          ))}
        </div>
      )}

      {totalPages > 1 && (
        <div className="flex items-center justify-center gap-2 text-sm">
          <button className="btn" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>← Prev</button>
          <span className="text-muted">Page {page + 1} / {totalPages}</span>
          <button className="btn" disabled={page >= totalPages - 1} onClick={() => setPage((p) => p + 1)}>Next →</button>
        </div>
      )}

      <Card title={`Scans${repoId ? "" : " (all repositories)"}`}>
        {scans.error ? (
          <ErrorState error={scans.error} onRetry={scans.reload} />
        ) : !scans.data ? (
          <Skeleton rows={3} />
        ) : scans.data.items.length === 0 ? (
          <Empty title="No scans yet">Start a scan from a repository card.</Empty>
        ) : (
          <ul className="space-y-2" aria-live="polite">
            {scans.data.items.map((s) => (
              <ScanRow key={s.id} sc={s} onChanged={scans.reload} />
            ))}
          </ul>
        )}
      </Card>
      <AddRepoDialog open={addOpen} onOpenChange={setAddOpen} />
      <ScanChanges repoId={diffRepo?.id ?? null} repoName={diffRepo?.name} onClose={() => setDiffRepo(null)} />
    </div>
  );
}

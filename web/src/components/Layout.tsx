import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { setToken } from "../api/client";
import { useApp, useLinkTo } from "../context/AppContext";
import { t, type MessageKey } from "../i18n";
import { relTime } from "../lib/format";
import { Boxes, ChevronDown, FileBarChart, FileCheck2, Gauge, GitBranch, HardDrive, History, LayoutDashboard, Menu, Monitor, Moon, Settings2, ShieldAlert, ShieldCheck, Sun, Waypoints, type LucideIcon } from "lucide-react";
import { Drawer, Field, Modal } from "./ui";

const groups: { label: string; items: { to: string; key: MessageKey; icon: LucideIcon }[] }[] = [
  { label: "Workspace", items: [
    { to: "/", key: "nav.overview", icon: LayoutDashboard },
    { to: "/repositories", key: "nav.repositories", icon: HardDrive },
    { to: "/findings", key: "nav.findings", icon: ShieldAlert },
    { to: "/inventory", key: "nav.inventory", icon: Boxes },
  ] },
  { label: "Investigate", items: [
    { to: "/timeline", key: "nav.timeline", icon: History },
    { to: "/migration", key: "nav.migration", icon: Waypoints },
    { to: "/risk-matrix", key: "nav.risk_matrix", icon: Gauge },
  ] },
  { label: "Govern", items: [
    { to: "/policies", key: "nav.policies", icon: FileCheck2 },
    { to: "/reports", key: "nav.reports", icon: FileBarChart },
    { to: "/settings", key: "nav.settings", icon: Settings2 },
  ] },
];
const nav = groups.flatMap(group => group.items);

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const link = useLinkTo();
  const { settings, reposError, reposLoading } = useApp();
  return <>
    <div className="brand-row">
      <span className="brand-mark"><ShieldCheck size={22} /></span>
      <div><div className="brand-name">{t("app.name")}</div><div className="brand-subtitle">{t("app.tagline")}</div></div>
    </div>
    <Link className="workspace-switcher" to={link("/settings")} onClick={onNavigate}>
      <span className="workspace-avatar">CS</span>
      <span className="workspace-copy"><span>Security workspace</span><strong>Local workspace</strong></span>
      <Settings2 size={16} />
    </Link>
    <nav className="main-nav" aria-label="Main navigation">
      {groups.map(group => <div className="nav-group" key={group.label}>
        <div className="nav-label">{group.label}</div>
        {group.items.map(({ to, key, icon: Icon }) => <NavLink key={to} to={link(to)} end onClick={onNavigate}
          className={({ isActive }) => "nav-item" + (isActive ? " active" : "")}>
          <Icon size={19} /><span>{t(key)}</span>
        </NavLink>)}
      </div>)}
    </nav>
    <div className="sidebar-bottom">
      <div className="system-status"><span className={"status-dot" + (reposError || reposLoading ? " pending" : "")} />
        {reposError ? "Scanner unavailable" : reposLoading ? "Connecting…" : "Scanner online"}
      </div>
      {settings && <div className="version-label">v{settings.version} · rules {settings.rulepack_version}</div>}
      {settings?.demo_mode && <div className="mt-1 text-xs text-amber-300">Demo mode · synthetic data</div>}
    </div>
  </>;
}

function Breadcrumb() {
  const loc = useLocation();
  const link = useLinkTo();
  const seg = loc.pathname.split("/").filter(Boolean)[0] ?? "";
  const item = nav.find((n) => n.to === `/${seg}`) ?? nav[0];
  return (
    <nav aria-label="Breadcrumb" className="min-w-0 text-sm">
      <ol className="flex items-center gap-1.5 text-muted">
        <li>
          <Link to={link("/")} className="hover:text-fg">
            {t("app.name")}
          </Link>
        </li>
        <li aria-hidden>/</li>
        <li aria-current="page" className="truncate font-medium text-fg">
          {t(item.key)}
        </li>
      </ol>
    </nav>
  );
}

function RepoSelector() {
  const { repos, repoId, setRepoId, repo } = useApp();
  return (
    <div className="flex min-w-0 items-center gap-2">
      <label htmlFor="global-repo" className="sr-only">
        Repository
      </label>
      <div className="topbar-select"><GitBranch size={15} /><select id="global-repo" value={repoId} onChange={(e) => setRepoId(e.target.value)}>
        <option value="">{t("repo.all")}</option>
        {repos.map((r) => (
          <option key={r.id} value={r.id}>
            {r.name}
          </option>
        ))}
      </select><ChevronDown size={14} /></div>
      {repo && (
        <span className="hidden whitespace-nowrap text-xs text-muted lg:inline" title={repo.local_path}>
          ref <span className="mono">{repo.default_ref}</span> · {t("repo.lastScan")}: {repo.last_scan_at ? relTime(repo.last_scan_at) : t("repo.never")}
        </span>
      )}
    </div>
  );
}

function ThemeToggle() {
  const { theme, setTheme } = useApp();
  const order = ["light", "dark", "system"] as const;
  const next = order[(order.indexOf(theme) + 1) % order.length];
  const Icon = theme === "system" ? Monitor : theme === "dark" ? Moon : Sun;
  const label = `Theme: ${t(`theme.${theme}` as MessageKey)}. Switch to ${t(`theme.${next}` as MessageKey)}`;
  return <button type="button" className="icon-button" onClick={() => setTheme(next)} aria-label={label} title={label}><Icon size={17} /></button>;
}

function SyncLabel() {
  const { repos, repo } = useApp();
  const times = (repo ? [repo] : repos).map(r => r.last_scan_at).filter((v): v is string => Boolean(v)).sort();
  const last = times[times.length - 1];
  return <span className="sync-label" title={last ? new Date(last).toLocaleString() : undefined}>
    <span className={"status-dot" + (last ? "" : " pending")} />{last ? `Synced ${relTime(last)}` : "Not scanned yet"}
  </span>;
}

function RunningIndicator() {
  const { running } = useApp();
  const link = useLinkTo();
  if (running.length === 0) return null;
  return (
    <Link to={link("/repositories")} className="hidden items-center gap-1.5 rounded-full bg-accent/10 px-2.5 py-1 text-xs font-medium text-accent sm:inline-flex" aria-live="polite">
      <span aria-hidden className="h-2 w-2 animate-pulse rounded-full bg-accent" />
      {running.length} {t("scan.inProgress")}
    </Link>
  );
}

function TokenDialog() {
  const [open, setOpen] = useState(false);
  const [val, setVal] = useState("");
  useEffect(() => {
    const fn = () => setOpen(true);
    window.addEventListener("ciphersight:unauthorized", fn);
    return () => window.removeEventListener("ciphersight:unauthorized", fn);
  }, []);
  return (
    <Modal open={open} onOpenChange={setOpen} title="API token required" description="This CipherSight server requires a bearer token. It is kept in session storage for this tab only.">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setToken(val.trim());
          window.location.reload();
        }}
      >
        <Field label="API token" htmlFor="token">
          <input id="token" type="password" autoComplete="off" className="input" value={val} onChange={(e) => setVal(e.target.value)} required />
        </Field>
        <button className="btn btn-primary" type="submit">
          Save and reload
        </button>
      </form>
    </Modal>
  );
}

export function Layout({ children }: { children?: ReactNode }) {
  const [menu, setMenu] = useState(false);
  return (
    <div className="app-shell">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-surface focus:p-2">
        Skip to content
      </a>
      <aside className="desktop-sidebar sidebar"><Sidebar /></aside>
      <Drawer open={menu} onOpenChange={setMenu} title="Menu" side="left">
        <div className="sidebar mobile-sidebar"><Sidebar onNavigate={() => setMenu(false)} /></div>
      </Drawer>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="topbar">
          <button className="btn px-2 mobile-menu" onClick={() => setMenu(true)} aria-label="Open navigation menu">
            <Menu size={18} />
          </button>
          <Breadcrumb />
          <div className="ml-auto flex min-w-0 flex-wrap items-center gap-2">
            <RunningIndicator />
            <RepoSelector />
            <SyncLabel />
            <ThemeToggle />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="page-wrap">
          {children ?? <Outlet />}
        </main>
      </div>
      <TokenDialog />
    </div>
  );
}

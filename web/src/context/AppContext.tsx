/* eslint-disable react-refresh/only-export-components */
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { Page, Repository, Scan, Settings } from "../api/types";

type ThemeMode = "system" | "light" | "dark";

export type FindingsSort = "severity" | "date" | "algorithm";
export type DateFmt = "relative" | "absolute";

export interface Prefs {
  findingsPageSize: number;
  findingsSort: FindingsSort;
  dateFmt: DateFmt;
}

const DEFAULT_PREFS: Prefs = { findingsPageSize: 25, findingsSort: "severity", dateFmt: "relative" };

function readPrefs(): Prefs {
  try {
    const v = localStorage.getItem("ciphersight.prefs");
    if (v) return { ...DEFAULT_PREFS, ...(JSON.parse(v) as Partial<Prefs>) };
  } catch { /* ignore */ }
  return DEFAULT_PREFS;
}

interface AppCtx {
  theme: ThemeMode;
  resolvedTheme: "light" | "dark";
  setTheme: (t: ThemeMode) => void;
  prefs: Prefs;
  setPrefs: (p: Partial<Prefs>) => void;
  repos: Repository[];
  reposLoading: boolean;
  reposError?: Error;
  reloadRepos: () => void;
  repoId: string; // "" = all
  setRepoId: (id: string) => void;
  repo?: Repository;
  running: Scan[];
  reloadRunning: () => void;
  settings?: Settings;
}

const Ctx = createContext<AppCtx | null>(null);

function readTheme(): ThemeMode {
  try {
    const v = localStorage.getItem("ciphersight.theme");
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    /* ignore */
  }
  return "light";
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(readTheme);
  const [systemDark, setSystemDark] = useState(() => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false);
  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!mq) return;
    const fn = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener("change", fn);
    return () => mq.removeEventListener("change", fn);
  }, []);
  const resolvedTheme = theme === "system" ? (systemDark ? "dark" : "light") : theme;
  useEffect(() => {
    document.documentElement.classList.toggle("dark", resolvedTheme === "dark");
  }, [resolvedTheme]);
  const setTheme = useCallback((t: ThemeMode) => {
    setThemeState(t);
    try { localStorage.setItem("ciphersight.theme", t); } catch { /* ignore */ }
  }, []);

  const [prefs, setPrefsState] = useState<Prefs>(readPrefs);
  const setPrefs = useCallback((p: Partial<Prefs>) => {
    setPrefsState((prev) => {
      const next = { ...prev, ...p };
      try { localStorage.setItem("ciphersight.prefs", JSON.stringify(next)); } catch { /* ignore */ }
      return next;
    });
  }, []);

  const [params, setParams] = useSearchParams();
  const repoId = params.get("repo") ?? "";
  const setRepoId = useCallback(
    (id: string) => {
      const p = new URLSearchParams(params);
      if (id) p.set("repo", id);
      else p.delete("repo");
      p.delete("offset");
      setParams(p);
    },
    [params, setParams],
  );

  const repos = useApi<Page<Repository>>("/api/v1/repositories", { poll: 15000 });
  const runningApi = useApi<Page<Scan>>("/api/v1/scans?status=running&limit=20", { poll: 2500 });
  const queuedApi = useApi<Page<Scan>>("/api/v1/scans?status=queued&limit=20", { poll: 2500 });
  const settings = useApi<Settings>("/api/v1/meta");
  const running = useMemo(() => [...(runningApi.data?.items ?? []), ...(queuedApi.data?.items ?? [])], [runningApi.data, queuedApi.data]);
  const { reload: r1 } = runningApi;
  const { reload: r2 } = queuedApi;
  const reloadRunning = useCallback(() => {
    r1();
    r2();
  }, [r1, r2]);

  const value = useMemo<AppCtx>(
    () => ({
      theme,
      resolvedTheme,
      setTheme,
      prefs,
      setPrefs,
      repos: repos.data?.items ?? [],
      reposLoading: repos.loading,
      reposError: repos.error,
      reloadRepos: repos.reload,
      repoId,
      setRepoId,
      repo: repos.data?.items.find((r) => r.id === repoId),
      running,
      reloadRunning,
      settings: settings.data,
    }),
    [theme, resolvedTheme, setTheme, prefs, setPrefs, repos.data, repos.loading, repos.error, repos.reload, repoId, setRepoId, running, reloadRunning, settings.data],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp(): AppCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useApp outside AppProvider");
  return c;
}

/** Builds a link that preserves the global repository selection. */
export function useLinkTo() {
  const { repoId } = useApp();
  return useCallback(
    (path: string, extra?: Record<string, string>) => {
      const p = new URLSearchParams(extra);
      if (repoId) p.set("repo", repoId);
      const s = p.toString();
      return s ? `${path}?${s}` : path;
    },
    [repoId],
  );
}

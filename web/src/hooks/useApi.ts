import { useCallback, useEffect, useRef, useState } from "react";
import { apiGet } from "../api/client";

export interface ApiState<T> {
  data: T | undefined;
  error: Error | undefined;
  loading: boolean;
  reload: () => void;
}

/** Fetches `path` (null = skip). Optional polling interval in ms; polling continues while `poll` is truthy. */
export function useApi<T>(path: string | null, opts?: { poll?: number | false }): ApiState<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<Error>();
  const [loading, setLoading] = useState<boolean>(!!path);
  const [tick, setTick] = useState(0);
  const lastPath = useRef<string | null>(null);

  useEffect(() => {
    if (!path) {
      setLoading(false);
      return;
    }
    const ctrl = new AbortController();
    const isNewPath = lastPath.current !== path;
    lastPath.current = path;
    if (isNewPath) setLoading(true);
    apiGet<T>(path, ctrl.signal)
      .then((d) => {
        setData(d);
        setError(undefined);
      })
      .catch((e: Error) => {
        if (e.name !== "AbortError") setError(e);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [path, tick]);

  const poll = opts?.poll;
  useEffect(() => {
    if (!path || !poll) return;
    const id = window.setInterval(() => setTick((t) => t + 1), poll);
    return () => window.clearInterval(id);
  }, [path, poll]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

/** Debounces a value. */
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return v;
}

/** Reads a CSS custom property (re-evaluated when the theme class changes). */
export function useCssVar(name: string, themeKey: string): string {
  const [v, setV] = useState("");
  useEffect(() => {
    setV(getComputedStyle(document.documentElement).getPropertyValue(name).trim());
  }, [name, themeKey]);
  return v;
}

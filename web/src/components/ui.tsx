import * as Dialog from "@radix-ui/react-dialog";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Confidence, Lifecycle, PQCStatus, Severity } from "../api/types";
import { t } from "../i18n";
import { humanize } from "../lib/format";
import { EmptyIcon, XIcon } from "./icons";

const sevClass: Record<string, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  info: "text-sev-info",
  unknown: "text-sev-unknown",
};

export function SeverityBadge({ s }: { s: Severity | string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border border-current px-2 py-0.5 text-xs font-semibold ${sevClass[s] ?? "text-muted"}`}>
      <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-current" />
      {s}
    </span>
  );
}

const pqcClass: Record<string, string> = {
  vulnerable: "text-sev-high",
  resistant_candidate: "text-ok",
  not_applicable: "text-sev-info",
  unknown: "text-sev-unknown",
  mixed: "text-sev-medium",
};
const pqcLabel: Record<string, string> = {
  vulnerable: "PQC vulnerable",
  resistant_candidate: "PQC resistant candidate",
  not_applicable: "PQC n/a",
  unknown: "PQC unknown",
  mixed: "PQC mixed",
};

export function PQCBadge({ s, short }: { s: PQCStatus | string; short?: boolean }) {
  return (
    <span className={`inline-flex rounded-md bg-surface-2 px-1.5 py-0.5 text-xs font-medium ${pqcClass[s] ?? "text-muted"}`} title={pqcLabel[s] ?? s}>
      {short ? humanize(s) : (pqcLabel[s] ?? s)}
    </span>
  );
}

export function ConfidenceBadge({ c }: { c: Confidence | string }) {
  const bars = c === "high" ? 3 : c === "medium" ? 2 : 1;
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted" title={`${c} confidence`}>
      <span aria-hidden className="inline-flex items-end gap-px">
        {[1, 2, 3].map((i) => (
          <span key={i} className={`w-1 rounded-sm ${i <= bars ? "bg-accent" : "bg-border"}`} style={{ height: 4 + i * 3 }} />
        ))}
      </span>
      {c}
    </span>
  );
}

const lcClass: Record<string, string> = {
  new: "bg-accent/15 text-accent",
  existing: "bg-surface-2 text-muted",
  resolved: "bg-ok/15 text-ok",
  reintroduced: "bg-sev-high/15 text-sev-high",
  suppressed: "bg-sev-unknown/15 text-sev-unknown",
};

export function LifecycleBadge({ l }: { l: Lifecycle | string }) {
  return <span className={`inline-flex rounded-md px-1.5 py-0.5 text-xs font-medium ${lcClass[l] ?? "bg-surface-2"}`}>{l}</span>;
}

export function StatusBadge({ s }: { s: string }) {
  const cls: Record<string, string> = {
    completed: "text-ok",
    running: "text-accent",
    queued: "text-muted",
    failed: "text-sev-high",
    cancelled: "text-sev-info",
    pass: "text-ok",
    fail: "text-sev-high",
  };
  return <span className={`text-xs font-semibold uppercase tracking-wide ${cls[s] ?? "text-muted"}`}>{s}</span>;
}

export function Card({ title, actions, children, className = "", id }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; id?: string }) {
  return (
    <section className={`card min-w-0 ${className}`} aria-labelledby={id}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
          {title && (
            <h2 id={id} className="text-sm font-semibold">
              {title}
            </h2>
          )}
          {actions}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Kpi({ label, value, sub, to, tone }: { label: string; value: ReactNode; sub?: ReactNode; to?: string; tone?: string }) {
  const body = (
    <>
      <div className="text-xs font-medium text-muted">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${tone ?? ""}`}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-muted">{sub}</div>}
    </>
  );
  return to ? (
    <Link to={to} className="card block p-4 transition-colors hover:border-accent" aria-label={`${label}: ${typeof value === "number" ? value : ""}`}>
      {body}
    </Link>
  ) : (
    <div className="card p-4">{body}</div>
  );
}

export function Loading({ label = t("state.loading") }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="flex items-center gap-2 p-6 text-sm text-muted">
      <span aria-hidden className="h-4 w-4 animate-spin rounded-full border-2 border-border border-t-accent" />
      {label}
    </div>
  );
}

export function Skeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div role="status" aria-label={t("state.loading")} className="space-y-2 p-2">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-8 animate-pulse rounded bg-surface-2" />
      ))}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-start gap-2 rounded-md border border-sev-high/40 bg-sev-high/5 p-4 text-sm">
      <div className="font-semibold text-sev-high">{t("state.error")}</div>
      <div className="text-muted">{error.message}</div>
      {onRetry && (
        <button className="btn" onClick={onRetry}>
          {t("state.retry")}
        </button>
      )}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      <EmptyIcon size={40} className="text-muted opacity-30" />
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-sm text-muted">{children}</div>}
      {action}
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "danger"; children: ReactNode }) {
  const c = tone === "warn" ? "border-sev-medium/50 bg-sev-medium/5" : tone === "danger" ? "border-sev-high/50 bg-sev-high/5" : "border-accent/40 bg-accent/5";
  return (
    <div role={tone === "info" ? "note" : "alert"} className={`rounded-md border-l-4 border ${c} px-3 py-2 text-sm`}>
      {children}
    </div>
  );
}

export function Pagination({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (o: number) => void }) {
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center justify-between gap-2 px-1 py-2 text-sm text-muted">
      <span>
        {total === 0 ? "0 results" : `${offset + 1}–${Math.min(offset + limit, total)} of ${total}`}
      </span>
      <span className="flex items-center gap-2">
        <button className="btn" disabled={page <= 1} onClick={() => onChange(Math.max(0, offset - limit))} aria-label="Previous page">
          ← Prev
        </button>
        <span aria-live="polite">
          Page {page} / {pages}
        </span>
        <button className="btn" disabled={page >= pages} onClick={() => onChange(offset + limit)} aria-label="Next page">
          Next →
        </button>
      </span>
    </nav>
  );
}

export function Modal({ open, onOpenChange, title, description, children, wide }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; description?: string; children: ReactNode; wide?: boolean }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="cs-overlay fixed inset-0 z-40 bg-black/40" />
        <Dialog.Content className={`cs-modal-content card fixed left-1/2 top-1/2 z-50 max-h-[90vh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto p-5 shadow-xl ${wide ? "max-w-2xl" : "max-w-lg"}`}>
          <div className="mb-3 flex items-start justify-between gap-4">
            <div>
              <Dialog.Title className="text-base font-semibold">{title}</Dialog.Title>
              {description ? <Dialog.Description className="mt-1 text-sm text-muted">{description}</Dialog.Description> : <Dialog.Description className="sr-only">{title}</Dialog.Description>}
            </div>
            <Dialog.Close className="btn px-2" aria-label="Close">
              <XIcon size={14} />
            </Dialog.Close>
          </div>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Drawer({ open, onOpenChange, title, children, side = "right" }: { open: boolean; onOpenChange: (o: boolean) => void; title: ReactNode; children: ReactNode; side?: "right" | "left" }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="cs-overlay fixed inset-0 z-40 bg-black/40" />
        <Dialog.Content
          className={`cs-drawer-${side} fixed top-0 z-50 flex h-full flex-col bg-surface shadow-xl ${side === "right" ? "right-0 w-full max-w-2xl border-l" : "left-0 w-72 border-r"} border-border`}
        >
          <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-3">
            <Dialog.Title className="min-w-0 text-base font-semibold">{title}</Dialog.Title>
            <Dialog.Description className="sr-only">Details panel</Dialog.Description>
            <Dialog.Close className="btn px-2" aria-label="Close panel">
              <XIcon size={14} />
            </Dialog.Close>
          </div>
          <div className="flex-1 overflow-y-auto">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Field({ label, htmlFor, error, hint, children }: { label: string; htmlFor: string; error?: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="mb-3">
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
      {hint && !error && (
        <p id={`${htmlFor}-hint`} className="mt-1 text-xs text-muted">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${htmlFor}-error`} role="alert" className="mt-1 text-xs font-medium text-sev-high">
          {error}
        </p>
      )}
    </div>
  );
}

export function List({ items }: { items?: string[] | null }) {
  if (!items || items.length === 0) return null;
  return (
    <ul className="ml-4 list-disc space-y-1 text-sm">
      {items.map((x, i) => (
        <li key={i}>{x}</li>
      ))}
    </ul>
  );
}

export function ProgressBar({ value, label }: { value: number; label: string }) {
  const pct = Math.round(Math.max(0, Math.min(1, value)) * 100);
  return (
    <div className="w-full">
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2" role="progressbar" aria-label={label} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <div className="h-full rounded-full bg-accent transition-all" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

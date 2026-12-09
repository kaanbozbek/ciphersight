import { Link } from "react-router-dom";
import type { Finding, Page, Scan } from "../api/types";
import { qs } from "../api/client";
import { useApi } from "../hooks/useApi";
import { algLabel, relTime, shortSha } from "../lib/format";
import { ConfidenceBadge, Drawer, Empty, ErrorState, PQCBadge, SeverityBadge, Skeleton } from "./ui";
import { useLinkTo } from "../context/AppContext";

function FindingRow({ f, tone }: { f: Finding; tone: "new" | "resolved" }) {
  return (
    <div className={`flex items-start gap-2 rounded-md border px-3 py-2 text-sm ${tone === "new" ? "border-red-200 bg-red-50 dark:border-red-800 dark:bg-red-950/30" : "border-green-200 bg-green-50 dark:border-green-800 dark:bg-green-950/30"}`}>
      <span className="mt-0.5 shrink-0 text-xs font-semibold uppercase tracking-wide">{tone === "new" ? "NEW" : "FIXED"}</span>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge s={f.severity} />
          <PQCBadge s={f.pqc_status} short />
          <span className="font-medium">{algLabel(f)}</span>
          {f.parameter && <span className="text-xs text-muted">{f.parameter}</span>}
        </div>
        <div className="mono mt-0.5 truncate text-xs text-muted">{f.location.path}:{f.location.line}</div>
      </div>
      <div className="ml-auto shrink-0">
        <ConfidenceBadge c={f.confidence} />
      </div>
    </div>
  );
}

function ScanSummaryRow({ scan, label }: { scan: Scan; label: string }) {
  return (
    <div className="rounded-md border border-border p-3 text-sm">
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="font-semibold">{label}</span>
        <span className="mono text-xs text-muted">{shortSha(scan.commit_sha)}</span>
      </div>
      <div className="flex flex-wrap gap-3 text-xs text-muted">
        <span>Active: <strong>{scan.counts.active}</strong></span>
        <span className="text-green-600 dark:text-green-400">+{scan.counts.new} new</span>
        <span className="text-red-600 dark:text-red-400">−{scan.counts.resolved} resolved</span>
        <span className="text-muted">{relTime(scan.created_at)}</span>
      </div>
    </div>
  );
}

interface Props {
  repoId: string | null;
  repoName?: string;
  onClose: () => void;
}

export function ScanChanges({ repoId, repoName, onClose }: Props) {
  const link = useLinkTo();
  const { data: scansData, loading: scansLoading, error: scansError } =
    useApi<{ items: Scan[]; total: number }>(
      repoId ? `/api/v1/scans${qs({ repo_id: repoId, status: "completed", limit: 2 })}` : null
    );
  const { data: newData, loading: newLoading } =
    useApi<Page<Finding>>(
      repoId ? `/api/v1/findings${qs({ repo_id: repoId, status: "new", limit: 50, sort: "severity", order: "desc" })}` : null
    );
  const { data: reintroData } =
    useApi<Page<Finding>>(
      repoId ? `/api/v1/findings${qs({ repo_id: repoId, status: "reintroduced", limit: 20, sort: "severity", order: "desc" })}` : null
    );

  const scans = scansData?.items ?? [];
  const latest = scans[0];
  const previous = scans[1];
  const newFindings = newData?.items ?? [];
  const reintroFindings = reintroData?.items ?? [];

  const isLoading = scansLoading || newLoading;

  return (
    <Drawer
      open={!!repoId}
      onOpenChange={(o) => { if (!o) onClose(); }}
      title={<span>What changed? <span className="text-sm font-normal text-muted">{repoName}</span></span>}
    >
      {scansError ? (
        <div className="p-5"><ErrorState error={scansError} /></div>
      ) : isLoading ? (
        <Skeleton rows={6} />
      ) : scans.length === 0 ? (
        <div className="p-5">
          <Empty title="No completed scans yet">Run a scan from the Repositories page first.</Empty>
        </div>
      ) : (
        <div className="space-y-4 p-5">
          {/* Scan comparison header */}
          <div className="space-y-2">
            {latest && <ScanSummaryRow scan={latest} label="Latest scan" />}
            {previous && <ScanSummaryRow scan={previous} label="Previous scan" />}
            {!previous && (
              <p className="text-xs text-muted">Only one scan available — run another scan to compare.</p>
            )}
          </div>

          {/* New findings */}
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">
                New findings ({newData?.total ?? 0})
              </h3>
              {(newData?.total ?? 0) > 50 && (
                <Link to={link("/findings", { repo: repoId ?? "", status: "new" })} className="text-xs text-accent hover:underline">
                  View all →
                </Link>
              )}
            </div>
            {newFindings.length === 0 ? (
              <p className="text-sm text-green-600 dark:text-green-400">No new findings in the latest scan.</p>
            ) : (
              <div className="space-y-1.5">
                {newFindings.map((f) => <FindingRow key={f.id} f={f} tone="new" />)}
              </div>
            )}
          </div>

          {/* Reintroduced */}
          {reintroFindings.length > 0 && (
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
                Reintroduced ({reintroFindings.length})
              </h3>
              <div className="space-y-1.5">
                {reintroFindings.map((f) => <FindingRow key={f.id} f={f} tone="new" />)}
              </div>
            </div>
          )}

          {/* Resolved summary */}
          {latest && latest.counts.resolved > 0 && (
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
                Resolved ({latest.counts.resolved})
              </h3>
              <p className="text-sm text-green-600 dark:text-green-400">
                {latest.counts.resolved} finding{latest.counts.resolved !== 1 ? "s" : ""} no longer detected.{" "}
                <Link to={link("/findings", { repo: repoId ?? "", status: "historical" })} className="text-accent hover:underline">
                  View resolved →
                </Link>
              </p>
            </div>
          )}

          <div className="border-t border-border pt-3">
            <Link
              to={link("/findings", { repo: repoId ?? "" })}
              className="btn btn-primary text-xs"
            >
              View all findings →
            </Link>
          </div>
        </div>
      )}
    </Drawer>
  );
}

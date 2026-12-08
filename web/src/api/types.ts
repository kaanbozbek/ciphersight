// API types mirroring internal/domain and internal/report (see internal/api/openapi.yaml).

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export type PQCStatus = "vulnerable" | "resistant_candidate" | "not_applicable" | "unknown";
export type Confidence = "high" | "medium" | "low";
export type Lifecycle = "new" | "existing" | "resolved" | "reintroduced" | "suppressed";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Repository {
  id: string;
  name: string;
  provider: string;
  origin: string;
  local_path: string;
  default_ref: string;
  is_git: boolean;
  created_at: string;
  last_scan_id?: string;
  last_scan_at?: string;
  last_scan_status?: ScanStatus;
}

export interface Counts {
  total: number;
  active: number;
  new: number;
  resolved: number;
  reintroduced: number;
  suppressed: number;
  by_severity: Record<string, number>;
  by_pqc: Record<string, number>;
  policy_violations: number;
}

export interface Coverage {
  files_seen: number;
  files_scanned: number;
  bytes_scanned: number;
  files_skipped: Record<string, number>;
  files_by_analyzer: Record<string, number>;
  files_by_language: Record<string, number>;
  unsupported: { path: string; reason: string }[];
  unsupported_total: number;
  notes: string[];
  truncated: boolean;
  commits_scanned?: number;
  commits_in_range?: number;
  history_complete: boolean;
  shallow_clone: boolean;
  first_parent_only: boolean;
  oldest_commit?: string;
  newest_commit?: string;
  blob_cache_hits?: number;
}

export interface ScanOptions {
  mode: "current" | "history";
  ref?: string;
  max_commits?: number;
  since?: string;
  until?: string;
  include_paths?: string[];
  exclude_paths?: string[];
  policy_id?: string;
}

export interface Scan {
  id: string;
  repo_id: string;
  repo_name?: string;
  ref: string;
  commit_sha: string;
  mode: "current" | "history";
  status: ScanStatus;
  progress: number;
  phase: string;
  counts: Counts;
  coverage?: Coverage | null;
  options: ScanOptions;
  policy_id?: string;
  policy_result: "pass" | "fail" | "none";
  error?: string;
  rulepack_version: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  duration_ms: number;
}

export interface Reference {
  title: string;
  url: string;
  status?: string;
}

export interface Recommendation {
  track: "classical" | "pqc" | "none";
  summary: string;
  rationale: string;
  approach: string[] | null;
  prerequisites: string[] | null;
  tests: string[] | null;
  impact: string;
  caveats?: string[] | null;
}

export interface Violation {
  policy_id: string;
  constraint: string;
  message: string;
}

export interface Finding {
  id: string;
  repo_id: string;
  fingerprint: string;
  rule_id: string;
  rule_title: string;
  algorithm: string;
  primitive: string;
  operation: string;
  key_bits?: number;
  key_bits_known: boolean;
  parameter?: string;
  location: { path: string; line: number; commit?: string };
  evidence_redacted: string;
  confidence: Confidence;
  severity: Severity;
  pqc_status: PQCStatus;
  scope: string;
  usage: string;
  detection_method: string;
  rationale: string[] | null;
  lifecycle_status: Lifecycle;
  suppressed: boolean;
  suppressed_reason?: string;
  first_seen?: string;
  first_seen_commit?: string;
  first_seen_kind?: "introduced" | "observed";
  last_seen?: string;
  last_seen_commit?: string;
  recommendation?: Recommendation;
  references: Reference[];
  policy_violations: Violation[];
  renamed_from?: string;
  facts?: Record<string, string>;
}

export interface HistoryEvent {
  id: string;
  repo_id: string;
  scan_id: string;
  finding_id: string;
  type: "introduced" | "observed" | "removed" | "reintroduced";
  commit: string;
  commit_time: string;
  author?: string;
  subject?: string;
  path: string;
  line: number;
  rule_id: string;
  algorithm: string;
  severity: Severity;
  pqc_status: PQCStatus;
}

export interface Summary {
  active: number;
  suppressed: number;
  historical_resolved: number;
  by_severity: Record<string, number>;
  by_pqc_status: Record<string, number>;
  by_confidence: Record<string, number>;
  by_scope: Record<string, number>;
  by_algorithm: Record<string, number>;
  high_critical_classical: number;
  pqc_migration_items: number;
  unknown_severity: number;
  policy_violations: number;
  pqc_exposure: { denominator: number; vulnerable: number; resistant_candidate: number; unknown: number };
}

export interface SummaryResponse {
  summary: Summary;
  repositories_total: number;
  repositories_scanned: number;
  recent_scans: Scan[];
  trend: { at: string; scan_id: string; repo: string; active: number; resolved: number; new: number }[];
  top_repositories: { repo_id: string; name: string; active: number; high_critical: number; pqc_vulnerable: number }[];
}

export interface InventoryItem {
  key: string;
  algorithm: string;
  primitive: string;
  operation: string;
  key_bits: number;
  key_bits_known: boolean;
  parameter: string;
  count: number;
  files: number;
  repositories: Record<string, number>;
  pqc_status: string;
  worst_severity: Severity;
  unknown_parameters: number;
}

export interface MigrationItem {
  group_key: string;
  repo_id: string;
  repo_name: string;
  track: "classical" | "pqc";
  operation: string;
  algorithm: string;
  active_findings: number;
  worst_severity: Severity;
  pqc_status: string;
  summary: string;
  approach: string[] | null;
  prerequisites: string[] | null;
  tests: string[] | null;
  caveats: string[] | null;
  impact: string;
  sample_locations: string[] | null;
  status: "planned" | "in_progress" | "done";
  owner: string;
  notes: string;
  updated_at?: string;
  verification: "open" | "pending_rescan" | "verified_by_rescan" | "no_active_findings";
}

export interface PolicyException {
  id: string;
  policy_id: string;
  rule_id?: string;
  fingerprint?: string;
  path_glob?: string;
  repo_id?: string;
  reason: string;
  expires_at?: string;
  created_by?: string;
  created_at: string;
  revoked_at?: string;
  source: "policy-file" | "api";
}

export interface Policy {
  id: string;
  version: number;
  name: string;
  description: string;
  kind: "builtin" | "custom";
  constraints: Record<string, unknown>;
  exceptions: { id: string; rule_id?: string; fingerprint?: string; path_glob?: string; reason: string; expires: string; owner?: string }[] | null;
  notes: string[] | null;
  source: string;
}

export interface Rule {
  id: string;
  title: string;
  description: string;
  category: string;
  languages: string[];
  matcher: string;
  confidence: Confidence;
  severity: string;
  pqc_status: string;
  remediation: string;
  references: Reference[];
  version: number;
  source: string;
  tests: number;
}

export interface Settings {
  version: string;
  rulepack_version: string;
  rule_count: number;
  bind: string;
  auth_enabled: boolean;
  workspace_roots: string[];
  data_dir: string;
  workers: number;
  queue_size: number;
  scan_timeout: string;
  max_file_bytes: number;
  max_files: number;
  max_total_bytes: number;
  default_excludes: string[];
  retention_days: number;
  demo_mode: boolean;
  telemetry: boolean;
  outbound_network: boolean;
  auto_scan_interval?: string;
  webhook_configured?: boolean;
  remote_import: RemoteImportSettings;
}

export interface RemoteImportSettings {
  enabled: boolean;
  allowed_hosts: string[] | null;
  allow_private: boolean;
  max_bytes: number;
  timeout: string;
  custom_ca: boolean;
  credentials_file: boolean;
}

export interface RepoStatRow {
  repo_id: string;
  name: string;
  active: number;
  critical: number;
  high: number;
  high_critical: number;
  pqc_vulnerable: number;
  risk_score: number;
  last_scan_at?: string;
  last_scan_status?: ScanStatus;
}

export interface DiffResult {
  base: string;
  base_commit: string;
  head: string;
  head_commit: string;
  new: Finding[];
  removed: Finding[];
  unchanged_count: number;
  renamed_paths: Record<string, string> | null;
  policy: { policy_id: string; outcome: string; violations: number };
  policy_regressions: Finding[];
  notes: string[];
}

-- CipherSight schema v1 (SQLite). Kept portable to PostgreSQL: TEXT timestamps (RFC 3339 UTC), no SQLite-only types.
CREATE TABLE repositories (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  provider     TEXT NOT NULL,
  origin       TEXT NOT NULL DEFAULT '',
  local_path   TEXT NOT NULL UNIQUE,
  default_ref  TEXT NOT NULL DEFAULT 'HEAD',
  is_git       INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL
);

CREATE TABLE scans (
  id               TEXT PRIMARY KEY,
  repo_id          TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  ref              TEXT NOT NULL DEFAULT '',
  commit_sha       TEXT NOT NULL DEFAULT '',
  mode             TEXT NOT NULL,
  status           TEXT NOT NULL,
  progress         REAL NOT NULL DEFAULT 0,
  phase            TEXT NOT NULL DEFAULT '',
  counts_json      TEXT NOT NULL DEFAULT '{}',
  coverage_json    TEXT NOT NULL DEFAULT 'null',
  options_json     TEXT NOT NULL DEFAULT '{}',
  policy_id        TEXT NOT NULL DEFAULT '',
  policy_result    TEXT NOT NULL DEFAULT 'none',
  policy_json      TEXT NOT NULL DEFAULT 'null',
  error            TEXT NOT NULL DEFAULT '',
  rulepack_version TEXT NOT NULL DEFAULT '',
  created_at       TEXT NOT NULL,
  started_at       TEXT,
  finished_at      TEXT,
  duration_ms      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX scans_repo_created ON scans(repo_id, created_at);

CREATE TABLE findings (
  id                TEXT PRIMARY KEY,
  repo_id           TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  identity_key      TEXT NOT NULL,
  fingerprint       TEXT NOT NULL,
  rule_id           TEXT NOT NULL,
  rule_title        TEXT NOT NULL DEFAULT '',
  algorithm         TEXT NOT NULL DEFAULT '',
  primitive         TEXT NOT NULL DEFAULT '',
  operation         TEXT NOT NULL DEFAULT '',
  key_bits          INTEGER NOT NULL DEFAULT 0,
  key_bits_known    INTEGER NOT NULL DEFAULT 0,
  parameter         TEXT NOT NULL DEFAULT '',
  path              TEXT NOT NULL,
  line              INTEGER NOT NULL DEFAULT 0,
  commit_sha        TEXT NOT NULL DEFAULT '',
  evidence          TEXT NOT NULL DEFAULT '',
  confidence        TEXT NOT NULL,
  severity          TEXT NOT NULL,
  severity_rank     INTEGER NOT NULL DEFAULT 0,
  pqc_status        TEXT NOT NULL,
  scope             TEXT NOT NULL DEFAULT 'production',
  usage             TEXT NOT NULL DEFAULT '',
  method            TEXT NOT NULL DEFAULT '',
  lifecycle         TEXT NOT NULL,
  suppressed        INTEGER NOT NULL DEFAULT 0,
  suppressed_reason TEXT NOT NULL DEFAULT '',
  first_seen        TEXT,
  first_seen_commit TEXT NOT NULL DEFAULT '',
  first_seen_kind   TEXT NOT NULL DEFAULT '',
  last_seen         TEXT,
  last_seen_commit  TEXT NOT NULL DEFAULT '',
  last_scan_id      TEXT NOT NULL DEFAULT '',
  renamed_from      TEXT NOT NULL DEFAULT '',
  data_json         TEXT NOT NULL DEFAULT '{}',
  UNIQUE (repo_id, identity_key)
);
CREATE INDEX findings_repo_lifecycle ON findings(repo_id, lifecycle);
CREATE INDEX findings_rule ON findings(rule_id);
CREATE INDEX findings_algorithm ON findings(algorithm);

CREATE TABLE scan_findings (
  scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  PRIMARY KEY (scan_id, finding_id)
);

CREATE TABLE history_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_id     TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  scan_id     TEXT NOT NULL,
  finding_id  TEXT NOT NULL,
  type        TEXT NOT NULL,
  commit_sha  TEXT NOT NULL,
  commit_time TEXT NOT NULL,
  author      TEXT NOT NULL DEFAULT '',
  subject     TEXT NOT NULL DEFAULT '',
  path        TEXT NOT NULL DEFAULT '',
  line        INTEGER NOT NULL DEFAULT 0,
  rule_id     TEXT NOT NULL DEFAULT '',
  algorithm   TEXT NOT NULL DEFAULT '',
  severity    TEXT NOT NULL DEFAULT '',
  pqc_status  TEXT NOT NULL DEFAULT '',
  UNIQUE (repo_id, finding_id, type, commit_sha)
);
CREATE INDEX history_repo_time ON history_events(repo_id, commit_time);

CREATE TABLE policy_exceptions (
  id          TEXT PRIMARY KEY,
  policy_id   TEXT NOT NULL,
  repo_id     TEXT NOT NULL DEFAULT '',
  rule_id     TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  path_glob   TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL,
  expires_at  TEXT,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  revoked_at  TEXT
);

CREATE TABLE audit_log (
  id      TEXT PRIMARY KEY,
  at      TEXT NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT ''
);

CREATE TABLE migration_items (
  id         TEXT PRIMARY KEY,
  repo_id    TEXT NOT NULL,
  group_key  TEXT NOT NULL UNIQUE,
  track      TEXT NOT NULL,
  operation  TEXT NOT NULL,
  algorithm  TEXT NOT NULL,
  status     TEXT NOT NULL,
  owner      TEXT NOT NULL DEFAULT '',
  notes      TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

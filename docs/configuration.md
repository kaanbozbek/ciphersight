# Configuration

Every `serve` flag has a `CIPHERSIGHT_*` environment variable; flags win over the environment.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--addr` | `CIPHERSIGHT_ADDR` | `127.0.0.1:8080` | Listen address. Non-loopback requires a token (or the explicit opt-in below). |
| `--token` | `CIPHERSIGHT_API_TOKEN` | – | Bearer token for `/api/*`. The UI asks for it once and keeps it in session storage. |
| `--allow-insecure-public-bind` | `CIPHERSIGHT_ALLOW_INSECURE_PUBLIC_BIND` | `false` | Allow `0.0.0.0` without a token. Only for containers published on `127.0.0.1`. |
| `--allowed-hosts` | `CIPHERSIGHT_ALLOWED_HOSTS` | – | Extra `Host` header values (e.g. a reverse-proxy name). Loopback names are always allowed. |
| `--workspace` | `CIPHERSIGHT_WORKSPACE_ROOTS` | current directory | Comma-separated roots under which repositories may be registered. |
| `--data-dir` | `CIPHERSIGHT_DATA_DIR` | `.ciphersight-data` | SQLite database and demo repository. |
| `--demo` | `CIPHERSIGHT_DEMO` | `false` | Create and scan the synthetic demo repository at start-up. |
| `--workers` | `CIPHERSIGHT_WORKERS` | `2` | Concurrent scans. |
| `--queue-size` | `CIPHERSIGHT_QUEUE_SIZE` | `16` | Maximum queued scans (HTTP 503 `queue_full` beyond). |
| `--scan-timeout` | `CIPHERSIGHT_SCAN_TIMEOUT` | `30m` | Per-scan timeout. |
| `--retention-days` | `CIPHERSIGHT_RETENTION_DAYS` | `90` | Delete older scan records (latest per repository kept); `0` disables. |
| `--max-file-bytes` | `CIPHERSIGHT_MAX_FILE_BYTES` | `2097152` | Larger files are skipped and listed in coverage. |
| `--max-files` | `CIPHERSIGHT_MAX_FILES` | `50000` | Files per snapshot; beyond, the scan is marked truncated. |
| `--max-total-bytes` | `CIPHERSIGHT_MAX_TOTAL_BYTES` | `536870912` | Bytes per snapshot; beyond, truncated. |
| `--policies-dir` | `CIPHERSIGHT_POLICIES_DIR` | – | Additional policy YAML files (see docs/policies.md). |
| `--remote-hosts` | `CIPHERSIGHT_REMOTE_HOSTS` | – (disabled) | Enable read-only HTTPS import for these hosts (`host` or `host:port`). See docs/remote-import.md. |
| `--remote-allow-private` | `CIPHERSIGHT_REMOTE_ALLOW_PRIVATE` | `false` | Allow remote hosts that resolve to private/loopback addresses (self-hosted Git). |
| `--remote-ca-file` | `CIPHERSIGHT_REMOTE_CA_FILE` | – | Extra CA bundle (PEM) for private Git servers. |
| `--remote-credentials-file` | `CIPHERSIGHT_REMOTE_CREDENTIALS_FILE` | – | `host user token` lines; read at fetch time, never stored. |
| `--remote-max-bytes` | `CIPHERSIGHT_REMOTE_MAX_BYTES` | `1073741824` | Size limit per clone/fetch. |
| `--remote-timeout` | `CIPHERSIGHT_REMOTE_TIMEOUT` | `10m` | Time limit per clone/fetch. |

Scan-time options (CLI flags or the "New scan" dialog): `--ref`, `--history`, `--max-commits`, `--since`,
`--until`, `--include`/`--exclude` globs, `--policy`, `--rules-dir`, `--max-file-bytes`.

Default excludes: `.git/`, `node_modules/`, `bower_components/`, `.venv/`, `venv/`, `__pycache__/`, `*.min.js`,
`*.map`, `.ciphersight/`. `vendor/` and `third_party/` are scanned, but their findings are scoped `vendor`
(severity capped at `low`). Test, docs and example paths are scanned and scoped (severity `info`).
Excluded and unsupported files are always listed in the scan coverage.

## Exit codes (CLI)

| Code | Meaning |
|---|---|
| 0 | Success, or policy passed |
| 1 | Policy gate failed (only when `--policy` or `--fail-on-policy` is given, and for `diff`) |
| 2 | Execution error (bad arguments, unreadable repository, git failure) |

Logs go to stderr (`--quiet` for warnings only); machine output goes to stdout or `--output`.

## Upgrading from CryptoLens

Use the existing data directory or set `CIPHERSIGHT_DATA_VOLUME` to your existing Docker volume name before starting Compose. Rename CRYPTOLENS_ variables in the Compose .env file to CIPHERSIGHT_. The standalone server also accepts the former environment prefix. Existing SQLite databases are opened in place.

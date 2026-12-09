# Remote Git import (read-only, HTTPS)

Disabled by default. When enabled, CipherSight can register `https://` repositories, clone them **bare** into
`<data-dir>/remotes/`, fetch updates before every scan, and scan them through the same plumbing-only code path
as local repositories (no checkout, no hooks, no submodules, nothing executed).

## Enable (server)

```bash
ciphersight serve --remote-hosts github.com,git.internal.example:8443 \
  [--remote-allow-private] [--remote-ca-file /etc/ssl/internal-ca.pem] \
  [--remote-credentials-file /run/secrets/git-credentials] [--remote-max-bytes 1073741824] [--remote-timeout 10m]
```

Environment equivalents: `CIPHERSIGHT_REMOTE_HOSTS`, `CIPHERSIGHT_REMOTE_ALLOW_PRIVATE`, `CIPHERSIGHT_REMOTE_CA_FILE`,
`CIPHERSIGHT_REMOTE_CREDENTIALS_FILE`, `CIPHERSIGHT_REMOTE_MAX_BYTES`, `CIPHERSIGHT_REMOTE_TIMEOUT`.
In the UI: Repositories → Add repository → *Remote (HTTPS, read-only)*. Via API: `POST /api/v1/repositories`
with `{"url": "https://…"}` — an initial scan is enqueued automatically.

## CLI (one-off)

```bash
ciphersight scan https://github.com/org/repo --format sarif --output repo.sarif
ciphersight diff https://git.internal.example/team/svc.git --base main --head feature/x \
  --remote-allow-private --remote-ca-file internal-ca.pem
```

The URL's own host is allowed for that run; the clone lives in a temporary directory that is deleted afterwards.

## Controls

| Threat | Control | Test |
|---|---|---|
| Protocol smuggling (`ext::`, `file://`, `ssh://`, `git@`, `http://`) | Only `https://` accepted; git runs with `protocol.allow=never` + `protocol.https.allow=always` | `TestValidate`, `TestScanRemoteURL` |
| Option injection (`--upload-pack=…`) | Path character allowlist; URL passed after `--` | `TestValidate` |
| Credentials in URLs / logs | URLs with user-info rejected; git errors sanitised; tokens only from the credentials file, passed via `GIT_CONFIG_*` environment (not argv) and never written to the clone or database | `TestSyncCredentialsFileNeverPersisted` |
| SSRF to internal services / cloud metadata | Host allowlist; DNS resolved once and **every** address must be public (RFC 1918, loopback, link-local, CGNAT, ULA, NAT64, documentation and reserved ranges blocked) unless `--remote-allow-private`; curl pinned to the checked address (`http.curloptResolve`) | `TestIsPublicAndPin`, `TestSyncRefusesRedirectsUntrustedTLSAndPrivateTargets` |
| Redirect to another host/path | `http.followRedirects=false` | same |
| TLS downgrade / MITM | `http.sslVerify=true`; private CAs only through `--remote-ca-file` | same |
| Code execution from the remote repo | Bare clone with empty template dir, hooks disabled, no submodules, LFS excluded, `transfer.fsckObjects=true` | `TestSyncCloneFetchAndLimits` |
| Resource exhaustion | Size limit enforced during clone/fetch (process killed, partial clone deleted); time limit; low-speed abort | `TestSyncCloneFetchAndLimits` |
| Path confusion | Clone directory is derived from a hash of the canonical URL; the job refuses paths outside `<data-dir>/remotes` | `TestRemoteImportEndToEnd` |

## Credentials file

```
# host[:port]        user              token
git.internal.example oauth2            glpat-…
github.com           x-access-token    ghp_…   # fine-grained, read-only "Contents" permission
```

Mount it read-only (e.g. a Kubernetes/Docker secret, mode 0400). It is read at fetch time only. Use tokens with
read-only repository scope.

## Proxies

If `HTTPS_PROXY` is set, git connects through the proxy and DNS pinning does not apply to the proxied
connection: the proxy must enforce your egress policy. The host allowlist is still checked by CipherSight.

## Limitations

* No SSH transport (by design: it would require host-key management and agent handling).
* Shallow/partial clones are not used, so history scans see the complete first-parent history.
* Removing a remote repository from the database does not yet delete its clone directory (delete
  `<data-dir>/remotes/<hash>.git` manually).

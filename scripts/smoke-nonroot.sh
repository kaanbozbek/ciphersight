#!/usr/bin/env bash
# Container-equivalent smoke test without Docker (needs root for setpriv): runs the static binary as UID 65532
# against a read-only repository owned by another user, with an empty environment, like the image does.
set -euo pipefail
BIN=${BIN:-./bin/ciphersight}
PORT=${PORT:-18080}
W=$(mktemp -d)
SRV_PID=""
trap '[ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null; chmod -R u+w "$W"; rm -rf "$W"' EXIT
mkdir -p "$W/repos" "$W/data"
"$BIN" demo init "$W/repos/payments" >/dev/null 2>&1
chmod -R a-w "$W/repos"; chown 65532:65532 "$W/data"; cp "$BIN" "$W/ciphersight"; chmod 755 "$W" "$W/ciphersight"
RUN=(setpriv --reuid=65532 --regid=65532 --clear-groups env -i PATH=/usr/bin:/bin HOME=/tmp
     CIPHERSIGHT_DATA_DIR="$W/data" CIPHERSIGHT_WORKSPACE_ROOTS="$W/repos" CIPHERSIGHT_ADDR=0.0.0.0:$PORT)
fail() { echo "FAIL: $*"; exit 1; }

if "${RUN[@]}" "$W/ciphersight" serve 2>/dev/null; then fail "public bind without token was accepted"; fi
echo "ok  public bind without token refused"

"${RUN[@]}" "$W/ciphersight" scan "$W/repos/payments" --history --quiet --format json >/dev/null || fail "CLI history scan as non-root"
echo "ok  CLI history scan as UID 65532 on a foreign, read-only repository"

if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then fail "port $PORT already in use"; fi
"${RUN[@]}" CIPHERSIGHT_API_TOKEN=smoke-token "$W/ciphersight" serve >"$W/serve.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 20); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
A='Authorization: Bearer smoke-token'; O="Origin: http://127.0.0.1:$PORT"; J='Content-Type: application/json'
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/v1/repositories")" = 401 ] || fail "API without token"
RESP=$(curl -sS -H "$A" -H "$O" -H "$J" -d "{\"path\":\"$W/repos/payments\"}" "http://127.0.0.1:$PORT/api/v1/repositories"); ID=$(echo "$RESP" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])') || fail "register repo: $RESP"
curl -fsS -H "$A" -H "$O" -H "$J" -d "{\"repo_id\":\"$ID\",\"mode\":\"history\"}" "http://127.0.0.1:$PORT/api/v1/scans" >/dev/null
for _ in $(seq 1 40); do
  st=$(curl -fsS -H "$A" "http://127.0.0.1:$PORT/api/v1/scans?repo_id=$ID" | python3 -c 'import json,sys;print(json.load(sys.stdin)["items"][0]["status"])')
  [ "$st" = completed ] && break; [ "$st" = failed ] && fail "API scan failed"; sleep 0.5
done
[ "$st" = completed ] || fail "API scan did not complete"
echo "ok  API (token) history scan as UID 65532"
[ -z "$(find "$W/repos" -newer "$W/ciphersight" -print -quit)" ] || fail "repository was modified"
echo "ok  repository untouched"

#!/usr/bin/env bash
# Measures scan duration and peak memory with `ciphersight scan --stats`. Prints measured numbers only.
# Inputs are synthetic: the demo repository and a generated tree that replicates the test fixtures.
set -euo pipefail
BIN=${BIN:-./bin/ciphersight}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
COPIES=${COPIES:-200}

echo "# CipherSight benchmark ($(date -u +%Y-%m-%dT%H:%MZ), $(uname -sm), $(nproc) CPU, $($BIN version | head -1))"

"$BIN" demo init "$WORK/demo" >/dev/null 2>&1
echo "## demo repository — current snapshot"
"$BIN" scan "$WORK/demo" --format json --output /dev/null --stats --quiet 2>&1 | grep -E '^stats' || true
echo "## demo repository — history (all commits)"
"$BIN" scan "$WORK/demo" --history --max-commits 100 --format json --output /dev/null --stats --quiet 2>&1 | grep -E '^stats' || true

echo "## generated tree: $COPIES copies of the multi-language fixtures"
mkdir -p "$WORK/gen"
for i in $(seq 1 "$COPIES"); do
  mkdir -p "$WORK/gen/m$i"
  cp -r testdata/fixtures/sample-app/. "$WORK/gen/m$i/"
  cp -r testdata/fixtures/curve-coverage/. "$WORK/gen/m$i/cov/"
done
"$BIN" scan "$WORK/gen" --format json --output /dev/null --stats --quiet 2>&1 | grep -E '^stats' || true

echo "## generated tree as a git repository with $((COPIES / 20 + 1)) commits — history"
(
  cd "$WORK/gen"
  git init -q -b main . && git -c user.name=bench -c user.email=bench@example.invalid commit -q --allow-empty -m init
  n=0
  for d in m*; do
    git add "$d"; n=$((n+1))
    if (( n % 20 == 0 )); then git -c user.name=bench -c user.email=bench@example.invalid commit -q -m "add $n"; fi
  done
  git add -A && git -c user.name=bench -c user.email=bench@example.invalid commit -q -m final >/dev/null || true
)
"$BIN" scan "$WORK/gen" --history --max-commits 100 --format json --output /dev/null --stats --quiet 2>&1 | grep -E '^stats' || true

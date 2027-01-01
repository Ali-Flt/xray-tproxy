#!/usr/bin/env bash
# build - Psiphon's console client from a pinned release of psiphon-tunnel-core,
# into /usr/local/lib/xray-psiphon/client. Run as root, with Docker.
set -euo pipefail

if [[ $# -gt 0 ]]; then
  echo "usage: sudo $0   (builds Psiphon's client; takes no arguments)"
  [[ $1 == -h || $1 == --help ]]
  exit
fi

TAG=v2.0.44
COMMIT=97c7eb11de4e7f5ebb3cfe7ee4c823764ca6aa21   # what TAG names; checked below
OUT=/usr/local/lib/xray-psiphon

[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }
command -v docker >/dev/null || { echo "missing: docker" >&2; exit 1; }
install -d -m 0755 "$OUT"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
docker run --rm -v "$work:/out" golang:1.26-trixie sh -ec "
  git -c advice.detachedHead=false clone -q --depth 1 --branch $TAG https://github.com/Psiphon-Labs/psiphon-tunnel-core /src
  cd /src
  [ \"\$(git rev-parse HEAD)\" = $COMMIT ] || { echo '$TAG no longer names $COMMIT' >&2; exit 1; }
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /out/client ./ConsoleClient"
install -m 0755 "$work/client" "$OUT/client"
echo "wrote  $OUT/client ($TAG)"
! systemctl is-active -q xray-psiphon.service || systemctl restart xray-psiphon.service

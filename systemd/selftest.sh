#!/usr/bin/env bash
# selftest - run the two services in throwaway containers and check that the
# capture is loaded while xray runs, and gone once xray cannot, and that a
# package update of xray leaves install.sh's unit in effect.
#
#   systemd/selftest.sh
#
# Needs Docker 28 or newer, and network access the first time, to build a small
# image that it keeps. systemd, nft and ip are Debian trixie's own and see only
# their container's network. xray is a stand-in: a real one needs nodes, and
# these checks are about the units.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

IMAGE=xray-tproxy-units-selftest RUN=xray-tproxy-units-$$
docker build -q -t "$IMAGE" - >/dev/null <<'IMG'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv nftables iproute2 python3 \
 && useradd --system xray
RUN printf '%s\n' '#!/bin/sh' \
  'case $1 in' \
  '  tls) for a; do case $a in -file=*) printf "%s\\n" "-----BEGIN CERTIFICATE-----" AAAA "-----END CERTIFICATE-----" > "${a#*=}.crt"; : > "${a#*=}.key" ;; esac; done ;;' \
  '  -test) test ! -e /etc/xray/refused ;;' \
  '  run) test ! -e /etc/xray/crashes && sleep infinity ;;' \
  'esac' > /usr/bin/xray && chmod +x /usr/bin/xray
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
IMG

box() { docker exec "$BOX" sh -c "$1"; }

state() {   # e.g. "active, restarts 0, capture table+rule+route"
  box 'echo "$(systemctl is-active xray), restarts $(systemctl show -p NRestarts --value xray), capture $(
    { nft list table ip xray >/dev/null 2>&1 && echo table
      ip rule show | grep -q "fwmark 0x1 " && echo rule
      ip route show table 100 2>/dev/null | grep -q . && echo route; } | paste -sd+)"'
}

expect() {   # <state, as a glob> [what it proves]
  local s held=0 end=$((SECONDS + 40))
  while (( SECONDS < end )); do
    s=$(state)
    # A reload passes through states it does not stay in, so one match is not enough.
    # shellcheck disable=SC2053
    if [[ $s == $1 ]]; then held=$((held + 1)); else held=0; fi
    if (( held == 5 )); then [[ -z "${2:-}" ]] || echo "  ok - $2"; return; fi
    sleep .3
  done
  printf 'FAIL - %s: wanted "%s", got "%s"\n%s\n' "${2:-setup}" "$1" "$s" \
    "$(box 'journalctl -u xray -u xray-nftables -o cat --no-pager | tail -15')" >&2
  exit 1
}

up() {
  docker run -d --name "$BOX" --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
    --security-opt writable-cgroups=true --cgroupns private --tmpfs /run --tmpfs /tmp \
    "$@" "$IMAGE" >/dev/null
  local end=$((SECONDS + 30))
  until box 'systemctl is-active -q multi-user.target' 2>/dev/null; do
    (( SECONDS < end )) || { echo "FAIL - systemd did not start in container $BOX" >&2; exit 1; }
    sleep .2
  done
}
# The units as install.sh leaves them.
units() {
  up -v "$PWD/nftables.conf:/etc/xray/nftables.conf:ro" \
     -v "$PWD/capture.nft:/etc/xray/capture.nft:ro" \
     -v "$PWD/systemd/xray.service:/etc/systemd/system/xray.service:ro" \
     -v "$PWD/systemd/xray-nftables.service:/usr/lib/systemd/system/xray-nftables.service:ro"
}
start() { units; box 'systemctl start xray xray-nftables'; expect "active, restarts 0, capture $WHOLE"; }

WHOLE=table+rule+route
# Every try has to be used, five starts in two minutes, before xray is given up.
GAVE_UP="failed, restarts [45], capture "

refused() {
  start; box 'touch /etc/xray/refused; systemctl restart --no-block xray'
  expect "$GAVE_UP" "a config xray refuses unloads the capture"
  box 'rm /etc/xray/refused; systemctl reset-failed xray; systemctl start xray'
  expect "active, restarts 0, capture $WHOLE" "...and starting xray alone loads it again"
}
crashes() {
  start; box 'touch /etc/xray/crashes; systemctl kill -s KILL xray'
  expect "$GAVE_UP" "an xray that dies at every start unloads the capture"
}
ends() {
  start; box 'systemctl kill -s TERM xray'
  expect "inactive, restarts 0, capture " "an xray that ends without an error unloads the capture"
}
crash() {
  start; box 'systemctl kill -s KILL xray'
  expect "active, restarts 1, capture $WHOLE" "the capture is loaded after a crash xray recovers from"
}
repaired() {
  start; box 'touch /etc/xray/refused; systemctl restart --no-block xray; sleep 7; rm /etc/xray/refused'
  expect "active, restarts [1-4], capture $WHOLE" "a config repaired between two tries loads the capture"
}
loading() {
  units
  box 'mkdir /run/systemd/system/xray-nftables.service.d; cd /run/systemd/system/xray-nftables.service.d
       printf "[Service]\nExecStart=/bin/sleep 60\n" > slow.conf; systemctl daemon-reload
       systemctl start --no-block xray xray-nftables'
  expect "active, restarts 0, capture $WHOLE"
  box 'systemctl stop xray'
  expect "inactive, restarts 0, capture " "a stop while the capture is still loading unloads it"
}

# The unit of Arch's xray-bin package, which every update writes again.
package_unit() {
  docker exec -i "$BOX" sh -c 'cat > /usr/lib/systemd/system/xray.service; systemctl daemon-reload' <<'UNIT'
[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/bin/xray run -config /etc/xray/config.json
Restart=on-abort

[Install]
WantedBy=multi-user.target
UNIT
}
installed() {   # <install.sh arguments>
  box "mkdir -p /etc/xray/conf; : > /etc/xray/conf/00.json; /repo/install.sh $* >/tmp/install.log 2>&1" ||
    { box 'cat /tmp/install.log' >&2; exit 1; }
}
updated() {   # <what it proves>
  package_unit; box 'systemctl restart xray'
  expect "active, restarts 0, capture $WHOLE"
  box 'systemctl show -p ExecStart --value xray | grep -q -- "-confdir /etc/xray/conf"' ||
    { echo "FAIL - $1: the package's unit is in effect" >&2; exit 1; }
  echo "  ok - $1"
}

# bug: the unit was in the package's place, so a package update replaced it.
packaged() {
  up -v "$PWD:/repo:ro"; package_unit; installed
  updated "a package update leaves the unit of a new install in effect"
}
# An older install.sh left its unit in the package's place, and xray enabled there.
moved() {
  up -v "$PWD:/repo:ro"
  box 'cp /repo/systemd/xray.service /usr/lib/systemd/system/; systemctl daemon-reload; systemctl enable -q xray'
  installed --force-units
  box 'test ! -e /usr/lib/systemd/system/xray.service && systemctl is-enabled -q xray &&
       test "$(readlink /etc/systemd/system/multi-user.target.wants/xray.service)" = /etc/systemd/system/xray.service' ||
    { echo "FAIL - the older install's unit was not moved" >&2; exit 1; }
  updated "...and so does that of an older install after install.sh --force-units"
}

# A package update reached an older install, and xray restarted with its unit.
replaced() {
  up -v "$PWD:/repo:ro"; package_unit; box 'systemctl enable -q xray; systemctl start xray'
  installed --force-units
  box 'grep -qa -- -confdir "/proc/$(systemctl show -p MainPID --value xray)/cmdline"' ||
    { echo "FAIL - the package's command is still running after install.sh" >&2; exit 1; }
  expect "active, restarts 0, capture $WHOLE" "install.sh restarts an xray left on the package's command"
}

trap 'wait; docker ps -aq --filter "name=^$RUN-" | xargs -r docker rm -f >/dev/null' EXIT
pids=() failed=0
for c in refused crashes ends crash repaired loading packaged moved replaced; do
  ( trap - EXIT; BOX=$RUN-$c; "$c" ) & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || failed=1; done
(( ! failed )) || exit 1
echo "selftest ok"

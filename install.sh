#!/usr/bin/env bash
# install - put the system pieces in place. Run once, as root.
#
#   ./install.sh                 install units + ruleset + web page, seed
#                                /etc/xray/conf
#   ./install.sh --force-units   overwrite units and nftables.conf, keep conf/
#                                and capture.nft
#   ./uninstall.sh               undo it; --purge takes the confdir too
#
# What it does NOT do is manage your nodes. The confdir is generated:
#
#   XRAY_CONFDIR=/etc/xray/conf ./sub2xray.py init
#   XRAY_CONFDIR=/etc/xray/conf ./sub2xray.py pool --name main --size 20 sub.txt
#   systemctl restart xray
#
# and it deliberately refuses to overwrite an existing confdir, because that is
# where your pools and your hand-edited routing live.
set -euo pipefail

FORCE_UNITS=0
for a in "${@:-}"; do case "$a" in
  "") ;;
  --force-units) FORCE_UNITS=1 ;;
  *) echo "usage: $0 [--force-units]" >&2; exit 1 ;;
esac; done

[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }
cd "$(dirname "$(readlink -f "$0")")"

for t in xray nft ip python3; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }
done

# ⚠ Before the ruleset. nftables resolves `meta skuid xray` to a numeric uid at
# PARSE time, so a ruleset referencing a user that does not exist yet fails to
# load with "User does not exist" - and that rule is the one that stops xray
# capturing its own traffic.
if ! id -u xray >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin xray
  echo "created system user: xray"
fi
# The web page's own account, with no rights: it asks the root helper.
if ! id -u xray-ui >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin xray-ui
  echo "created system user: xray-ui"
fi

# Psiphon's client after the proxies runs as its own account.
if ! id -u xray-psiphon >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin xray-psiphon
  echo "created system user: xray-psiphon"
fi

install -d -m 0755 /etc/xray
if [[ -d /etc/xray/conf && -n "$(ls -A /etc/xray/conf 2>/dev/null)" ]]; then
  echo "kept   /etc/xray/conf (already populated)"
else
  install -d -o xray -g xray -m 0750 /etc/xray/conf
  if [[ -d conf && -n "$(ls -A conf 2>/dev/null)" ]]; then
    cp conf/*.json /etc/xray/conf/
    # domains.txt is config too, and -confdir ignores it for not being .json
    [[ -f conf/domains.txt ]] && cp conf/domains.txt /etc/xray/conf/
    chown -R xray:xray /etc/xray/conf
    echo "seeded /etc/xray/conf from ./conf"
  else
    echo "empty  /etc/xray/conf - generate it:"
    echo "         XRAY_CONFDIR=/etc/xray/conf $PWD/sub2xray.py init"
    echo "         XRAY_CONFDIR=/etc/xray/conf $PWD/sub2xray.py pool --name main <sub>"
  fi
fi

put() {   # put <src> <dst> - never clobber without --force-units
  if [[ -e "$2" && $FORCE_UNITS -eq 0 ]] && ! cmp -s "$1" "$2"; then
    echo "kept   $2 (differs; --force-units to overwrite)"
  else
    install -m 0644 "$1" "$2"; echo "wrote  $2"
  fi
}
# ⚠ Namespaced on purpose. A unit called nftables.service overwrites the one
# the distro's nftables package ships, and /etc/nftables.conf is that
# package's config file - installing over both means a package update
# silently reverts the capture, or its ruleset flushes ours.
# Yours once written, --force-units included.
if [[ ! -e /etc/xray/capture.nft ]]; then
  install -m 0644 capture.nft /etc/xray/capture.nft; echo "wrote  /etc/xray/capture.nft"
fi
put nftables.conf                 /etc/xray/nftables.conf
# Distro packages of xray own /usr/lib/systemd/system/xray.service and replace it
# on every update. Theirs stays there; ours goes to /etc, which wins over it.
XRAY_UNIT=/etc/systemd/system/xray.service
OLD_UNIT=/usr/lib/systemd/system/xray.service
# Ours from an earlier install: moved first, so that put() still keeps your edits.
if grep -qs -- '-confdir /etc/xray/conf' "$OLD_UNIT"; then
  if [[ -e $XRAY_UNIT ]]; then
    rm "$OLD_UNIT"
  else
    mv "$OLD_UNIT" "$XRAY_UNIT"; echo "moved  $OLD_UNIT to $XRAY_UNIT"
  fi
fi
put systemd/xray.service          "$XRAY_UNIT"
put systemd/xray-nftables.service /usr/lib/systemd/system/xray-nftables.service
put systemd/xray-refresh.service  /usr/lib/systemd/system/xray-refresh.service
put systemd/xray-refresh.timer    /usr/lib/systemd/system/xray-refresh.timer
put systemd/xray-ui.service         /usr/lib/systemd/system/xray-ui.service
put systemd/xray-ui-helper.socket   /usr/lib/systemd/system/xray-ui-helper.socket
put systemd/xray-ui-helper@.service /usr/lib/systemd/system/xray-ui-helper@.service
put systemd/xray-psiphon.service     /usr/lib/systemd/system/xray-psiphon.service
put systemd/xray-psiphon-net.service /usr/lib/systemd/system/xray-psiphon-net.service

# Neither is enabled here: the web page does that when Psiphon is turned on.
# Its settings file is yours, and only root and its account can read it.
install -d -o root -g xray-psiphon -m 0750 /etc/xray/psiphon
for f in /etc/xray/psiphon/*; do
  [[ ! -f $f ]] || { chgrp xray-psiphon "$f"; chmod 0640 "$f"; }
done
install -d -m 0755 /usr/local/lib/xray-psiphon
install -m 0755 psiphon/run.py /usr/local/lib/xray-psiphon/run.py

# A symlink rather than a copy: refresh.sh calls alive.sh and sub2xray.py from
# its own directory, which `readlink -f` resolves back to this checkout even
# when it is started through the link. So the unit gets a fixed ExecStart and
# the repo stays the one place the scripts live - but it also has to stay where
# it is, or the link dangles.
ln -sfn "$PWD/refresh.sh" /usr/local/bin/xray-refresh
# Verified, not assumed: a dangling link fails at the next timer firing with an
# ENOENT naming a path that is plainly there, which is a poor way to find out.
if [[ -x /usr/local/bin/xray-refresh ]]; then
  echo "linked /usr/local/bin/xray-refresh -> $PWD/refresh.sh"
else
  echo "WARNING: /usr/local/bin/xray-refresh does not resolve to an executable" >&2
fi
install -d -m 0755 /var/lib/xray
if [[ ! -e /etc/xray/subscriptions.txt ]]; then
  install -m 0644 subscriptions.txt.example /etc/xray/subscriptions.txt
  echo "wrote  /etc/xray/subscriptions.txt (edit it, then: systemctl enable --now xray-refresh.timer)"
else
  echo "kept   /etc/xray/subscriptions.txt"
fi

# WireGuard's keys, where this script, wg-peer.sh and the web page all find
# them. Keys an earlier run left in a home folder are copied, never moved: the
# ones whose server key the configuration holds.
if [[ ! -d /etc/xray/wg-peer ]]; then
  install -d -m 0700 /etc/xray/wg-peer
  found=()
  for d in /root/.local/share/wg-peer /home/*/.local/share/wg-peer; do
    [[ -f $d/server.key ]] && found+=("$d")
  done
  if (( ${#found[@]} )); then
    used=$(python3 -c 'import json
print(next(i["settings"]["secretKey"] for i in json.load(open("/etc/xray/conf/05-wireguard.json"))["inbounds"]
           if i.get("protocol") == "wireguard"))' 2>/dev/null || true)
    take=
    for d in "${found[@]}"; do
      if [[ "$(cat "$d/server.key")" == "$used" || ( -z $used && ${#found[@]} -eq 1 ) ]]; then take=$d; break; fi
    done
    if [[ -n $take ]]; then
      cp -r "$take/." /etc/xray/wg-peer/
      chmod -R go-rwx /etc/xray/wg-peer
      echo "copied WireGuard keys from $take to /etc/xray/wg-peer (delete the old folder when you like)"
      # So that the page adds the next device like the ones before it.
      if [[ ! -e /etc/xray/wg-peer.env ]]; then
        peer=$(ls "$take"/peers/*.conf 2>/dev/null | head -1 || true)
        if [[ -n $peer ]]; then
          sed -n -e 's/^Endpoint *= */WG_ENDPOINT=/p' -e 's/^DNS *= */WG_DNS=/p' \
            -e 's#^Address *= *\([0-9]*\.[0-9]*\.[0-9]*\)\.[0-9]*/32#WG_SUBNET=\1#p' "$peer" > /etc/xray/wg-peer.env
        fi
      fi
    else
      echo "note: WireGuard keys in ${found[*]} do not match the configuration and were left there" >&2
    fi
  fi
fi

# The helper sees /home read-only, and telegram/config.ini is in this checkout.
install -d -m 0755 "/etc/systemd/system/xray-ui-helper@.service.d"
printf '[Service]\nReadWritePaths="-%s/telegram"\n' "$PWD" \
  > "/etc/systemd/system/xray-ui-helper@.service.d/zz-checkout.conf"

systemctl daemon-reload
! systemctl is-active -q xray-psiphon.service || systemctl restart xray-psiphon.service
# The link that enables it still names the older place after a move.
! systemctl is-enabled -q xray.service || systemctl reenable -q xray.service

# A ruleset that is already loaded takes up a new nftables.conf only now, and
# the page's port has to be in it.
if systemctl is-active -q xray-nftables.service; then
  systemctl reload xray-nftables.service
fi

# The web page, ahead of the config check below: it has to open on a router
# whose configuration is broken. Copied, not linked, because the page's account
# cannot read a checkout in a home folder. The helper runs from the checkout.
install -d -m 0755 /usr/local/lib/xray-ui
install -m 0755 webui/server.py /usr/local/lib/xray-ui/server.py
install -m 0644 webui/index.html /usr/local/lib/xray-ui/index.html
ln -sfn "$PWD/webui/helper.py" /usr/local/bin/xray-ui-helper
install -d -o root -g xray-ui -m 0750 /etc/xray/ui
if [[ ! -e /etc/xray/ui/ui.json ]]; then
  echo '{"port": 2081, "days": 30}' > /etc/xray/ui/ui.json
fi
PORT=$(python3 -c 'import json; print(int(json.load(open("/etc/xray/ui/ui.json")).get("port", 2081)))')
if [[ ! -e /etc/xray/ui/cert.key ]]; then
  xray tls cert -domain="$(uname -n)" -name=xray-tproxy -org=xray-tproxy \
    -expire=87600h -file=/etc/xray/ui/cert >/dev/null
  # xray labels its elliptic-curve PKCS#8 key "RSA", which OpenSSL refuses.
  sed -i 's/ RSA PRIVATE KEY-/ PRIVATE KEY-/' /etc/xray/ui/cert.key
  echo "wrote  /etc/xray/ui/cert.crt and cert.key"
fi
NEW_PASSWORD=
if [[ ! -e /etc/xray/ui/password ]]; then
  NEW_PASSWORD=$(./webui/server.py password --generate)
fi
# Every run: uninstall.sh hands these to root when it removes the account.
chgrp xray-ui /etc/xray/ui /etc/xray/ui/*
chmod 0640 /etc/xray/ui/ui.json /etc/xray/ui/cert.crt /etc/xray/ui/cert.key /etc/xray/ui/password
systemctl enable --now xray-ui-helper.socket
systemctl enable xray-ui.service
systemctl restart xray-ui.service
echo
echo "web page:    https://<this router>:$PORT, for example:"
ip -4 -o addr show scope global | awk -v port="$PORT" '{ sub("/.*", "", $4); print "             https://" $4 ":" port }'
if [[ -n "$NEW_PASSWORD" ]]; then
  echo "$NEW_PASSWORD   (shown once; new one: sudo $PWD/webui/server.py password)"
  echo "certificate: SHA-256 $(python3 -c 'import hashlib, ssl
pem = open("/etc/xray/ui/cert.crt").read()
print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest().hex(":").upper())')"
fi
if ! grep -q '/etc/xray/capture.nft' /etc/xray/nftables.conf; then
  echo "WARNING: /etc/xray/nftables.conf is from an older install and may capture" >&2
  echo "  the page's port. Save your edits to it, then: ./install.sh --force-units" >&2
fi
echo

# Validate before enabling xray. With a config xray will not load, systemd
# gives up on it and unloads the capture, and the host runs unproxied.
if [[ -e /etc/xray/ui/off.json ]] && ! systemctl is-enabled -q xray.service; then
  echo "off    the proxy was turned off on the web page, so it stays off"
elif compgen -G "/etc/xray/conf/*.json" >/dev/null; then
  # with the geo folder the service uses, which the page can change
  assets=$(systemctl show -p Environment xray.service | grep -o 'XRAY_LOCATION_ASSET=[^ ]*' || true)
  if env $assets xray -test -confdir /etc/xray/conf; then
    # After a package update replaced an older install's unit, the running xray
    # has the package's command, and enable --now would leave it running.
    pid=$(systemctl show -p MainPID --value xray.service)
    if [[ $pid != 0 ]] && ! grep -qa -- -confdir "/proc/$pid/cmdline"; then
      systemctl restart xray.service
    fi
    systemctl enable --now xray.service
    # Named although xray.service starts it too: a unit file that put() kept
    # from an older install may not, and then nothing is captured and no log
    # says so.
    systemctl enable --now xray-nftables.service
    echo
    echo "up. check:  systemctl status xray xray-nftables"
    echo "            journalctl -u xray -f"
  else
    echo
    echo "config did not pass -test; xray was not started." >&2
    echo "Fix /etc/xray/conf, then: systemctl enable --now xray xray-nftables" >&2
    exit 1
  fi
else
  echo
  echo "no config yet, so xray was not started. Generate the confdir above, then:"
  echo "  systemctl enable --now xray xray-nftables"
fi

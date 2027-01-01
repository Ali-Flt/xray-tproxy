#!/usr/bin/env bash
# refresh - rebuild the pool from subscriptions, keep what answers, publish it.
#
#   ./refresh.sh                  one cycle, then exit
#   ./refresh.sh --help
#   ./refresh.sh selftest         stubs systemctl/curl/journalctl/xray; no service, no network
#
# Run it from cron as root, or - better on a box that already runs xray under
# systemd - from the timer, which logs to the journal and cannot overlap itself:
#
#   systemctl enable --now xray-refresh.timer
#   */30 * * * * /opt/xray-tproxy/refresh.sh >> /var/log/xray-refresh.log 2>&1
#
# The cycle:
#
#   1. set the old pool files aside, then fetch every subscription in
#      $REFRESH_SUBS, as $REFRESH_FETCH_USER
#   2. xray -test, then restart xray and xray-nftables
#   3. prune whatever the observatory reports failing, restart, and repeat
#      until nothing has failed for $REFRESH_QUIET
#      (your own proxies, in 60-manual.json, are never pruned or published, and
#      a proxy turned off on the web page stays off: `pool` leaves it out)
#   4. export the survivors to $REFRESH_OUT, atomically
#
# A third word "free" on a line of $REFRESH_SUBS marks a free list. With
# REFRESH_FREE=on, step 1 keeps the free proxies already in the pool and fills
# up with new ones, picked at random, to REFRESH_FREE_LIMIT in all. A config
# from a Mahsa list is never published.
#
# Nothing is published unless step 3 settles. A list we already know is full of
# dead nodes is worse than yesterday's list, so a cycle that never goes quiet
# leaves $REFRESH_OUT alone and exits non-zero, where the timer or cron will
# show it as a failure instead of it passing silently. So does a cycle whose
# xray does not start again, or has stopped by the time the pool looks quiet.
#
#   REFRESH_SUBS=/etc/xray/subscriptions.txt   name and url per line
#   REFRESH_OUT=/var/lib/xray/working.txt      the published list
#   REFRESH_QUIET=300     seconds of no failures before the pool counts as settled
#   REFRESH_EVERY=30      seconds between checks
#   REFRESH_MAX=1800      give up after this long and publish nothing
#   REFRESH_FETCH_USER=xray   whose uid the ruleset exempts from capture
#   REFRESH_LIMIT=150     nodes kept per subscription
#   REFRESH_SIZE=50       nodes per pool file
#   REFRESH_FREE=off      on uses the free lists
#   REFRESH_FREE_LIMIT=60   free proxies in all, over all free lists
#   XRAY_CONFDIR=/etc/xray/conf
#   ALIVE_MIN=1           passed through to alive.sh; it refuses to leave fewer
#
# ⚠ $REFRESH_OUT is every surviving node's uuid or password in plain text, so it
#   is written 0600. Anything you forward it to is publishing those credentials.
#
# ⚠ Nothing is stopped, and the fetch still does not depend on the pool it is
#   replacing. It runs as $REFRESH_FETCH_USER (default: xray), and the output
#   chain returns on `meta skuid xray` before it marks anything - the rule that
#   stops xray capturing its own dials. Borrowing it means curl leaves the box
#   directly however dead the pool is, with the proxy still up for everything
#   else. A pool where everything has died is blackholed by fallbackTag: block,
#   so a captured fetch could never repair one.
#
# ⚠ That couples this script to `define XRAY_USER` in capture.nft. If the two
#   drift the fetch is captured again, silently, and the pool never recovers -
#   so the exemption is CHECKED against the live ruleset and said out loud when
#   it is not there.
#
# ⚠ /run/xray-conf.lock is held while this writes the confdir and restarts, and
#   released while it waits. The web page's helper takes it for a change.
#
# ⚠ Every cycle starts from an EMPTY pool: the existing 50-pool-*.json are set
#   aside before the first fetch, so a cycle keeps only what it fetched itself,
#   but for the free proxies it takes back from there.
#   `pool` rewrites no pool but the one it is named for, so a subscription
#   dropped from $SUBS, renamed, or simply not answering would otherwise leave
#   its nodes on disk for ever, re-probed every interval with no source left to
#   confirm them. Set ASIDE rather than deleted, because an empty confdir does
#   not load: if not one subscription answers, the previous pool is put back and
#   the cycle carries on pruning and publishing that instead. A cycle stopped
#   while it fetches puts the previous pool back too.
set -euo pipefail

# --help prints the header block above rather than a second copy of it, so the
# two cannot drift. Everything from line 2 down to `set -` is the help text.
case "${1:-}" in -h|--help)
  sed -n '2,/^set -/{/^set -/q; s/^#\( \|$\)//p}' "$0"; exit 0;;
esac

DIR="$(dirname "$(readlink -f "$0")")"
# cron hands over a PATH of /usr/bin:/bin, which has no nft and no systemctl.
# Appended rather than prepended, so a selftest's stub directory still wins.
export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

CONFDIR="${XRAY_CONFDIR:-/etc/xray/conf}"
SUBS="${REFRESH_SUBS:-/etc/xray/subscriptions.txt}"
OUT="${REFRESH_OUT:-/var/lib/xray/working.txt}"
QUIET="${REFRESH_QUIET:-300}"
EVERY="${REFRESH_EVERY:-30}"
MAX="${REFRESH_MAX:-1800}"
LIMIT="${REFRESH_LIMIT:-150}"
SIZE="${REFRESH_SIZE:-50}"
FREE="${REFRESH_FREE:-off}"
FREE_LIMIT="${REFRESH_FREE_LIMIT:-60}"
CURL_TIMEOUT="${REFRESH_CURL_TIMEOUT:-60}"
FETCH_USER="${REFRESH_FETCH_USER:-xray}"
LOCK="${REFRESH_LOCK:-/run/xray-refresh.lock}"
CONFLOCK="${REFRESH_CONFLOCK:-/run/xray-conf.lock}"
RUNTEST=0
for a in "$@"; do case "$a" in
  selftest) RUNTEST=1 ;;
  *) echo "usage: $0 [selftest]   (--help for the rest)" >&2; exit 1 ;;
esac; done

say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }

pool_size() {
  jq -r '.outbounds[]?.tag' "$CONFDIR"/50-pool-*.json 2>/dev/null | grep -c . || true
}

proxy_count() {
  jq -r '.outbounds[]?.tag' "$CONFDIR"/*.json 2>/dev/null | grep -c '^prox' || true
}

check_exempt() {
  # A missing exemption is the silent kind of broken: the fetch is captured,
  # a dead pool blackholes it, every subscription "fails", and the pool never
  # recovers. Read the LIVE ruleset rather than trusting nftables.conf, which
  # is the file on disk and not necessarily the one that is loaded.
  local uid
  if ! uid=$(id -u "$FETCH_USER" 2>/dev/null); then
    say "WARNING: no user '$FETCH_USER' - the fetch cannot bypass the capture"
    return 1
  fi
  # No table at all means nothing is being captured - on a first run, before
  # xray-nftables has ever started. There is nothing to bypass, so this is not
  # applicable rather than broken, and warning about it would be noise.
  nft list table ip xray >/dev/null 2>&1 || return 0
  # Not a pipe: grep -q stops at the match, which fails nft, and pipefail then
  # turns a rule that is there into a missing one.
  if ! grep -qE "skuid \"?($FETCH_USER|$uid)\"?" \
       <<<"$(nft list chain ip xray output 2>/dev/null)"; then
    say "WARNING: 'meta skuid $FETCH_USER return' is not in the live ip xray output chain."
    say "  The fetch will be captured, and a pool where everything died blackholes it."
    say "  Check XRAY_USER in /etc/xray/capture.nft, then: systemctl reload xray-nftables"
    return 1
  fi
}

fetch_one() {   # <url> <dest>
  # -L because several subscription hosts answer on a redirect (a missing
  # trailing slash is enough). Without it curl writes the empty 301 body and
  # exits 0 - -f only fails on 4xx and 5xx - so the pool would be "fetched",
  # empty, and blamed on the subscription having died.
  #
  # Direct first, as the exempt user, so the pool being replaced cannot break
  # the fetch that replaces it.
  runuser -u "$FETCH_USER" -- curl -fLsS --max-time "$CURL_TIMEOUT" "$1" >"$2" && return 0
  # ...and captured second, which the stop-the-services version of this could
  # never offer: a subscription host that is blocked on the direct path but
  # reachable through the pool is fetched through the pool.
  say "    direct fetch failed - retrying through the proxy"
  curl -fLsS --max-time "$CURL_TIMEOUT" "$1" >"$2"
}

hold() { exec 8>"$CONFLOCK"; flock 8; }
release() { exec 8>&-; }

restart_stack() {
  # ⚠ Validate BEFORE restarting. Restarting on a config xray will not load
  # ends the running proxy, and the host then goes out unproxied. install.sh
  # guards the first start the same way; this is the same gate on every later one.
  if ! xray -test -confdir "$CONFDIR" >/dev/null 2>&1; then
    # Nothing was stopped, so the running service simply carries on with the
    # config it loaded at its last start. That is the safe end state, and the
    # reason this script no longer stops anything.
    say "xray -test FAILED against $CONFDIR - not restarting; a running service"
    say "  keeps the config it already loaded. Nothing published."
    # Not printed here: xray's error can quote a user id or a key.
    say "  To see why: xray -test -confdir $CONFDIR"
    return 1
  fi
  # xray can log its first failures before the restart returns, so the window
  # opens ahead of it. Whole seconds would let in failures of the old process.
  WINDOW="@$(date +%s.%N)"
  if ! systemctl restart xray.service; then
    say "xray did not start again. Nothing published."
    say "  To see why: journalctl -u xray"
    return 1
  fi
  # On its own, because a capture that fails to load says nothing about the pool.
  systemctl start xray-nftables.service || true
  RESTARTED_AT=$(date +%s)
}

# Copies, and leaves the set-aside files where they are, so that running it again
# after a stop halfway through still ends with the whole old pool.
restore_pool() {
  compgen -G "$WORK/prev/*.json" >/dev/null || return 0
  rm -f "$CONFDIR"/50-pool-*.json
  cp -p "$WORK"/prev/*.json "$CONFDIR"/
  # `pool` may have taken the names of these servers out of dns-nodes.
  "$DIR/sub2xray.py" --outdir "$CONFDIR" names || true
}

cleanup() {
  if (( FETCHING )); then
    restore_pool && say "stopped while fetching - the previous pool is back"
  fi
  rm -rf "$WORK"
}

fetch_pools() {
  [[ -r "$SUBS" ]] || { say "no subscription list at $SUBS"; return 1; }
  local name url kind tmp said n=0 ok=0 asked=0 limit=0 got=() saved="$WORK/prev"
  [[ "$FREE" != on ]] || limit=$FREE_LIMIT
  # ⚠ The cycle starts from an empty pool. `pool` rewrites no other pool than
  # the one it was named for, so without this a subscription dropped from $SUBS,
  # renamed, or one that stops answering leaves its nodes on disk permanently -
  # probed every interval, with nothing upstream left to vouch for them. Free
  # proxies are the exception: `sub2xray.py free` takes them back from $saved.
  #
  # Set ASIDE, not deleted. A confdir whose balancer selects tags that no
  # longer exist does not load, so if not one subscription answers, restoring
  # this is what stops the box being one restart away from having no config.
  mkdir -p "$saved"
  # Copied before they are removed: a stop between two files then loses neither.
  cp -p "$CONFDIR"/50-pool-*.json "$saved"/ 2>/dev/null || true
  FETCHING=1
  rm -f "$CONFDIR"/50-pool-*.json
  while read -r name url kind _; do
    [[ -n "${name:-}" && "${name:0:1}" != "#" ]] || continue
    if [[ -z "${url:-}" ]]; then
      say "  $SUBS: '$name' has no url - skipped"; continue
    fi
    if [[ "${kind:-}" == free ]]; then
      (( limit > 0 )) || continue
      asked=$((asked + 1)); tmp="$WORK/free-$asked"
      if fetch_one "$url" "$tmp" </dev/null && [[ -s "$tmp" ]]; then
        got+=(--got "$name" "$tmp")
      else
        say "  $name: no answer - its free proxies that still answer stay"
      fi
      continue
    fi
    n=$((n + 1))
    tmp="$WORK/sub-$name"
    # -f so an HTTP error is a failure rather than an error page piped into the
    # parser, and </dev/null so curl cannot eat the loop's input. The redirect
    # is opened by this shell, which is root, so curl needs no access to $WORK.
    if ! fetch_one "$url" "$tmp" </dev/null; then
      say "  $name: fetch failed - its nodes are dropped for this cycle"; continue
    fi
    [[ -s "$tmp" ]] || { say "  $name: empty response - its nodes are dropped for this cycle"; continue; }
    got+=(--got "$name" "$tmp")
    if "$DIR/sub2xray.py" --outdir "$CONFDIR" pool \
         --name "$name" --limit "$LIMIT" --size "$SIZE" "$tmp"; then
      ok=$((ok + 1))
    else
      say "  $name: no usable nodes - its nodes are dropped for this cycle"
    fi
  done < "$SUBS"
  if (( ok == 0 && (n > 0 || asked == 0) )); then
    # Not fatal, and never left empty: yesterday's pool is still worth pruning
    # and publishing, and a whole-list failure is nearly always the uplink
    # rather than every subscription host dying at once. This covers an empty
    # $SUBS too - the `return 1` below must not be reached with the pool
    # sitting in a temp directory that is about to be deleted.
    if (( n > 0 )); then
      say "WARNING: every subscription failed - putting the previous pool back"
    fi
    restore_pool
  fi
  # Always run: it also notes which configs must not be published.
  if ! said=$("$DIR/sub2xray.py" --outdir "$CONFDIR" free --subs "$SUBS" \
       --prev "$saved" --limit "$limit" --size "$SIZE" "${got[@]}"); then
    say "WARNING: the free lists failed - putting the previous pool back"
    restore_pool
  fi
  FETCHING=0
  # A pool of turned-off proxies is fine, but no proxy at all is a silent outage.
  if (( ok + asked > 0 && $(proxy_count) == 0 )); then
    say "WARNING: no proxy on offer is on and none of your own is - putting the previous pool back"
    restore_pool
  fi
  say "refreshed $ok of $n subscription(s), pool is now $(pool_size) node(s)"
  [[ -z "$said" ]] || say "$said"
  (( n + asked > 0 )) || { say "$SUBS lists no subscriptions"; return 1; }
  # Nothing fetched and no pool left must fail, or settle reads it as all turned off.
  (( ok > 0 || $(pool_size) > 0 )) || return 1
}

settle() {
  # Prune, restart, repeat until the pool has been quiet for QUIET seconds.
  #
  # The window is "since the last restart", never a fixed -5m. A restart bursts
  # every probe at once, so the failures that matter arrive immediately after
  # it - while a fixed window would keep re-reading the failures of nodes that
  # were pruned two restarts ago and never go quiet.
  #
  # And a prune is always followed by a restart: the running service keeps its
  # old config, so without one it goes on dialling the nodes just deleted and
  # goes on logging them as failures, which reads as a pool that never settles.
  local deadline quiet_since now before after rc out
  hold
  restart_stack || return 1
  release
  quiet_since=$RESTARTED_AT
  deadline=$(( $(date +%s) + MAX ))
  while :; do
    sleep "$EVERY"
    now=$(date +%s)
    if (( now >= deadline )); then
      say "gave up after ${MAX}s with the pool still failing - nothing published"
      return 1
    fi
    hold
    before=$(pool_size)
    # Checked on every pass: the web page can turn them off while this waits.
    if (( before == 0 )); then
      release
      say "every subscription proxy is turned off - nothing to test or publish"
      return 0
    fi
    rc=0
    out=$(XRAY_CONFDIR="$CONFDIR" ALIVE_SINCE="$WINDOW" "$DIR/alive.sh" --prune 2>&1) || rc=$?
    after=$(pool_size)
    if (( rc == 2 )); then
      # ALIVE_MIN fired: everything failed at once, which is nearly always the
      # uplink rather than every node dying together. Publishing the pool now
      # would publish a list we have just been told is entirely dead.
      say "alive.sh refused to prune (ALIVE_MIN); nothing published"
      printf '%s\n' "$out" | sed 's/^/    /'
      return 1
    fi
    if (( rc != 0 )); then
      say "alive.sh exited $rc"
      printf '%s\n' "$out" | sed 's/^/    /'
      return 1
    fi
    if (( after < before )); then
      say "  pruned $(( before - after )), $after left - restarting"
      restart_stack || return 1
      (( after > 0 )) || { say "every node failed. Nothing published."; return 1; }
      quiet_since=$RESTARTED_AT
      release
    elif (( now - quiet_since >= QUIET )); then
      # A stopped xray logs no failures, so check that the quiet means anything.
      if ! systemctl is-active -q xray.service; then
        say "xray is not running. Nothing published."
        say "  To see why: journalctl -u xray"
        return 1
      fi
      say "settled: $after node(s), nothing failing for ${QUIET}s"
      release
      return 0
    else
      release
    fi
  done
}

publish() {
  local tmp
  (( $(pool_size) > 0 )) || return 0
  install -d -m 0755 "$(dirname "$OUT")"
  # Same directory as the destination, so the rename is atomic on one
  # filesystem: whatever is watching $OUT never reads a half-written list.
  tmp=$(mktemp "$OUT.XXXXXX")
  if ! "$DIR/sub2xray.py" --outdir "$CONFDIR" export > "$tmp"; then
    rm -f "$tmp"; say "export produced nothing - $OUT left as it was"; return 1
  fi
  # ⚠ Every line is a credential.
  chmod 0600 "$tmp"
  mv "$tmp" "$OUT"
  # "5 of 13" rather than "5": the pool and the export legitimately differ,
  # because duplicates collapse, and a bare number invites the wrong question.
  say "published $(grep -c . "$OUT") of $(pool_size) pool node(s) to $OUT"
}

# The selftest lives here rather than beside the script, like alive.sh's and
# sub2xray's. Body is unindented on purpose: it contains heredocs.
selftest() {
local SELF=$DIR/refresh.sh work; work=$(mktemp -d); trap 'rm -rf "$work"' RETURN
mkdir -p "$work/bin" "$work/conf" "$work/out"
export PATH="$work/bin:$PATH"
# Every stub appends here, so the ORDER of what happened is assertable and not
# just the fact of it.
export CALLS="$work/calls"
: > "$CALLS"
# A user that certainly exists, standing in for xray: check_exempt resolves it
# with id(1), and the nft stub below claims the ruleset exempts it.
export WHO; WHO=$(id -un)
ok() { echo "  ok - $1"; }
die() { echo "FAIL - $1" >&2; exit 1; }
at() { grep -n "$1" "$CALLS" | head -1 | cut -d: -f1; }

stub() { { echo '#!/usr/bin/env bash'; cat; } > "$work/bin/$1"; chmod +x "$work/bin/$1"; }
stub systemctl <<'EOF'
echo "systemctl $*" >> "$CALLS"
EOF
stub xray <<'EOF'
[[ "${1:-}" == "-test" ]] && exit 0
exit 1
EOF
# More after the rule than a pipe holds, so that nft fails, as the real one does,
# when a check stops reading at the rule.
stub nft <<'EOF'
echo "		meta skuid $(id -u "$WHO") return"
yes "		meta mark 0x00000002 return" | head -n 10000
EOF
# runuser -u <who> -- <cmd...>: record who, then run the rest. The point of the
# whole mechanism is that the fetch leaves as that user, so the test has to see
# it rather than just see a fetch happen.
stub runuser <<'EOF'
echo "runuser-as $2" >> "$CALLS"
shift 3
INSIDE_RUNUSER=1 exec "$@"
EOF
# Three nodes in, and the journal reports the second one failing. Once it has
# been pruned the tag is no longer in the pool, so alive.sh drops it as stale
# and every later check is quiet - which is what lets the loop settle.
stub curl <<'EOF'
echo "curl${INSIDE_RUNUSER:+ (direct)}" >> "$CALLS"
if [[ -n "${CURL_ALL_FAILS:-}" ]]; then exit 7; fi
if [[ -n "${CURL_DIRECT_FAILS:-}" && -n "${INSIDE_RUNUSER:-}" ]]; then exit 7; fi
cat <<'URIS'
vless://u1@a.example:443?security=tls&sni=a.example#one
vless://u2@b.example:443?security=tls&sni=b.example#two
vless://u3@c.example:443?security=tls&sni=c.example#three
URIS
EOF
stub journalctl <<'EOF'
echo 'vpn xray[1]: 2026/08/29 00:22:37.047795 [Warning] app/observatory/burst: error ping https://www.gstatic.com/generate_204 with prox-test-2: Head "https://www.gstatic.com/generate_204": context deadline exceeded'
EOF

printf 'test\thttps://example.invalid/sub.txt\n# a comment\n' > "$work/subs.txt"
"$DIR/sub2xray.py" --outdir "$work/conf" init >/dev/null 2>&1

export REFRESH_CONFLOCK="$work/conflock"

run() { env REFRESH_NO_ROOT_CHECK=1 XRAY_CONFDIR="$work/conf" REFRESH_SUBS="$work/subs.txt" \
   REFRESH_OUT="$work/out/working.txt" REFRESH_QUIET=2 REFRESH_EVERY=1 \
   REFRESH_MAX=60 REFRESH_LOCK="$work/lock" REFRESH_FETCH_USER="$WHO" \
   "$SELF" "$@"; }

out=$(run) || die "a clean cycle exited non-zero: $out"
grep -q 'refreshed 1 of 1' <<<"$out" || die "the subscription was not pooled: $out"
grep -q 'pruned 1, 2 left' <<<"$out" || die "the failing node was not pruned: $out"
grep -q 'settled: 2' <<<"$out" || die "the loop never settled: $out"
ok "one cycle pools, prunes what the journal reported, and settles"
grep -q 'is not in the live' <<<"$out" && die "it warned although the exemption is loaded: $out"
ok "an exemption that is loaded is not reported missing"

# ⚠ THE POINT OF THE MECHANISM. In full mode a captured fetch goes out through
# the very pool it is replacing, and a pool where everything died is blackholed
# by fallbackTag - so it could never repair one. The fetch has to leave as the
# user the output chain returns on, and nothing may be stopped to achieve it.
grep -q "runuser-as $WHO" "$CALLS" || die "the fetch did not run as the exempt user: $(cat "$CALLS")"
(( $(at "runuser-as") < $(at '^curl') )) || die "curl ran before the uid was dropped"
grep -q '^curl (direct)' "$CALLS" || die "the fetch did not inherit the dropped uid"
grep -q 'systemctl stop' "$CALLS" && die "the services were stopped; that is what this replaced"
ok "the fetch leaves as the exempt user, with nothing stopped"

[[ $(grep -c . "$work/out/working.txt") == 2 ]] || die "published the wrong count"
grep -q 'a.example' "$work/out/working.txt" || die "the survivors were not published"
grep -q 'b.example' "$work/out/working.txt" && die "a pruned node was published"
[[ "$(stat -c %a "$work/out/working.txt")" == "600" ]] \
  || die "the published list is not 0600: $(stat -c %a "$work/out/working.txt")"
ok "the survivors are published 0600, and the pruned node is not among them"

# ⚠ A prune that is not followed by a restart leaves the service dialling the
# nodes it just deleted, so it goes on logging them and the pool never settles.
[[ $(grep -c 'systemctl restart xray.service' "$CALLS") -ge 2 ]] \
  || die "the prune was not followed by its own restart: $(cat "$CALLS")"
ok "every prune is followed by a restart, or the journal keeps reporting it"

# ⚠ A pool nobody fetches any more must not survive the cycle. `pool` rewrites
# no other pool than the one it is named for, so a subscription dropped from $SUBS - or one
# that simply stops answering - would otherwise leave its nodes on disk for
# ever, probed every interval with no source left to vouch for them.
cat > "$work/conf/50-pool-gone-01.json" <<'EOF'
{"outbounds": [{"tag": "prox-gone-1", "protocol": "vless", "settings": {"vnext":
 [{"address": "stale.example", "port": 443, "users": [{"id":
 "00000000-0000-0000-0000-000000000000", "encryption": "none"}]}]}}]}
EOF
out=$(run) || die "a cycle with a stale pool file exited non-zero: $out"
[[ ! -e "$work/conf/50-pool-gone-01.json" ]]   || die "the pool of a subscription no longer listed survived the cycle"
grep -q 'stale.example' "$work/out/working.txt"   && die "a node from a pool nobody fetches any more was published"
ok "a pool no subscription fetches any more is gone by the end of the cycle"

# ...but clearing it first must never be able to leave an EMPTY confdir. A
# balancer selecting tags that no longer exist does not load, so a box that
# lost its uplink for one cycle would be one restart away from no config at all.
: > "$CALLS"
out=$(CURL_ALL_FAILS=1 run) || die "a total fetch failure should still publish: $out"
grep -q 'refreshed 0 of 1' <<<"$out" || die "the failure was not reported: $out"
grep -q 'putting the previous pool back' <<<"$out" || die "it did not restore: $out"
compgen -G "$work/conf/50-pool-test-*.json" >/dev/null   || die "every subscription failed and the pool was left empty"
grep -q 'a.example' "$work/out/working.txt" || die "the restored pool was not published"
ok "a cycle where nothing answers puts the previous pool back rather than emptying it"

# `systemctl stop` signals the whole cycle while it downloads, as the web page
# does when the proxy is turned off.
(cd "$work/conf" && sha256sum 50-pool-*.json) > "$work/pool.before"
cp "$work/bin/curl" "$work/curl.quick"
stub curl <<'EOF'
touch "$CALLS.fetching"; exec sleep 30
EOF
setsid env REFRESH_NO_ROOT_CHECK=1 XRAY_CONFDIR="$work/conf" REFRESH_SUBS="$work/subs.txt" \
  REFRESH_OUT="$work/out/working.txt" REFRESH_LOCK="$work/lock" REFRESH_FETCH_USER="$WHO" \
  "$SELF" > "$work/stopped.log" 2>&1 & pid=$!
for _ in $(seq 100); do [[ -e "$CALLS.fetching" ]] && break; sleep .1; done
[[ -e "$CALLS.fetching" ]] || die "the fetch never started: $(cat "$work/stopped.log")"
kill -TERM -- -"$pid"; wait "$pid" && die "a stopped cycle exited 0"
(cd "$work/conf" && sha256sum 50-pool-*.json) 2>/dev/null | cmp -s - "$work/pool.before" \
  || die "a stop while fetching lost the pool: $(ls "$work/conf")"
grep -q 'the previous pool is back' "$work/stopped.log" || die "it did not say so: $(cat "$work/stopped.log")"
cp "$work/curl.quick" "$work/bin/curl"
ok "a cycle stopped while it fetches puts the previous pool back"

# A host that is blocked on the direct path but reachable through the pool: the
# retry is the thing stopping the services could never have offered.
: > "$CALLS"
out=$(CURL_DIRECT_FAILS=1 run) || die "the proxied retry did not save the fetch: $out"
grep -q 'direct fetch failed - retrying through the proxy' <<<"$out" \
  || die "it did not fall back to a captured fetch: $out"
grep -q 'refreshed 1 of 1' <<<"$out" || die "the retry did not produce a pool: $out"
ok "a direct fetch that fails is retried through the proxy"

# A ruleset without the exemption is the silent case: the fetch is captured and
# a dead pool blackholes it, for ever, with every subscription just "failing".
cp "$work/bin/nft" "$work/nft.exempt"
stub nft <<'EOF'
echo "        ip daddr 10.0.0.0/8 return"
EOF
out=$(run) || die "a missing exemption is a warning, not a refusal: $out"
grep -q "skuid $WHO return' is not in the live" <<<"$out" \
  || die "the missing exemption was not reported: $out"
# ...but no table at all is a first run, before the capture has ever started.
# Nothing is being captured, so there is nothing to bypass and nothing to say.
stub nft <<'EOF'
[[ "${2:-}" == "table" ]] && exit 1
echo "        ip daddr 10.0.0.0/8 return"
EOF
out=$(run) || die "a first run with no ruleset must not fail: $out"
grep -q 'is not in the live' <<<"$out" && die "it warned when nothing is captured: $out"
ok "no capture loaded at all is not reported as a missing exemption"
cp "$work/nft.exempt" "$work/bin/nft"
ok "an exemption missing from the LIVE ruleset is said out loud, not assumed"

# The web page's change holds the lock: a cycle waits before it touches the pool,
# and lets the lock go while it waits for the pool to settle.
"$DIR/sub2xray.py" --outdir "$work/conf" init --force --mode full >/dev/null 2>&1
( flock 9; touch "$work/held"; sleep 2; grep -c . "$CALLS" > "$work/while-held" ) \
  9>"$work/conflock" &
for _ in $(seq 50); do [[ -e "$work/held" ]] && break; sleep .1; done
: > "$CALLS"
out=$(run) || die "a cycle that had to wait failed: $out"
wait
[[ "$(cat "$work/while-held")" == 0 ]] || die "it fetched while a change held the lock: $out"
grep -q '"full:a.example"' "$work/conf/10-routing.json" \
  || die "dns-nodes does not name the refreshed pool: $out"
ok "a cycle waits for a change from the web page, and keeps dns-nodes on the pool's names"

# Restarting and pruning (alive.sh reads the journal) both happen under the lock.
for t in systemctl journalctl; do
  cp "$work/bin/$t" "$work/$t.plain"
  sed -i "1a flock -n \"\$REFRESH_CONFLOCK\" true && echo \"unlocked $t \$1\" >> \"\$CALLS\"" "$work/bin/$t"
done
stub sleep <<'EOF'
flock -n "$REFRESH_CONFLOCK" true && echo free >> "$CALLS" || echo held >> "$CALLS"
exec /usr/bin/sleep "$@"
EOF
: > "$CALLS"
out=$(run) || die "a clean cycle exited non-zero: $out"
grep -q '^free' "$CALLS" || die "the lock was never free while the pool settled: $(cat "$CALLS")"
grep -q '^held' "$CALLS" && die "the lock was held while waiting: $(cat "$CALLS")"
grep -qE '^unlocked (systemctl restart|journalctl)' "$CALLS" \
  && die "it restarted or pruned without the lock: $(cat "$CALLS")"
rm "$work/bin/sleep"
mv "$work/systemctl.plain" "$work/bin/systemctl"
mv "$work/journalctl.plain" "$work/bin/journalctl"
ok "the lock is free while the cycle waits, and held while it restarts and prunes"

# Stopped after the first of two subscriptions was pooled, dns-nodes names only
# that one's server until the old pool and its names are back.
printf 'one\thttps://one.invalid/sub.txt\ntwo\thttps://two.invalid/sub.txt\n' > "$work/two.txt"
cp "$work/bin/curl" "$work/curl.quick"
stub curl <<'EOF'
[[ "${!#}" == *two.invalid* ]] && { touch "$CALLS.second"; exec sleep 30; }
echo 'vless://u9@z.example:443?security=tls&sni=z.example#z'
EOF
setsid env REFRESH_NO_ROOT_CHECK=1 XRAY_CONFDIR="$work/conf" REFRESH_SUBS="$work/two.txt" \
  REFRESH_OUT="$work/out/working.txt" REFRESH_LOCK="$work/lock" REFRESH_FETCH_USER="$WHO" \
  "$SELF" > "$work/stopped.log" 2>&1 & pid=$!
for _ in $(seq 100); do [[ -e "$CALLS.second" ]] && break; sleep .1; done
[[ -e "$CALLS.second" ]] || die "the second fetch never started: $(cat "$work/stopped.log")"
kill -TERM -- -"$pid"; wait "$pid" && die "a stopped cycle exited 0"
grep -q '"full:a.example"' "$work/conf/10-routing.json" && ! grep -q '"full:z.example"' "$work/conf/10-routing.json" \
  || die "dns-nodes does not name the restored pool: $(cat "$work/stopped.log")"
cp "$work/curl.quick" "$work/bin/curl"
ok "a stopped cycle puts the old pool's names back in dns-nodes"

# Two cycles must not run at once: they restart the same services and rewrite
# the same pool files.
# Held by a subshell rather than `flock <file> sleep`, whose child inherits the
# descriptor and goes on holding the lock after the flock process is killed.
( flock 9; sleep 3 ) 9>"$work/lock" &
sleep 0.3
: > "$CALLS"
out=$(run) || die "an overlapping run must exit 0, not fail"
grep -q 'already running' <<<"$out" || die "the lock did not hold: $out"
[[ ! -s "$CALLS" ]] || die "it touched the services anyway: $(cat "$CALLS")"
wait
ok "an overlapping run exits without touching the services"

# One link with a value xray refuses must not cost the cycle every other node.
stub xray <<'EOF'
[[ "$*" != *stdin:* ]] || ! grep -o '"id": "u2"'
EOF
stub journalctl </dev/null
out=$(run 2>&1) || die "one refused link failed the whole cycle: $out"
grep -q 'b.example:443 - the installed xray refuses' <<<"$out" || die "the refused link was not named: $out"
grep -q '"u2"' <<<"$out" && die "xray's own error put a user id in the log: $out"
grep -q 'settled: 2' <<<"$out" || die "the other links did not survive it: $out"
grep -q 'b.example' "$work/out/working.txt" && die "the refused link was published"
ok "a link xray refuses is skipped and named, and the rest is published"

# A config xray will not load must never reach a restart: the ruleset would
# tproxy every packet at a port with nothing behind it. Nothing was stopped, so
# the running service simply carries on with what it already loaded.
cp "$work/out/working.txt" "$work/out/expected"
stub xray <<'EOF'
[[ "$*" != *stdin:* ]] || exit 0
echo "Failed to start: common/uuid: invalid UUID: 5ec2e700-1111-4bbb-8ccc-9999999" >&2; exit 23
EOF
: > "$CALLS"
out=$(run 2>&1) && die "a failing xray -test should have failed the cycle"
grep -q 'xray -test FAILED' <<<"$out" || die "the -test failure was not reported: $out"
grep -q 'keeps the config it already loaded' <<<"$out" || die "it did not say what survives: $out"
grep -qE 'systemctl (start|restart|stop)' "$CALLS" \
  && die "it touched the services against a config that does not load"
ok "a bad config leaves the running service alone rather than restarting into it"
grep -q 5ec2e700 <<<"$out" && die "xray's own error put a user id in the log: $out"
ok "xray's own error, which can quote a user id, stays out of the log"

# ...and a cycle that does not settle must leave the previous list alone.
stub xray <<'EOF'
[[ "${1:-}" == "-test" ]] && exit 0
exit 1
EOF
stub journalctl <<'EOF'
echo 'vpn xray[1]: [Warning] app/observatory/burst: error ping https://x with prox-test-1: boom'
echo 'vpn xray[1]: [Warning] app/observatory/burst: error ping https://x with prox-test-3: boom'
EOF
out=$(env REFRESH_NO_ROOT_CHECK=1 ALIVE_MIN=5 XRAY_CONFDIR="$work/conf" REFRESH_SUBS="$work/subs.txt" \
  REFRESH_OUT="$work/out/working.txt" REFRESH_QUIET=2 REFRESH_EVERY=1 REFRESH_FETCH_USER="$WHO" \
  REFRESH_MAX=20 REFRESH_LOCK="$work/lock" "$SELF") && die "a refused prune should fail the cycle"
grep -q 'nothing published' <<<"$out" || die "it did not say the publish was skipped: $out"
cmp -s "$work/out/working.txt" "$work/out/expected" \
  || die "a cycle that did not settle overwrote the published list"
ok "a cycle that cannot settle leaves the last good list in place"

# A stopped xray logs no failures, and that silence must not pass for a healthy
# pool: neither when systemd refuses the start, nor when xray dies after it.
stub journalctl </dev/null
for dead in 'restart xray.service|xray did not start again' \
            'is-active -q xray.service|xray is not running'; do
stub systemctl <<EOF
[[ "\$*" != "${dead%|*}" ]]
EOF
out=$(run 2>&1) && die "a cycle without a running xray exited 0: $out"
grep -q "${dead#*|}" <<<"$out" || die "it did not say '${dead#*|}': $out"
cmp -s "$work/out/working.txt" "$work/out/expected" \
  || die "a cycle without a running xray overwrote the published list"
done
ok "a cycle whose xray does not run again fails and publishes nothing"

# A proxy turned off on the web page stays off, your own proxies are left alone,
# and a cycle whose subscription proxies are all off is not a failure.
off_cycle() {   # <node number>...
  local entries="" n letters=(- a b c)
  for n in "$@"; do
    entries+=${entries:+,}"{\"from\":\"test\",\"outbound\":{\"tag\":\"prox-test-$n\",\"protocol\":\"vless\",\"settings\":{\"address\":\"${letters[$n]}.example\",\"port\":443,\"id\":\"u$n\"}}}"
  done
  echo "{\"proxies\":[$entries]}" > "$work/disabled.json"
  run 2>&1
}
stub journalctl </dev/null
stub systemctl <<'EOF'
echo "systemctl $*" >> "$CALLS"
EOF
printf '{"outbounds":[{"tag":"prox-manual-home","protocol":"vless","settings":{"address":"home.example","port":443,"id":"u9","encryption":"none"}}]}\n' > "$work/conf/60-manual.json"
cp "$work/conf/60-manual.json" "$work/manual.expected"
out=$(off_cycle 1) || die "a cycle with a proxy turned off failed: $out"
grep -q 'a.example' "$work/conf"/50-pool-*.json "$work/out/working.txt" && die "a proxy that is off came back"
grep -q 'b.example' "$work/out/working.txt" || die "the others were not published: $out"
cmp -s "$work/conf/60-manual.json" "$work/manual.expected" || die "your own proxies were changed"
grep -q 'home.example' "$work/out/working.txt" && die "your own proxy was published"
ok "a proxy that is off stays off after a refresh, and your own are left alone"

cp "$work/out/working.txt" "$work/out/expected"
: > "$CALLS"
out=$(off_cycle 1 2 3) || die "a cycle with every subscription proxy off failed: $out"
grep -q 'every subscription proxy is turned off' <<<"$out" || die "it did not say why: $out"
grep -q '^systemctl restart xray.service' "$CALLS" || die "xray kept the old pool: $(cat "$CALLS")"
cmp -s "$work/out/working.txt" "$work/out/expected" || die "the published list changed"
ok "with every subscription proxy off a cycle restarts xray and ends cleanly"

# The web page removes a pool file as you turn its last proxy off.
stub systemctl <<EOF
[[ "\$1" != restart ]] || rm -f "$work"/conf/50-pool-*.json
EOF
rm "$work/disabled.json"
out=$(run 2>&1) || die "turning every subscription proxy off mid-cycle failed it: $out"
grep -q 'every subscription proxy is turned off' <<<"$out" || die "it did not say why: $out"
cmp -s "$work/out/working.txt" "$work/out/expected" || die "the published list changed"
ok "with every subscription proxy turned off while it waits, a cycle ends cleanly"

stub systemctl <<'EOF'
echo "systemctl $*" >> "$CALLS"
EOF
rm -f "$work/conf"/50-pool-*.json
out=$(CURL_ALL_FAILS=1 run 2>&1) && die "nothing answered and there was no pool, yet: $out"
ok "a cycle where nothing answers and there is no pool to put back fails"

rm "$work/conf/60-manual.json"
printf '{"outbounds":[{"tag":"prox-test-4","protocol":"vless","settings":{"address":"d.example","port":443,"id":"u4","encryption":"none"}}]}\n' \
  > "$work/conf/50-pool-test-01.json"
out=$(off_cycle 1 2 3) || die "a cycle whose offered proxies are all off failed: $out"
grep -q 'd.example' "$work/conf"/50-pool-*.json || die "xray was left with no proxy: $out"
grep -q 'previous pool back' <<<"$out" || die "it did not say so: $out"
ok "a refresh that would leave no proxy at all keeps the previous pool"

rm "$work/disabled.json"
cp "$work/out/working.txt" "$work/out/expected"
stub journalctl <<'EOF'
for n in 1 2 3; do echo "vpn xray[1]: [Warning] app/observatory/burst: error ping https://x with prox-test-$n: boom"; done
EOF
out=$(ALIVE_MIN=0 run 2>&1) && die "pruning every proxy was reported as success: $out"
cmp -s "$work/out/working.txt" "$work/out/expected" || die "the published list changed"
ok "a cycle that prunes every proxy fails and publishes nothing"
stub journalctl </dev/null
rm -f "$work/disabled.json" "$work/conf/60-manual.json"

: > "$CALLS"
stub systemctl <<'EOF'
echo "systemctl $*" >> "$CALLS"
[[ "$*" != "start xray-nftables.service" ]]
EOF
out=$(run 2>&1) || die "a capture that fails to load stopped the cycle: $out"
grep -q '^systemctl start xray-nftables.service' "$CALLS" || die "the capture was not started"
ok "a capture that fails to load does not stop the cycle, because xray still runs"

# A fast xray reports a refused node before `systemctl restart` returns. The old
# process can log right up to that restart, and its failures must not count.
stub xray <<'EOF'
[[ "${1:-}" == "-test" ]] || exit 1
date +%s.%N > "$CALLS.old"
EOF
stub systemctl <<'EOF'
echo "systemctl $*" >> "$CALLS"
[[ "$1" != restart ]] || { date +%s.%N > "$CALLS.new"; sleep 1.1; }
EOF
stub journalctl <<'EOF'
while [[ "$1" != --since ]]; do shift; done
from=$(date -d "${2/%s/ sec}" +%s.%N)
for f in "1 $(cat "$CALLS.old")" "2 $(cat "$CALLS.new")"; do
  awk -v from="$from" -v at="${f#* }" 'BEGIN { exit !(at >= from) }' || continue
  echo "vpn xray[1]: [Warning] app/observatory/burst: error ping https://x with prox-test-${f%% *}: EOF"
done
EOF
out=$(run) || die "a cycle with an early failure exited non-zero: $out"
grep -q 'pruned 1, 2 left' <<<"$out" || die "the early failure was missed, or an old one counted: $out"
grep -q 'b.example' "$work/out/working.txt" && die "the node that failed early was published"
ok "a failure logged before the restart returns is pruned, one from the old process is not"

# Free lists: a third word on a line. Off until REFRESH_FREE=on; then a list that
# does not answer stops nothing, and no config of Mahsa's is published.
stub xray <<'EOF'
exit 0
EOF
stub systemctl </dev/null
stub journalctl </dev/null
stub curl <<'EOF'
echo "curl ${!#}" >> "$CALLS"
[[ -z "${CURL_ALL_FAILS:-}" ]] || exit 7
link() { echo "vless://u@$1:443?security=tls&sni=$1"; }
case "${!#}" in
  *mahsanet*) link mahsa.example ;;
  *wide*) link w1.example; link w2.example ;;
  *gone*) exit 22 ;;
  *) link a.example ;;
esac
EOF
printf '%s\n' 'test https://example.invalid/sub.txt' 'wide https://wide.invalid/list free' \
  'mahsa https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt free' \
  'gone https://gone.invalid/list free' > "$work/subs.txt"
rm -f "$work/conf"/50-pool-*.json
: > "$CALLS"
out=$(run 2>&1) || die "a cycle with free lists off failed: $out"
grep -qE 'wide|mahsanet|gone' "$CALLS" && die "a free list was fetched while free lists are off"
[[ $(cat "$work/out/working.txt") == *a.example* ]] || die "the subscription was not published"
ok "free lists are left alone until REFRESH_FREE=on"

out=$(REFRESH_FREE=on run 2>&1) || die "a cycle with free lists failed: $out"
grep -q 'free: kept 0 that answered, added 3 new, 3 in total' <<<"$out" || die "not filled: $out"
grep -q 'gone: no answer' <<<"$out" || die "the dead list was not named: $out"
for host in a w1 w2; do
  grep -q "$host.example" "$work/out/working.txt" || die "$host.example was not published: $out"
done
grep -q 'mahsa.example' "$work/conf"/50-pool-mahsa-*.json || die "Mahsa's proxy is not in the pool"
grep -q 'mahsa.example' "$work/out/working.txt" && die "a config from Mahsa was published"
ok "free lists fill the pool, a dead one stops nothing, and Mahsa's configs are not published"

out=$(REFRESH_FREE=on CURL_ALL_FAILS=1 run 2>&1) || die "a cycle where nothing answers failed: $out"
grep -q 'free: kept 3 that answered, added 0 new, 3 in total' <<<"$out" || die "survivors were lost: $out"
grep -q 'mahsa.example' "$work/out/working.txt" && die "a config from Mahsa was published"
ok "free proxies that still answer stay when no list answers"

echo "selftest ok"
}

(( ! RUNTEST )) || { selftest; exit 0; }

# Skipped only by the selftest, which stubs every command that would need it.
# It bypasses a friendly message, not a permission: without real root the
# systemctl calls below fail on their own.
[[ $EUID -eq 0 || -n "${REFRESH_NO_ROOT_CHECK:-}" ]] || {
  echo "run as root: sudo $0" >&2; exit 1; }
for t in jq curl systemctl xray runuser nft; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }
done

# One cycle at a time. A cycle can outlast its own interval - it waits for the
# pool to go quiet - and two of them would stop and start the same services and
# rewrite the same pool files underneath each other. Exit 0, not an error: the
# previous run is doing the work.
exec 9>"$LOCK"
flock -n 9 || { say "another refresh is already running - exiting"; exit 0; }

FETCHING=0
WORK=$(mktemp -d); trap cleanup EXIT
RESTARTED_AT=0
WINDOW=

say "refresh starting, confdir $CONFDIR"
check_exempt || true      # a warning, not a refusal: the retry may still work
hold
fetch_pools
release
settle
"$DIR/sub2xray.py" --outdir "$CONFDIR" free --settled
publish

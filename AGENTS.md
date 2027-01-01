# AGENTS.md

This file is for coding agents working in this repository. `CLAUDE.md` is a symlink to it.

## What the project is

xray-tproxy is a transparent proxy for a Linux host or a LAN.
nftables captures traffic and hands it to one xray process.
xray sends it out through a pool of subscription nodes behind a latency-picked balancer.
A systemd timer refreshes the pool, prunes nodes that stop answering, and publishes the survivors.
A Docker container posts the published list to Telegram when it changes.
A web page turns the proxy and the schedule on and off, starts a refresh, manages the proxies, takes free ones from public lists, switches what goes through them, edits the listed sites, sets fragmentation, puts WARP before or after the proxies, connects Psiphon after them, changes every other setting and shows status and logs.

The README is the user-facing guide. Read it before changing anything.

## How the parts fit

| part | role |
|---|---|
| `install.sh`, `uninstall.sh` | put the systemd units, the nftables ruleset and the policy route in place, and take them out again. Both run as root. |
| `nftables.conf` | the capture ruleset. Owns one table, `ip xray`. |
| `capture.nft` | the values the ruleset includes. Installed once, then the user's. |
| `webui/server.py`, `webui/index.html` | the web page. Runs as `xray-ui`, which has no rights. |
| `webui/helper.py` | the only part of the page that runs as root, once per request. It imports `sub2xray.py` from the checkout for the routing and proxy edits, and runs `alive.sh --failed` for their state. |
| `webui/warp.py` | part of the helper: gets the WARP identity from Cloudflare. |
| `webui/settings.py` | part of the helper: every other setting, where it is kept, how it is checked and written. |
| `systemd/xray-ui*` | the page's service, and the socket that starts the helper. |
| `systemd/xray.service` | runs xray with the confdir. Its `ExecStartPre` is `xray -test`. |
| `systemd/xray-nftables.service` | loads the ruleset and the policy route. It follows `xray.service` both ways: loaded when xray starts, unloaded when xray stops or fails for good. |
| `systemd/selftest.sh` | runs those two units in throwaway containers and checks that. |
| `psiphon/run.py` | runs Psiphon's console client for `xray-psiphon.service`, dialing through the proxies, and logs only what is safe. |
| `psiphon/build.sh` | builds that client from a pinned release. Runs as root, with Docker. |
| `systemd/xray-psiphon{,-net}.service` | the client, and the tun device xray sends into. Enabled by the page only while Psiphon is on. |
| `systemd/xray-refresh.{service,timer}` | runs `refresh.sh` every 30 minutes, measured from the end of the last cycle. |
| `sub2xray.py` | builds the xray confdir from subscriptions and free lists (`init`, `pool`, `free`, `export`, `names`). |
| `refresh.sh` | one refresh cycle: fetch, restart, prune until quiet, publish. |
| `alive.sh` | reads the xray journal to find dead nodes, prunes them from the pool with `--prune`, and lists them for the page with `--failed`. |
| `wg-peer.sh` | manages a WireGuard inbound and its peers in the confdir. |
| `telegram/` | a Telethon bot in a container that posts new nodes to a Telegram chat. |

Runtime state lives outside the checkout: `/etc/xray/` for config and subscriptions, `/var/lib/xray/` for the published list.
Nothing in the checkout is a secret, but the files these scripts write there are.

## Invariants that are easy to break

- The error log stays on stdout. Pointing `log.error` at a file makes `alive.sh` report a pool where nothing ever fails.
- The capture must go when xray stops or systemd gives up on it, or the host stays offline, and must come back with xray, or traffic goes out unproxied without any error. `BindsTo=` and `ExecStopPost=` in `xray-nftables.service` and `Wants=` and `RestartMode=` in `xray.service` do that together. Run `systemd/selftest.sh` after touching either unit.
- The `meta skuid $XRAY_USER return` rule is the first rule of the output chain in `nftables.conf`. It stops xray capturing its own traffic. Keep the user name in sync with `systemd/xray.service`.
- The ports in `KEEP_DIRECT_PORTS` must stay out of the capture on both sides, or packets are dropped silently. The page's port is one of them, so the page opens when the proxy is off or broken.
- WARP is in one place at a time, before the proxies or after them. `apply_chain` in `sub2xray.py` owns `20-chain.json`, the `after` and test rules and every proxy's `dialerProxy`. A rule that sends to the proxies says `balancerTag: lb`, or `outboundTag: after` while WARP is after them, so ask `through()`, never for `lb`.
- The WARP identity's key is in `/etc/xray/warp.json` and `20-chain.json` only. Keep it out of `10-routing.json`, which the page shows, and out of every reply and log.
- The capture leaves replies to xray's own UDP alone, found by this router's address and the mark on their socket, so whatever xray sends over UDP keeps `mark: 2`. Without that rule a router with a public address loses them, WARP's among them. Without the address test, traffic from home that happens to use the port of such a socket goes out unproxied.
- The helper takes only the requests it names, checks every value and never takes a command, or a path it writes to or runs, but for the connection log, which must be a file in `/var/log/xray`. No reply may carry xray's own error text, except the log request, which returns the unit's journal messages unredacted.
- A setting ends up in a unit drop-in, `capture.nft` or an env file that root reads, so `settings.py` matches each value in full before writing it.
- `xray.service` is installed in `/etc/systemd/system`, because a distro package of xray replaces the one in `/usr/lib` on every update.
- Settings the page saves for a unit go in `zz-xray-ui.conf` drop-ins, never in the unit files, which `install.sh --force-units` replaces.
- The WireGuard inbound needs `sniffing`, or no domain rule matches a peer's traffic and its listed sites go out unproxied without any error. Its `ipsExcluded` keeps LAN servers reachable by name.
- While something stands after the proxies, every rule that sent to `lb` sends to the `after` outbound (`route_chain`), so a rule is the proxies' when `through` says so. The `after-in` inbound must go to `lb`, above every other rule, or the link loops into itself.
- Psiphon's `after` outbound is bound to the device by name, which makes it fail when the device is gone. A mark and a route alone would send it out directly. Xray 26.3.27 connects directly anyway.
- `xray-psiphon` reaches loopback only (`IPAddressDeny=any`), so it cannot go around the proxies. Its settings file and the client's notices carry IDs and addresses; `run.py` logs neither.
- The page must not start with, stop with or depend on `xray.service`.
- The page is HTTPS only until the user turns plain HTTP on, and HTTP then answers private addresses only, because everything the page shows and takes, the password and private keys included, crosses it in clear. The sign-in cookie and the `Origin` check follow the scheme of each connection: a browser drops a `Secure` or `__Host-` cookie that comes over HTTP.
- The page finds the rules it changes by their shape (`switched_rules` and `sites_rule` in `sub2xray.py`). `init` must keep writing that shape.
- The helper and `refresh.sh` change the confdir under `/run/xray-conf.lock`. `refresh.sh` releases it while it waits.
- The `dns-proxied` server needs `skipFallback`, or xray asks it first for every name that is not listed too, without any error. `dns-direct` must not have it, because listed names fall back to it.
- While everything uses the pool, the `dns-nodes` server has to name every proxy and subscription host, or a router with its own DNS service goes offline. Whatever adds a node or a subscription calls `sync_node_names`.
- `uninstall.sh` tears the ruleset and policy route down before it deletes any unit. Keep that order.
- Your own proxies live in `60-manual.json`, outside the pool glob, so a refresh never prunes or publishes them. Keep them there.
- `/etc/xray/chain.json` owns fragmentation and what stands before and after the proxies, and whatever writes a proxy file applies it (`write_pool` and `write_outbounds` in `sub2xray.py`), so the masks in a pool file are output, never input.
- Fragmentation stays two stacked `finalmask.tcp` entries (`fragment_masks`). Stock Xray waits after every piece, so one entry with MahsaNG's numbers costs seconds per connection.
- A proxy that is off is in `/etc/xray/disabled.json` and nowhere in the confdir, or `pool` brings it back. It is matched by server and credential (`node_id`), because tags are positional.
- A config from a Mahsa list is never published. `free_pools` in `sub2xray.py` notes them in `/etc/xray/free.json` before it writes a pool, and `export` leaves them out.
- The free lists' pools are written by `sub2xray.py free`, never by `pool`. Their proxies that still answer outlive a refresh, unlike a subscription's.
- The published list `/var/lib/xray/working.txt` contains credentials. Do not copy it into the repository, logs, tests or issue text.
- One outbound xray does not accept stops the whole confdir from loading. `sub2xray.py` must refuse such a link by name; `pool` asks the installed xray about every node it is about to write, and the page about every proxy you add. That test passes some XHTTP hosts that crash a running xray, so `url_host()` refuses them.
- Xray's own error can quote a user ID or a key. Do not print it where the journal keeps it.
- The socks/http inbound defaults to `0.0.0.0` with no auth.
- Probe cost grows with the whole pool, not per subscription.

## Safe checks

Never run `install.sh`, `uninstall.sh`, `psiphon/build.sh`, `refresh.sh`, `alive.sh`, `wg-peer.sh`, `webui/helper.py` (other than its selftest) or `nftables.conf` against a real host.
Those scripts change routing, firewall rules, systemd units, and files in `/etc/xray`.
A mistake can cut off the machine's own network connections.
Do not start `xray`, `xray-nftables`, or the Telegram container on a machine that carries real traffic.

Checks that touch nothing outside the working copy:

```sh
bash -n install.sh uninstall.sh refresh.sh alive.sh wg-peer.sh psiphon/build.sh   # syntax
python3 -m py_compile sub2xray.py telegram/bot.py webui/*.py psiphon/run.py   # syntax
./refresh.sh selftest      # stubs systemctl, curl, journalctl and xray
./alive.sh selftest        # stubs journalctl
./uninstall.sh selftest    # runs against a temp root with stubbed nft and ip
python3 sub2xray.py selftest
python3 webui/helper.py selftest   # stubs systemctl, nft, ip, ss, journalctl, xray, docker, wg, qrencode and curl; needs jq
python3 webui/server.py selftest   # a local server with a stubbed helper; needs openssl
python3 psiphon/run.py selftest   # a stand-in client
python3 telegram/bot.py selftest
docker compose -f telegram/docker-compose.yml config -q
systemd/selftest.sh        # needs Docker 28 or newer; runs the two units in containers, keeps their image
```

`wg-peer.sh selftest` needs `wg`, `jq` and `qrencode`.
`python3 sub2xray.py selftest --xray PATH` also loads every supported link type into a real xray binary, and checks that links it refuses are skipped. It runs `xray -test` only, starts no service, and needs `openssl`, for a WARP key, and the geo `.dat` files beside the binary or in `XRAY_LOCATION_ASSET`.
Run it when a change touches the generated config, and against each new Xray release.
`nftables.conf` can be syntax-checked with `unshare -rn nft -c -f` on a copy. In the copy, point its `include` at a copy of `capture.nft` whose `XRAY_USER` is a user that exists, because `meta skuid` needs a real user at parse time.
Run any check that needs an edited script in a scratch copy, never in the checkout.

## Editing rules

- Keep the scripts as they are unless the change is what the task asks for. Do not refactor while fixing.
- Keep each script's `--help` and `selftest` working. The selftests are the cheapest proof a change did not break the capture.
- Comments in code only where the code cannot say why. Keep them short. Do not use comments as memory.
- Documentation is in English. The README and this file are the places for explanations. Update them in the same change when behaviour changes.
- Never put a subscription address, proxy node, WireGuard key, bot token, chat id, Telegram detail or any other private value in the repository. The `*.example` files hold placeholders only.
- Ignored paths (`conf/`, `subs/`, `subscriptions.txt`, `working.txt`, `telegram/config.ini`, session files) must stay ignored.
- Commit messages and pull request text follow the existing style on `main`: a conventional type and a short imperative summary.

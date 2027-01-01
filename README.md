# xray-tproxy

A transparent proxy for a host or a LAN. nftables captures traffic and hands it to one xray, which sends it out through a pool of subscription nodes behind a latency-picked balancer. A timer refreshes that pool, prunes whatever stops answering, and publishes the survivors; a container posts the list to Telegram when it changes.
A web page on the router turns it on and off, manages the proxies, chooses what goes through them, can fragment their TLS hello or put Cloudflare's WARP before or after them, can connect [Psiphon after them](#psiphon-after-the-proxies), changes the other settings and shows what it is doing.

## Setup

```sh
sudo ./install.sh                              # users, dirs, units, ruleset, web page
export XRAY_CONFDIR=/etc/xray/conf
sudo -E ./sub2xray.py init                     # inbounds + routing, once
sudoedit /etc/xray/conf/domains.txt            # what gets proxied; init --force to apply

sudoedit /etc/xray/subscriptions.txt           # "<pool-name> <url>", one per line
sudo REFRESH_QUIET=60 REFRESH_MAX=300 /usr/local/bin/xray-refresh   # first cycle, shortened

sudo ./install.sh                              # validates the confdir, enables both services
sudo systemctl enable --now xray-refresh.timer # every 30 min from here
```

The second `install.sh` is not a typo: the first had no config to check, the second runs `xray -test` against it and only then starts xray and the capture.

Then the Telegram publisher:

```sh
cd telegram
cp config.ini.example config.ini && $EDITOR config.ini   # api_id, api_hash, bot_token, chat_id
docker compose up -d
```

`api_id`/`api_hash` from [my.telegram.org](https://my.telegram.org), token from `@BotFather`. `chat_id` takes a channel, supergroup or group - all `-100…` except basic groups.

**Add the bot before starting it.** For a channel that means *Manage channel -> Administrators -> Add admin*, leaving "Post Messages" on: a channel accepts posts only from admins, so a bot that is merely subscribed cannot publish. A group only needs the bot as a member. The id is resolved once at startup and the container exits with the reason if it cannot be.

`install.sh` puts `xray.service` in `/etc/systemd/system/` and the other units in `/usr/lib/systemd/system/`.
A distro package of xray, such as Arch's `xray-bin`, has its own `xray.service` in `/usr/lib` and writes it again on every update.
The one in `/etc` wins over it, so a package update leaves this project's settings in effect.

To remove it: `sudo ./uninstall.sh` stops the services and unloads the capture, then removes the web page and Psiphon's service and client, their accounts and the unit drop-ins the page wrote, leaving a package's own `xray.service` alone and keeping your confdir, the published list, the proxies you turned off, the fragmentation setting, the WARP identity, Psiphon's settings file, WireGuard's keys and the page's password and certificate. `--purge` deletes those and the `xray` user too. It tears the ruleset and the policy route down **before** deleting the units, and stops with them intact if that did not work - their `ExecStopPost` is the only other thing that can unload the capture, and a half-removed one leaves the host with no network.

> **The checkout has to stay where it is.** `/usr/local/bin/xray-refresh` and `/usr/local/bin/xray-ui-helper` are symlinks into it, and `refresh.sh` finds `alive.sh` and `sub2xray.py` beside itself.

## The web page

`install.sh` starts a page on port 2081 of every address the router has, over HTTPS.
It prints the address, and on the first run a password and the certificate's fingerprint.
Those two are printed only once.
The router makes its own certificate, so a browser warns the first time.
Some browsers, such as Chrome, ask again after a while, and the fingerprint should be the same each time.
Compare the fingerprint it shows with the printed one, then accept it.
It can [answer over plain HTTP too](#plain-http) once you turn that on.

The page can:

- turn the proxy on and off, and keep it that way across a restart of the router
- run a refresh now, and turn the refresh schedule on and off
- add your own proxies from a link or from JSON, edit and remove them
- take free proxies from public lists
- remove several proxies at once: the ones you select, the failing ones or all of them
- turn any proxy off and on, your own and the subscriptions'
- copy any one proxy as a link
- copy the published list, as links or as one block
- switch between sending only the listed sites through the proxies and sending everything
- add sites to the list and remove them
- turn fragmentation of the proxies' TLS hello on and off, and change its numbers
- put WARP before the proxies or after them
- connect Psiphon after the proxies and choose its country
- show the status and the log of `xray`, `xray-nftables`, `xray-refresh.timer` (shown as xray-timer), `xray-refresh` and, while Psiphon is on, `xray-psiphon`
- change every other setting on its Settings page

A log is shown unredacted, and xray's errors can quote a user ID or a key.
Treat a downloaded log as a secret.

### Proxies

**Add proxy** takes one link (`vless`, `vmess`, `trojan`, `ss`, `hysteria2` or `socks`) or one xray outbound as JSON.
SOCKS does not encrypt, so a `socks` link suits a proxy on your own network, such as an app on your phone.
Your own proxies are kept in `60-manual.json`, tagged `prox-manual-<name>`, so the balancer picks among them too.
A refresh never changes or removes them, and they are not published, so Telegram does not get them.
The page sets the tag and the mark the capture needs.
JSON with `vnext` or `servers` is stored in the flat form that current xray requires.

A proxy you turn off moves, whole, to `/etc/xray/disabled.json`, which only root reads.
`sub2xray.py pool`, and so every refresh, leaves out each entry with the same server and credential, before `REFRESH_LIMIT` applies.
The published list still holds it until the next refresh.
Turned on again, it goes back without waiting for a refresh.
If every subscription proxy is off, a refresh tests and publishes nothing, and the published list stays as it was.
If none of your own proxies is on and the subscriptions offer only proxies that are off, the refresh keeps the previous pool.

Tick proxies, your own and the subscriptions', to remove several at once.
**Remove failing** takes the ones marked Failing since, and **Remove all** takes every proxy.
After **Remove all**, add another proxy before you apply, because the page never removes the last one that is on.
The page asks once for the whole lot, then the removal waits for **Test and apply** like any other change.
Your own proxies do not come back.
A refresh can bring a subscription's proxy back while the subscription still offers it, even one that was off.
To keep one out, turn it off instead.
The published list still holds a removed one until the next refresh.

**Failing since** means xray's own test of that proxy failed lately and since xray last started.
Lately is the last 60 minutes, or what you set under Count failures over the last.
**No failure seen** means only that: it is not proof that the proxy answered.

**Copy link** copies one proxy as a link, whether it is on or off.
The link is the one `sub2xray.py export` writes, with the proxy's tag as its name.
The page gets the link from the router only when you press it.
A proxy added as JSON may have settings that no link can hold; its row then says so, and **Edit** shows the JSON.
If the browser does not let the page copy, the link appears selected in the proxy's row, and the published list under its two copy buttons.
A link contains the proxy's credential, so treat it as a secret.

The page refuses a link or JSON that xray does not accept, a name already in use, and turning off or removing the last proxy that is on.

### Free proxies

Free proxies come from public lists, and strangers run their servers.
The owner of a server sees your address and the name of every site that goes through it, and can change a page that does not use HTTPS.
Every switch under **Free proxies** on the Proxies page is off until you turn it on.

Turn on **Use free proxies** and at least one list, press **Test and apply**, then **Get new ones now**.
**Keep at most** is one limit for all the lists together, 60 at first, shared evenly between the lists that are on.
**Get new ones now** runs a refresh, and so does the schedule.
A refresh keeps the free proxies that still answer and fills the room left with new ones, picked at random.
It never takes one configuration twice, nor one that a subscription or your own proxies have.
A list that does not answer, or answers with something else, stops nothing.
Turning a list off, or all of them, removes its proxies from the pool when you apply.

The lists that come with the page are in [`subscriptions.txt.example`](subscriptions.txt.example).
`mahsa` stands for the lists that [MahsaFreeConfig](https://github.com/mahsanet/MahsaFreeConfig) publishes for MahsaNG.
A free list of your own is a line `<name> <url> free` in `subscriptions.txt`.
A list whose name one of your subscriptions has already is not used.

Free proxies that pass a refresh are published with your own subscriptions', so Telegram gets them.
A configuration from a `mahsanet` address is never published, not even when another list offers the same server and credential, then or later.
`/etc/xray/free.json` records which those are.
Nothing is fetched from MahsaNG's server, and no key or ID of its app is used.

### Routing switch and listed sites

The switch changes two rules in `10-routing.json` together: the one for `dns-direct` and the one for the `tcp,udp` network.
Both say `"outboundTag": "direct"` for only the listed sites, and `"balancerTag": "lb"` for everything, or `"outboundTag": "after"` while [WARP](#warp) is after the proxies.
With only the listed sites, their names are looked up through the proxies and every other name directly.
While everything uses the proxies, a `dns-nodes` DNS server and its rule look up the host names of the proxy servers and subscriptions directly.
Without them a router with its own DNS service could not find the proxies, and would stay offline.
`sub2xray.py pool` and every refresh keep those names current.

The list is `domains.txt`; the page keeps its comments.
The page edits `10-routing.json` value by value, so other hand edits stay.
The files in the confdir must be plain JSON, without comments.

Changes to proxies, sites, the switch, fragmentation, WARP and Psiphon wait at the bottom of the page until you press **Test and apply**.
The page tests them on a copy first, and refuses a bad one with a reason, changing nothing.
Then it restarts xray, so open connections drop for a few seconds; a change only to a proxy that is off needs no restart.
If xray does not start listening, the old files are put back.
While a refresh is writing the pool, the page waits for it.
While the proxy is off, a change is saved and takes effect when you turn it on.

`sub2xray.py init --force` writes `10-routing.json` anew, with the position its `--mode` names.

### Fragmentation

**Fragmentation**, on the Routing page under Before the proxies, cuts the first packet of each connection to a proxy, as the MahsaNG app does, so that a filter cannot read the server name in it.
It is off until you turn it on.
It applies to every proxy with TLS or REALITY over TCP, whatever its transport.
Hysteria2, mKCP and proxies without TLS are left as they are.
Change the numbers shows three ranges, and MahsaNG uses `10-20` for each:

- Length of a piece, in bytes: the TLS hello is cut into records of this size
- Pieces sent together: how many records go out in one packet
- Wait between packets, in milliseconds

Xray waits after every piece it cuts, so one step with these numbers would cost seconds on each connection.
Each proxy therefore gets two entries in `streamSettings.finalmask.tcp`.
The first, `tlshello`, cuts the records and sends them as one write.
The second, `1-1`, cuts that write into packets, whose length is worked out from the other two numbers (`220-420` for `10-20`), and waits between them.
Every new connection takes longer, and so does every test of a proxy.

The setting is kept in `/etc/xray/chain.json`, which only root reads.
A change of fragmentation, WARP or your proxies on the page rewrites every proxy file with it.
A refresh and `sub2xray.py pool` write the subscription files with it.
A proxy you write into `60-manual.json` by hand gets it the next time you change fragmentation or your proxies on the page.
A proxy whose `finalmask.tcp` you wrote yourself keeps yours, unless it has the two-entry form above, which is taken for the one written here.
The published links are the same with it on or off.

### WARP

The Routing page can put [Cloudflare WARP](https://developers.cloudflare.com/warp-client/) before the proxies or after them, never both, because one WARP identity works in one place.
It is Xray's own WARP, so nothing else is installed.

| | the route | who sees what |
|---|---|---|
| Before the proxies | home, WARP, proxy, site | your provider sees only Cloudflare |
| After the proxies | home, proxy, WARP, site | the owner of a proxy sees only Cloudflare, and Cloudflare sees which sites you open |

First turn WARP on, before or after the proxies, and press **Get one from Cloudflare**.
Only then does the router ask Cloudflare for an identity, and pressing it accepts [Cloudflare's terms](https://www.cloudflare.com/application/terms/) for it.
Those terms are written for Cloudflare's own app and name no other program, so Cloudflare may stop it working.
If Cloudflare's address is blocked where you are, turn WARP off again, add `cloudflareclient.com` to the listed sites and apply, then turn WARP on and press the button again.
Then press **Test and apply**.

The identity is made for UDP (WireGuard), or with **Over TCP** on for a network that blocks UDP (MASQUE, which needs `openssl` on the router and Xray 26.11.9 or newer).
To change between the two, turn WARP off, apply, press **Remove** and get a new one.
**Remove** deletes the identity from the router, not from Cloudflare.

Before the proxies, every proxy dials through the `warp` outbound, except one with a private address on your own network.
Fragmentation is not applied then, because WARP already hides the packet it cuts.
After the proxies, the rules that send to the balancer send to the `after` outbound instead, which reaches the balancer again through a loopback.
UDP goes through only if the proxy carries it.

When WARP does not answer, the sites that use the proxies stop, and nothing goes around it.
The page says so, with a button that turns WARP off.
It asks for the test page through WARP, on `127.0.0.1:2083`, so the note can take half a minute to appear.
With WARP after the proxies the way there goes through them, so while they do not answer either, on `127.0.0.1:2085`, the page does not blame WARP.
While WARP before the proxies is down every proxy fails its test, and a refresh deletes none of them.

The identity is kept in `/etc/xray/warp.json`, which only root reads, and its key is also in `20-chain.json` in the confdir, which root and xray read.
The page never shows it.
The published links are the same with WARP on or off.

### Psiphon after the proxies

**Psiphon**, on the Routing page under After the proxies, sends whatever uses the proxies on through [Psiphon](https://psiphon.ca), as the MahsaNG app does.
The owner of a proxy then sees only Psiphon, and Psiphon sees which sites you open.
It is off until you turn it on.
It carries TCP and UDP; QUIC stays blocked, as without it.

It needs two things this repository does not hold:

1. Psiphon's client. `sudo ./psiphon/build.sh` builds it with Docker from a pinned release of [psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core).
2. A settings file, added with **Add file** on the page. It is a JSON object for Psiphon's console client, with at least `PropagationChannelId` and `SponsorId`, and the addresses and keys of a server list.

Psiphon publishes no such file for other software.
[Psiphon Forge](https://forge.psiphon.ca) issues one.
Community projects such as [psiphon-docker](https://github.com/swarupsengupta2007/psiphon-docker) ship one that carries the IDs of Psiphon's own apps.
[Psiphon's terms](https://psiphon.ca/en/license.html) allow only its own apps, so using such a file is your decision, and Psiphon may block it.

The file is kept in `/etc/xray/psiphon/`, which only root and the `xray-psiphon` account can read.
The page never shows it, and the log holds none of its words.
Server entries that came with the file go in `server_entries.txt` beside it, which you put there by hand.
Some settings are always overridden: the client dials through the proxies, opens no local proxy and writes no diagnostics.

How it is connected:

- `xray-psiphon` runs the client on a tun device, `psiphon0`. Its account has no rights and may open connections to this host only, so its one way out is xray.
- `xray-psiphon-net` makes the device and a route that only what is bound to it uses. While Psiphon is on, `xray` requires it.
- `/etc/xray/chain.json` records `"after": "psiphon"`. The rules in `10-routing.json` that sent to the balancer `lb` send to the outbound `after` instead, which is bound to the device.
- The client reaches the proxies at the inbound `after-in`, on `127.0.0.1:2084`, and a rule above every rule for sites gives that to `lb`. `20-chain.json` holds this inbound, the outbound, and the inbounds on `127.0.0.1:2083` and `127.0.0.1:2085` through which the page tests the link, as for [WARP](#warp).

WARP can stand before the proxies while Psiphon is after them; after them there is room for one of the two.

When Psiphon is not connected, what would go through it stops, and nothing goes around it ([but for one case on an older Xray](#xray-core-versions)).
The page says so, after the same test as for WARP, and offers to turn it off.
A refresh and an xray restart drop the tunnel, and the client starts again with xray.
Psiphon applies to everything that used the proxies: the listed sites or everything, Telegram and the proxied name lookups.
The published list and the tests of the proxies are unchanged.

### Settings

Settings has every other value you would otherwise set by hand.
Changes wait at the bottom of the page until you press **Test and apply**, like proxies and sites.
They are tested first: xray tests the configuration, `nft -c` tests the capture, and a value that would not work changes nothing.
If xray does not start listening with them, the old files are put back.

| group | what it changes | kept in |
|---|---|---|
| Subscriptions | name, address, on and off; how many proxies are kept | `subscriptions.txt`, a drop-in of `xray-refresh.service` |
| Refresh | when a refresh runs and how long it tests | drop-ins of `xray-refresh.timer` and `.service`, `ui.json` |
| Proxy choice | how the balancer picks, how often proxies are tested | `10-routing.json` |
| Ports and capture | the SOCKS, VLESS and capture ports; ports and networks never captured | `00-inbounds.json`, `capture.nft` |
| Logging | log level and connection log | `00-inbounds.json` |
| Services | how `xray.service` restarts, its file limit and geo folder | a drop-in of `xray.service` |
| WireGuard | devices with their QR codes, and what a new device is told | `/etc/xray/wg-peer.env`, `/etc/xray/wg-peer/`, `05-wireguard.json` |
| Telegram | shown when `telegram/config.ini` exists; saving restarts the container | `telegram/config.ini` |
| This page | port, plain HTTP, sign-in time, password, certificate | `/etc/xray/ui/` |
| Config files | `10-routing.json` and `00-inbounds.json` as text | the file itself |

The drop-ins are files named `zz-xray-ui.conf` under `/etc/systemd/system/`, so `install.sh --force-units` keeps them.
Delete one, then run `sudo systemctl daemon-reload`, to go back to the unit's own values.
A refresh changes none of these settings.
Fixed values shows what cannot be changed, such as file locations and service names.

A subscription you turn off stays in `subscriptions.txt` as a `#off name url` line.
The next refresh drops its proxies.
With no subscription on, a refresh keeps the proxies it has and reports that none is listed.

A device is added or removed at once, not with the other changes.
`wg-peer.sh` and the page share `/etc/xray/wg-peer/` and `wg-peer.env`.
`install.sh` copies the keys an earlier run left in a home folder there, if they match the configuration.

A new page port opens beside the old one, and the old one closes once the page has loaded on the new one.
The browser may ask about the certificate again for the new port.
The page cannot use a port below 1024.

### Plain HTTP

Under Settings, This page, set Open this page over to **HTTPS and HTTP**.
Then `http://` opens the page too, on the same port, without a certificate warning.
`https://` keeps working, and is all there is unless you change this.

Nothing sent over HTTP is encrypted.
Anyone who can watch your network's traffic could read everything the page shows and everything you type into it.
That includes the password, the logs, your subscriptions and the links of your proxies, the configuration files, a WireGuard device's QR code, which holds its private key, and the private key of a certificate you paste.
Use HTTP only on a network where you trust every device.

HTTP answers only devices with a private address, such as `192.168.x.x` or `10.x.x.x`, and not the internet.
Open the page by the router's private address, because a device that comes with its public IPv6 address gets no answer.
The check goes by the sender's address, so a port forward that replaces it with a private one gets past the check.
If your provider gives the router a private address, such as `10.x.x.x`, the provider's other customers get past it too, so close the page's port on that side in your firewall.

You sign in once over each of the two.
Set it back to **HTTPS only** to turn HTTP off.
If someone could have been watching meanwhile, change the password after that.

### On, off and sign-in

Off stops the schedule and a running refresh, then removes the capture and stops xray.
On tests the configuration first, and changes nothing if xray refuses it.

A sign-in lasts 30 days on each device, unless you change that on the page.
After five wrong passwords, every sign-in waits a minute, and the wait doubles with each further wrong one.
Change the password under Settings, This page, or in a terminal; either signs every device out:

```sh
sudo ./webui/server.py password
```

If someone else's wrong tries lock you out, `sudo systemctl restart xray-ui` ends the wait.

The page's port, 2081 unless you change it, is never captured, so the page opens when the proxy is off or broken.
Over HTTPS it answers on the internet side too, unless your firewall closes the port there.
The page runs as the account `xray-ui`, which has no rights.
Whatever needs root it asks of `webui/helper.py`, which knows a short fixed list of requests.

The page's files are copied to `/usr/local/lib/xray-ui`, so run `sudo ./install.sh --force-units` again after `git pull`.
If you turned xray-tproxy off on the page, it stays off through that, and so does every proxy you turned off.
The page's own settings are in `/etc/xray/ui/ui.json`: `port`, `days`, `http` (`true` for plain HTTP too), and the paths of your own certificate and key (`cert`, `key`).
A certificate you paste on the page is stored beside it.
Restart `xray-ui` after editing it.
The account `xray-ui` must be able to read both files.
The page cannot see files under `/home`, `/root` or `/tmp`.

## What the timer does

Every 30 minutes, measured from when the last cycle **finished**:

1. set the old pool files aside, then fetch each subscription as the `xray` user, so the fetch is not captured and cannot be blackholed by the dead pool it is replacing. A failed fetch is retried through the proxy, then drops that subscription's nodes for the cycle. **Each cycle keeps only what it fetched itself**, so a subscription you remove from `subscriptions.txt` stops costing probe budget; if *nothing* answers, or the cycle is stopped while it fetches, the previous pool is put back rather than left empty. [Free lists](#free-proxies) are the exception: their proxies that still answer stay
2. `xray -test`, then restart `xray` and `xray-nftables`. If the test fails, nothing is restarted or published, and the log names the command that shows why. Xray's own error stays out of the log, because it can quote a user ID or a key. If xray does not start again, nothing is published either
3. every 30s, `alive.sh --prune`; if it deleted anything, restart and reset the clock. Settled when nothing has failed for 5 minutes and xray is still running
4. export the survivors to `/var/lib/xray/working.txt`, without [any from Mahsa](#free-proxies)

Nothing is published unless step 3 settles - a list already known to be dead is worse than yesterday's. A cycle that never goes quiet, or ends with xray not running, exits non-zero and leaves the file alone.

```sh
journalctl -fu xray-refresh
systemctl list-timers xray-refresh
```

## Day to day

```sh
sudo systemctl restart xray                 # reloads the ruleset with it
sudo -E ./alive.sh                          # what is failing, report only
sudo -E ./alive.sh --prune                  # ...and delete it
sudo -E ./sub2xray.py export                # the pool, back as URIs, on stdout
sudo -E ./sub2xray.py pool --name x sub.txt # add a pool by hand
sudo -E WG_ENDPOINT=vpn.example:51820 ./wg-peer.sh add phone   # wireguard peer + QR
```

`WG_ENDPOINT` and the other `WG_` values that you do not give are read from `/etc/xray/wg-peer.env`.

Every script but `psiphon/build.sh` has `--help` and a hermetic `selftest` that needs no service and no network. The `xray` and `xray-nftables` services have a test of their own, `systemd/selftest.sh`, which needs Docker.

## Files

| path | owner | holds |
|---|---|---|
| `/etc/xray/conf/00-inbounds.json` | `sub2xray init` | tproxy door, socks/http port, `log` |
| `/etc/xray/conf/10-routing.json` | `sub2xray init`; then `pool`, `refresh.sh` and the web page | dns, outbounds, observatory, balancer, rules |
| `/etc/xray/conf/05-wireguard.json` | `wg-peer` | wireguard inbound: server key + peers |
| `/etc/xray/conf/50-pool-<name>-NN.json` | `sub2xray pool`, and the web page | one subscription's outbounds, chunked |
| `/etc/xray/conf/60-manual.json` | **you**, or the web page | your own proxies; never pruned or published |
| `/etc/xray/disabled.json` | the web page | the proxies you turned off |
| `/etc/xray/free.json` | `sub2xray free`, for `refresh.sh` | what the free lists offered and answered, and what is never published |
| `/etc/xray/chain.json` | the web page | what is done to every proxy's connection: fragmentation, WARP before or after, or Psiphon after |
| `/etc/xray/warp.json` | the web page | the WARP identity and its key |
| `/etc/xray/conf/20-chain.json` | `sub2xray`, for the web page | the outbounds of WARP or the way into Psiphon and back, while either is on |
| `/etc/xray/psiphon/` | the web page, and **you** for `server_entries.txt` | Psiphon's settings file and country |
| `/etc/xray/conf/domains.txt` | **you**, or the web page | what is proxied, one matcher per line |
| `/etc/xray/subscriptions.txt` | **you**, or the web page | `<pool-name> <url>` per line, with a third word `free` for a free list |
| `/etc/xray/nftables.conf` | `install.sh` | the capture ruleset |
| `/etc/xray/capture.nft` | **you**, or the web page | the ruleset's account, ports and networks |
| `/etc/xray/wg-peer/`, `wg-peer.env` | `wg-peer` and the web page | WireGuard keys, client files and settings |
| `/etc/xray/ui/` | `install.sh`, and the web page | the web page's settings, password hash and certificate |
| `/var/lib/xray/working.txt` | `refresh.sh` | the last settled export |
| `/var/log/xray/` | `xray` | the connection log, if you name a file there; nothing rotates it, so empty it with `truncate -s 0` and never delete it, or xray cannot start; `uninstall.sh` leaves it |
| `/usr/local/lib/xray-psiphon/` | `install.sh` and `psiphon/build.sh` | Psiphon's client and what runs it |

## Configuration

`sub2xray.py init --help` for the rest; these are the ones worth knowing.

| flag | default | |
|---|---|---|
| `--mode` | `selective` | `selective`: only `domains.txt` + `geoip:telegram` exit via the pool. `full`: everything does. The web page switches between the two |
| `--strategy` | `leastPing` | `leastPing` sends everything to the single lowest-latency node; `leastLoad` spreads it over the three steadiest, which suits a pool of free public nodes better |
| `--probe-interval` | `3m` | probe rate is nodes / interval, and the whole pool is dialled at once on restart |
| `--proxy-listen` | `0.0.0.0` | the plain socks/http port. See the warning below |
| `--loglevel` | `warning` | `error` and `none` leave `alive.sh` nothing to read; `debug` adds proof of life |
| `--access-log` | `none` | not affected by `--loglevel`; unset means stdout, which journald keeps |

`refresh.sh --help` lists its environment: `REFRESH_QUIET`, `REFRESH_EVERY`, `REFRESH_MAX`, `REFRESH_LIMIT`, `REFRESH_SIZE`, `REFRESH_FREE`, `REFRESH_FREE_LIMIT`, `REFRESH_FETCH_USER`, `REFRESH_OUT`, `ALIVE_MIN`.

## Gotchas

**When xray cannot run, traffic goes out unproxied.** The ruleset follows xray: `xray-nftables` starts when `xray` starts and stops when it stops. When xray keeps failing to start, systemd gives up on it and the ruleset is unloaded too. This host and the LAN then keep plain internet, but nothing is proxied, and nothing says so until the next refresh, which starts xray again or fails. Between two tries after a crash the ruleset can stay loaded, and this host is offline until a try works or systemd gives up.

```sh
systemctl is-active xray xray-nftables   # both must say active
sudo nft list table ip xray | head       # the ruleset is loaded
ip rule show | grep 'fwmark 0x1'         # the policy route exists
```

`journalctl -u xray` has the reason it gave up. Fix that, then:

```sh
sudo systemctl reset-failed xray && sudo systemctl restart xray
```

To turn the proxy off and keep it off, use the switch on the web page, or name all three, because each service starts the other and a refresh starts both:

```sh
sudo systemctl disable --now xray-refresh.timer xray xray-nftables
```

**The error log must stay on stdout.** Point `log.error` at a file and journald gets no verdicts, so `alive.sh` reports a pool in which nothing has ever failed - the one outcome it cannot tell apart from a broken grep.
The connection log, `log.access`, may go to a file.

**Ports 22, 2080, 2081 and 8585 stay direct, both ways.** `KEEP_DIRECT_PORTS` in `/etc/xray/capture.nft`, or Ports and capture on the web page; after editing it, `sudo systemctl reload xray-nftables`. Whatever `prerouting` will not tproxy, `output` must not mark, or the packet is routed to `lo`, refused, and silently dropped - `git pull` over ssh timing out after two minutes is what that looks like. To put github ssh through the pool, do it in ssh, not nftables:

```
# ~/.ssh/config
Host github.com
  Hostname ssh.github.com
  Port 443
```

That leaves port 22 alone. In `selective` mode it still goes direct, because ssh-on-443 is not TLS and no `domain:` rule can match it; use the HTTPS remote if you want github on the pool.

**The socks/http port is `auth: noauth` on `0.0.0.0`.** An open proxy to anything that can route here. Firewall it, or narrow it with `--proxy-listen`.

**`geosite:`/`geoip:` rules need the `.dat` files**, and a missing or misspelled one is a hard startup failure. `xray.service` sets `XRAY_LOCATION_ASSET=/usr/share/xray`; Debian and the official installer use `/usr/local/share/xray`. The files bundled with current Xray releases hold fewer lists than before: most country codes are gone from `geoip.dat`, and `geosite:category-ads-all` is much shorter, so fewer ads are blocked. Every list this project writes itself is still there; run `xray -test` if you added your own.

**The routing rules apply to WireGuard peers too.** In `selective` mode their listed sites leave through the pool and the rest goes direct.
In both modes ads are blocked and torrents go direct.
Xray can match a peer's traffic to these rules only when the WireGuard inbound has `sniffing`, which `wg-peer.sh add` and `regen` put there if it is missing.

**With only the listed sites on the pool, every other name needs `8.8.8.8`.** It is looked up directly, at `https://8.8.8.8/dns-query`.
On a network that blocks that address, no unlisted site opens.
Put another DNS-over-HTTPS server, by its IP address, in the `address` of `dns-direct` in `10-routing.json`, then restart xray.
The web page and every refresh keep that edit; `init --force` does not.

**An empty pool is a silent total outage.** `fallbackTag` is `block`, so when the balancer can pick nobody, traffic is blackholed rather than leaking. `ALIVE_MIN` (default 1) refuses a prune that would leave fewer than N.

**Probe cost is the whole pool, every interval, concurrently, with no backoff.** Past ~200 outbounds the balancer stops converging and looks like it is full of bad nodes. `sub2xray.py` prints the arithmetic when you cross it; cut it with `REFRESH_LIMIT`, `alive.sh --prune`, or a longer `--probe-interval`. `REFRESH_LIMIT` takes a **random** sample of each subscription, not the first N, so a small limit across many subscriptions rotates over the whole corpus instead of re-probing one fixed head. `subscriptions.txt.example` names public lists, and some that only duplicate them.

**`pool` leaves out the proxies turned off on the web page.** `--disabled` names the file; by default it is `disabled.json` beside the confdir.

**`pool` and `export` drop repeated entries**, keyed on the whole outbound bar its tag - so one server offered over two transports stays two entries. Both say how many collapsed, which is why a settled pool of 13 can publish 5.

**The bot posts only what is new**, as text in fenced blocks - copyable, with no file to download. The first run has nothing to compare against and sends the whole list once. Long batches are split across messages at Telegram's 4096-character limit, between URIs and never inside one.

Nodes are compared with their `#tag` stripped, because tags are positional: one node arriving upstream renumbers every node after it, and hashing the file would call all of them new. What it remembers is what is published *now*, not everything ever seen, so a node that drops out and comes back is announced again.

**The bot reaches Telegram through the pool, not around it.** Its container sits on a docker bridge, prerouting captures it like everything else, and `geoip:telegram` routes to the balancer - which is what you want, since Telegram direct is usually the blocked path. But it means the publisher cannot connect while the pool is down, and every refresh cycle restarts xray underneath it. It retries with a backoff rather than exiting; `cannot reach Telegram` in its log points at the pool, not at the bot. Telethon itself logs at `WARNING`, because it reconnects on a 60-second keepalive whenever the pool cannot hold an idle connection - one line a minute, for ever - so the bot probes reachability and reports it in its own words instead.

**`/var/lib/xray/working.txt` is a list of credentials.** Written `0600`. Anything you forward it to is publishing them, Telegram included, and nothing can un-send that. `conf/`, `subs/`, `subscriptions.txt`, `working.txt` and `telegram/config.ini` are gitignored.

## Xray-core versions

The generated config is checked against Xray-core **26.12.22**, and it also loads on **26.11.9** and **26.3.27**.
To check the Xray you have:

```sh
XRAY_LOCATION_ASSET=/usr/share/xray python3 sub2xray.py selftest --xray /usr/bin/xray
```

Xray refuses the whole config over one node it does not support.
`pool` therefore skips these links, counts them by protocol and names the first few of each:

- VLESS or Trojan without TLS or REALITY, unless the server is a private IP address or the link uses VLESS encryption
- Shadowsocks with the method `none` or `plain`
- the QUIC transport, and REALITY over WebSocket, HTTPUpgrade or mKCP
- a link with a value the installed Xray refuses, such as a malformed user ID, a key of the wrong length, or an unknown fingerprint or flow

The first three are skipped on an older Xray too, although it still carries some of them.
For the last one, `pool` runs `xray -test` on the nodes alone, which starts nothing.
Without `xray` in `PATH` it says so and keeps those links.

`pool` also skips an XHTTP link whose host is not an ASCII host name, such as `@channel` or a name with a space.
`xray -test` accepts such a node, but it can crash a running Xray, 26.3.27 above all.
A host with non-ASCII letters is skipped too, unless the link already gives it in its `xn--` form.

Current Xray checks node certificates against its own list of root certificates, not the system's.
A node with a self-signed or private certificate fails its probes and is pruned.

Xray 26.3.27 has no MASQUE, so WARP works there over UDP only.

Xray 26.3.27 applies the two fragmentation entries in the opposite order.
There fragmentation cuts the TLS hello into packets but not into TLS records, so a filter that joins the packets can still read it.

Xray 26.3.27 only logs a failed bind to a device and then connects directly.
There, if `psiphon0` is deleted by hand while Psiphon is on, what should go through Psiphon goes direct.

Xray 26.3.27 ignores `ipsExcluded` in the WireGuard inbound.
There a peer reaches a LAN server by its address, but not always by its name.

Xray 26.12.22 warns that `finalRules` and the `blackhole` outbound will be removed.
Both are kept on purpose: older Xray ignores their replacement and would let blocked traffic out.

### Updating an existing installation

Keep this order: Xray 26.12.22 refuses the pool files an older checkout wrote.
Until step 5 the config on disk still starts with the Xray that is installed, so a reboot in between is safe.

```sh
git pull                                    # 1. this checkout
sudo ./install.sh --force-units             # 2. the services and the ruleset
export XRAY_CONFDIR=/etc/xray/conf
sudo -E ./sub2xray.py init --force          # 3. with the options you used the first time
sudo -E WG_ENDPOINT=vpn.example:51820 ./wg-peer.sh regen   # only if you have WireGuard peers
sudo /usr/local/bin/xray-refresh            # 4. rebuilds the pool; takes minutes
                                            # 5. now upgrade Xray itself, then:
sudo xray -test -confdir /etc/xray/conf && sudo systemctl restart xray
```

In `selective` mode an older checkout sent the listed sites of WireGuard peers out directly, and `regen` corrects that.
From then on the rules for ads and torrents apply to peers too.
An older checkout could also save the WireGuard server key, `~/.local/share/wg-peer/server.key`, readable by other accounts.
`install.sh` copies the keys to `/etc/xray/wg-peer/`, which only root reads, so delete the old folder once it says it has.
Run `regen` the way you ran `add`, with the same `WG_ENDPOINT` and `WG_DNS`, because it writes both into the stored client files.
Nothing changes on the devices.

An older checkout looked up the names of unlisted sites through the pool first, and directly only when that failed.
Step 3 corrects that, and step 4 puts it into effect.
To keep your own `10-routing.json`, add `"skipFallback": true` to its `dns-proxied` server instead, and restart xray.
Do that only if that server has a `domains` list; without one, every name would be looked up directly.

`init --force` writes `00-inbounds.json` and `10-routing.json` anew, so set Proxy choice, Ports and capture and Logging on the web page again.
If you had changed the capture port, set it there again so that `capture.nft` matches.

If the test fails, do not restart or reboot: the old Xray keeps running until then.
Run step 4 again and repeat the test: step 4 now skips the links the new Xray refuses, and it keeps the old pool when no subscription answers.
An outbound you wrote by hand has to change too: `vnext` and `servers` are gone, and their fields sit directly in `settings`.

Step 2 replaces `/etc/xray/nftables.conf` and the unit files, so save your own edits to them first.
An older checkout put `xray.service` in `/usr/lib/systemd/system/`, where a package update replaces it; step 2 moves it to `/etc/systemd/system/`.
After such an update, xray runs the package's configuration while the capture stays loaded, so run step 2 before the next one.
It never overwrites `/etc/xray/capture.nft`; put edited ports or networks there.
`init --force` rewrites the two scaffold files and leaves your pools and `domains.txt` alone.
An older `init --mode full` wrote no rule for the listed sites, so the web page cannot switch back from it until you run `init --force` again.
If you edited `10-routing.json` by hand, check the diff first - rule order is load-bearing there.
Step 4 drops a pool you added by hand, as every refresh does; run its `pool` command again before step 5.

If Xray was upgraded first, it refuses to start on the old pool files, and this host and the LAN go out unproxied.
An installation that has never run step 2 keeps the capture loaded instead: this host is offline, and so are name lookups through it.
Either way, run this, then do steps 1 to 4, which start both services again.
Step 2 stops at the config that Xray refuses; go on with step 3.

```sh
sudo systemctl stop xray xray-nftables
sudo systemctl reset-failed xray             # or systemd may refuse to start it again
```

## Why it is built this way

The reasoning lives next to the code, not here:

| file | explains |
|---|---|
| `nftables.conf` | the capture loop, and the two rules that stop xray capturing itself |
| `capture.nft` | which ports and networks are never captured |
| `webui/` | what the page may do, and how the sign-in is guarded |
| `sub2xray.py` | which subscription entries become outbounds, split DNS, the observatory |
| `alive.sh` | how deadness is measured, and why a clean bill of health is suspicious |
| `refresh.sh` | why the fetch runs as the `xray` user, and why every prune is followed by a restart |
| `telegram/bot.py` | why it polls rather than watching, why the list is fenced, and why a bot cannot look its own channel up |

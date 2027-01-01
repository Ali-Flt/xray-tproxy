#!/usr/bin/env python3
"""The one part of the web page that runs as root.

xray-ui-helper.socket starts it once per request: one JSON line in, one out.
It knows a fixed list of requests and takes no command from any. The only paths
it takes are the geo folder and the connection log, each checked.

  helper.py             answer the request on stdin
  helper.py selftest    stubbed systemctl, nft, ip, ss, journalctl, xray, docker,
                        wg, qrencode and curl; needs jq
"""
import base64
import configparser
import contextlib
import fcntl
import glob
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

# The routing edits are sub2xray.py's and the settings are settings.py's, from
# the checkout this file is linked into. No bytecode, so root leaves nothing there.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import server
import settings
import warp
from settings import (CAPTURE, CONFDIR, ROOT, SUBS, Refusal, read_json, read_text,
                      run, show, sub2xray, systemctl)

CONFLOCK = ROOT + "/run/xray-conf.lock"     # shared with refresh.sh
DISABLED = ROOT + "/etc/xray/disabled.json"         # proxies turned off
CHAIN = ROOT + "/etc/xray/chain.json"               # what is done to every proxy
IDENTITY = ROOT + "/etc/xray/warp.json"             # the WARP identity and its keys
LINKTEST = ROOT + "/run/xray-ui-link.json"          # the last test of the link
PUBLISHED = ROOT + "/var/lib/xray/working.txt"
ALIVE = os.path.join(settings.CHECKOUT, "alive.sh")
FORMS = ("link", "json")
MEMORY = ROOT + "/etc/xray/ui/off.json"     # the schedule as it was before "off"
LOCK = ROOT + "/run/xray-ui.lock"
LISTEN_WAIT = 20                            # seconds xray gets to open its ports
# What a site added on the page may look like, by its kind. ext: is left out:
# it names a file.
NAME = r"[a-z0-9_-]+(\.[a-z0-9_-]+)*"
SITES = {"domain": NAME, "full": NAME, "geosite": r"[a-z0-9!@_.-]+",
         "keyword": r"[a-z0-9_.-]+", "regexp": r"[!-~]+"}

XRAY, NFT = "xray.service", "xray-nftables.service"
TIMER, REFRESH = "xray-refresh.timer", "xray-refresh.service"
PSIPHON, PSINET = "xray-psiphon.service", "xray-psiphon-net.service"
LOGS = {"xray": XRAY, "xray-nftables": NFT,
        "xray-refresh.timer": TIMER, "xray-refresh": REFRESH, "xray-psiphon": PSIPHON}
PSIDIR = ROOT + "/etc/xray/psiphon"          # root and xray-psiphon only
PSICONF, PSIREGION = PSIDIR + "/psiphon.config", PSIDIR + "/region"
PSICLIENT = ROOT + "/usr/local/lib/xray-psiphon/client"
PSISTATE = ROOT + "/run/xray-psiphon/state"  # written by psiphon/run.py
PSIGRACE = 60                               # seconds without a tunnel before the row is a fault
# The countries the page offers; "" is whichever is fastest.
REGIONS = ("", "AT", "CA", "DE", "NL", "GB", "US")
XRAY_FAILED = "xray did not start with the change"




def enabled(unit):
    return show(unit, "UnitFileState")["UnitFileState"] == "enabled"


def is_on():
    s = show(XRAY, "UnitFileState", "ActiveState")
    return s["UnitFileState"] == "enabled" or s["ActiveState"] in ("active", "activating", "reloading")


def clock(seconds):
    """A time of day in the router's zone, with the date when it is not today."""
    at, now = time.localtime(seconds), time.localtime()
    day = "" if at[:3] == now[:3] else time.strftime("%b %-d ", at)
    return day + time.strftime("%H:%M", at)


def stamp(prop):
    """A unit's monotonic time, which every systemd gives as a plain number."""
    if not prop.isdigit() or prop == "0":
        return ""
    return clock(time.time() - time.monotonic() + int(prop) / 1e6)


def journal(unit, lines):
    done = run("journalctl", "-u", unit, "-n", str(lines), "-o", "json", "--no-pager")
    if done.returncode:
        raise Refusal("journalctl failed, so the log of %s is unread." % unit)
    entries = []
    for raw in done.stdout.splitlines():
        e = json.loads(raw)
        message = e.get("MESSAGE") or ""
        if isinstance(message, list):       # journalctl's form for unprintable bytes
            message = bytes(message).decode(errors="replace")
        entries.append({"at": int(e["__REALTIME_TIMESTAMP"]) // 1000000, "message": message,
                        "priority": int(e.get("PRIORITY", 6)), "pid": e.get("_PID")})
    return entries


def log_lines(unit):
    lines = []
    for e in journal(unit, 500):
        # xray and refresh.sh start their lines with a time of their own.
        text = re.sub(r"^(\d{4}/\d\d/\d\d )?\d\d:\d\d:\d\d(\.\d+)? ", "", e["message"])
        bad = e["priority"] <= 4 or bool(re.search(
            r"\[(Warning|Error)\]|WARNING|FAIL|[Ff]ailed|REFUSED|refuses", text))
        at = time.localtime(e["at"])
        day = "" if at[:3] == time.localtime()[:3] else time.strftime("%b %-d ", at)
        lines.append({"t": day + time.strftime("%H:%M:%S", at), "msg": text, "bad": bad})
    return lines


def last_refresh():
    """What the latest run of the refresh unit came to; "none" while it runs."""
    entries = journal(REFRESH, 300)
    starts = [i for i, e in enumerate(entries)
              if e["pid"] == "1" and e["message"].startswith("Starting ")]
    entries = entries[starts[-1]:] if starts else entries
    kept = None
    for e in entries:
        found = re.search(r"published (\d+) of (\d+) ", e["message"])
        kept = found.groups() if found else kept
    for e in reversed(entries):
        if e["pid"] != "1":
            continue
        if "Failed with result" in e["message"]:
            return {"result": "failed", "at": clock(e["at"])}
        if e["message"].startswith("Stopped "):
            return {"result": "stopped", "at": clock(e["at"])}
        if e["message"].startswith("Finished "):
            return {"result": "ok", "at": clock(e["at"]), "kept": kept}
    return {"result": "none"}


def confdir_facts():
    """The routing switch and the number of proxies, or None where unreadable."""
    mode, proxies = None, 0
    for path in sorted(glob.glob(CONFDIR + "/*.json")):
        try:
            with open(path) as f:
                conf = json.load(f)
            proxies += sum(o.get("tag", "").startswith("prox") for o in conf.get("outbounds", []))
            for rule in conf.get("routing", {}).get("rules", []):
                if rule.get("network") == "tcp,udp":
                    mode = "all" if sub2xray.through(rule) else "listed"
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    return mode, proxies


def remembered():
    try:
        with open(MEMORY) as f:
            return bool(json.load(f)["schedule"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def remember(schedule):
    os.makedirs(os.path.dirname(MEMORY), exist_ok=True)
    with open(MEMORY + ".new", "w") as f:
        json.dump({"schedule": schedule}, f)
    os.replace(MEMORY + ".new", MEMORY)


def next_timer():
    out = run("systemctl", "list-timers", TIMER, "--output=json", "--no-pager").stdout
    try:
        usec = json.loads(out)[0]["next"]
    except (ValueError, IndexError, KeyError, TypeError):
        return ""
    return clock(usec // 1000000) if usec else ""


def routing_facts():
    """The listed sites, and what the switch cannot read."""
    facts = {"sites": None, "dnsThrough": None, "problem": ""}
    try:
        with open(os.path.join(CONFDIR, sub2xray.DOMAINS)) as f:
            facts["sites"] = list(dict.fromkeys(filter(None, map(sub2xray.matcher, f))))
    except (OSError, ValueError):
        pass
    try:
        with open(os.path.join(CONFDIR, sub2xray.ROUTING)) as f:
            direct, _ = sub2xray.switched_rules(json.load(f))
        facts["dnsThrough"] = sub2xray.through(direct)
    except sub2xray.Refusal as e:
        facts["problem"] = str(e)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        facts["problem"] = "10-routing.json could not be read. sub2xray.py init writes it."
    return facts


def chain_facts():
    """The fragment setting and what stands before and after the proxies, or why
    that cannot be read."""
    try:
        chain = sub2xray.read_chain(CHAIN)
        return {"fragment": chain["fragment"], "before": chain["before"], "after": chain["after"],
                "chainProblem": ""}
    except sub2xray.Refusal as e:
        problem = str(e)
    except OSError:
        problem = "chain.json could not be read."
    return {"fragment": None, "before": "off", "after": "off", "chainProblem": problem}


def psiphon_on():
    return chain_facts()["after"] == "psiphon"


def psiphon_facts():
    """Psiphon's country and what it needs. Nothing from the settings file."""
    region = (read_text(PSIREGION) or "").strip()
    try:
        added = clock(os.path.getmtime(PSICONF))
    except OSError:
        added = ""
    return {"region": region, "added": added, "built": os.access(PSICLIENT, os.X_OK)}


def psiphon_unit(on):
    """Its row under Services."""
    unit = show(PSIPHON, "ActiveState", "MemoryCurrent")
    state = read_json(PSISTATE, {}) if unit["ActiveState"] == "active" else {}
    since = state.get("since", 0)
    if not on:
        return "idle", "Paused while off"
    if state.get("connected"):
        memory = unit["MemoryCurrent"]
        size = ", %d MB" % (int(memory) // 1000000) if memory.isdigit() else ""
        return "ok", "Connected" + size
    if state and time.time() - since < PSIGRACE:
        return "idle", "Connecting"
    return "bad", "No tunnel since " + clock(since) if since else "Not running"


def warp_facts():
    """The identity without anything secret, or None."""
    try:
        with open(IDENTITY) as f:
            identity = json.load(f)
        return {"way": identity["way"], "made": clock(identity["made"])}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def answers(url, port):
    # -f: with no proxy alive, xray's block answers plain HTTP with 403
    return not run("curl", "-sf", "-m", "6", "-o", "/dev/null", "-x", "socks5h://127.0.0.1:%d" % port,
                   "--", url).returncode


def broken_link():
    """"before" or "after" when what stands there does not answer: a page is asked
    for through it, and the result is good for a while. What stands after the
    proxies is reached through them, so it is named only while they answer on
    their own; with WARP before them as well, WARP is named otherwise."""
    chain = chain_facts()
    if all(chain[side] == "off" for side in sub2xray.LINKS):
        return ""
    x = show(XRAY, "ActiveState", "ActiveEnterTimestampMonotonic")
    start = x["ActiveEnterTimestampMonotonic"]
    # just after a start the balancer has no test results, and blocks
    if x["ActiveState"] != "active" or not start.isdigit() \
            or time.monotonic() - int(start) / 1e6 < 30:
        return ""
    last = read_json(LINKTEST, {})
    if last.get("start") != start or time.time() - last.get("at", 0) > 20:
        try:
            with open(os.path.join(CONFDIR, sub2xray.ROUTING)) as f:
                url = json.load(f)["burstObservatory"]["pingConfig"]["destination"]
        except (OSError, ValueError, KeyError, TypeError):
            return ""
        # the page's user and xray can write this file, and curl would read an option
        if not str(url).startswith(("http://", "https://")):
            return ""
        broken = ""
        if not answers(url, sub2xray.TEST_PORT):     # through the last link there is
            if chain["after"] != "off" and answers(url, sub2xray.POOL_TEST_PORT):
                broken = "after"
            elif chain["before"] != "off":
                broken = "before"
        last = {"start": start, "at": time.time(), "broken": broken}
        sub2xray.replace_file(LINKTEST, json.dumps(last), 0o600)
    return last["broken"] if chain.get(last["broken"]) not in (None, "off") else ""


def status():
    on = is_on()
    x = show(XRAY, "ActiveState", "ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic")
    n = show(NFT, "ActiveState", "ActiveEnterTimestampMonotonic")
    t = show(TIMER, "ActiveState", "TimersMonotonic")
    r = show(REFRESH, "ActiveState", "Environment")
    running = r["ActiveState"] == "activating"
    # A refresh restarts xray: only a unit that has come to rest is a fault.
    dead = on and x["ActiveState"] in ("failed", "inactive")
    passing = ("activating", "deactivating")

    if x["ActiveState"] == "active":
        xray = ("ok", "Running since " + stamp(x["ActiveEnterTimestampMonotonic"]))
    elif x["ActiveState"] == "failed":
        xray = ("bad", "Failed at " + stamp(x["InactiveEnterTimestampMonotonic"]))
    elif x["ActiveState"] in passing:
        xray = ("idle", "Starting")
    else:
        xray = ("bad", "Stopped") if on else ("idle", "Off")

    if n["ActiveState"] == "active":
        capture = ("ok", "Loaded since " + stamp(n["ActiveEnterTimestampMonotonic"]))
    elif not on:
        capture = ("idle", "Off")
    elif x["ActiveState"] in passing or n["ActiveState"] in passing:
        capture = ("idle", "Loading")
    else:
        capture = ("idle", "Unloaded by itself") if x["ActiveState"] == "failed" else ("bad", "Not loaded")

    schedule = enabled(TIMER) if on or remembered() is None else remembered()
    if t["ActiveState"] == "active":
        at = next_timer()
        timer = ("ok", "On, next at " + at if at else "On")
    else:
        timer = ("idle", "Paused while off" if schedule and not on else "Off")

    last = last_refresh()
    if running:
        refresh = ("ok", "Running")
    else:
        refresh = {"ok": ("idle", "Finished at %s" % last.get("at")),
                   "failed": ("bad", "Failed at %s" % last.get("at")),
                   "stopped": ("idle", "Stopped at %s" % last.get("at")),
                   "none": ("idle", "Not run yet")}[last["result"]]

    every = re.search(r"OnUnitInactiveUSec=(.+?) ;", t["TimersMonotonic"])
    quiet = re.search(r"REFRESH_QUIET=(\d+)", r["Environment"])
    mode, proxies = confdir_facts()
    chain = chain_facts()
    rows = [("xray", xray), ("xray-nftables", capture),
            ("xray-refresh.timer", timer), ("xray-refresh", refresh)]
    if chain["after"] == "psiphon":
        rows.insert(2, ("xray-psiphon", psiphon_unit(on)))
    units = [{"unit": u, "state": s, "text": text} for u, (s, text) in rows]
    return {"host": socket.gethostname(), "on": on, "dead": dead, "units": units,
            "schedule": schedule, "every": every.group(1) if every else "",
            "running": running, "last": last,
            "quiet": int(quiet.group(1)) if quiet else 300,
            "mode": mode, "proxies": proxies, "freeKept": free_state().get("answered", 0),
            **routing_facts(), **chain, "warp": warp_facts(), "psiphon": psiphon_facts()}


def capture_port():
    try:
        with open(CAPTURE) as f:
            found = re.search(r"^define TPROXY_PORT = (\d+)", f.read(), re.M)
    except OSError:
        found = None
    return found.group(1) if found else "12345"


def listening():
    """Wait for xray to listen where the capture sends its traffic."""
    end = time.monotonic() + LISTEN_WAIT
    while time.monotonic() < end:
        now = show(XRAY, "ActiveState", "UID")
        if now["ActiveState"] == "failed":
            break
        # by the account: naming the process needs a right a container may lack
        if now["ActiveState"] == "active" and "uid:%s " % now["UID"] in \
                run("ss", "-ltneH", "sport = :" + capture_port()).stdout:
            return True
        time.sleep(0.3)
    return False


def assets():
    """Where the unit's xray reads its geo lists, for a test run of our own."""
    environment = show(XRAY, "Environment")["Environment"]
    return dict(re.findall(r"(XRAY_LOCATION_ASSET)=(\S+)", environment))


def turn_on():
    if not glob.glob(CONFDIR + "/*.json"):
        raise Refusal("There is no configuration yet. Run sub2xray.py init on the router first.")
    # xray's own words can quote a user ID or a key, so they are not passed on.
    if run("xray", "-test", "-confdir", CONFDIR, env=assets()).returncode:
        raise Refusal("xray refuses the configuration, so nothing was changed. "
                      "To see why, run xray -test -confdir /etc/xray/conf on the router.")
    run("systemctl", "reset-failed", XRAY, NFT)
    schedule = remembered()
    # xray would require a device that is not there, so it is left off
    if psiphon_on() and run("systemctl", "enable", "--now", PSINET).returncode:
        run("systemctl", "disable", PSINET)
        raise Refusal("Psiphon's device did not start, so the proxy stays off. Turn Psiphon off, "
                      "or see journalctl -u xray-psiphon-net on the router.")
    systemctl("enable", XRAY, NFT)
    # systemd loads the capture along with xray; the second start is for a unit
    # file kept from an older install that does not ask for it.
    systemctl("start", XRAY)
    up = listening()
    if up:
        systemctl("start", NFT)
        if psiphon_on():
            run("systemctl", "enable", "--now", PSIPHON)    # its row shows when it does not run
    if schedule:
        systemctl("enable", "--now", TIMER)
    if schedule is not None:
        os.remove(MEMORY)
    if not up:
        raise Refusal("xray did not start. See its log.")


def still_loaded():
    left = []
    if not run("nft", "list", "table", "ip", "xray").returncode:
        left.append("the nftables table")
    if "fwmark 0x1 " in run("ip", "rule", "show").stdout:
        left.append("the policy rule")
    if run("ip", "route", "show", "table", "100").stdout.strip():
        left.append("route table 100")
    return left


def turn_off():
    if is_on():
        remember(enabled(TIMER))
    # The schedule and a running refresh first: either would start xray again.
    systemctl("disable", "--now", TIMER)
    systemctl("stop", REFRESH)
    systemctl("disable", "--now", NFT)
    systemctl("disable", "--now", XRAY)
    if psiphon_on():
        systemctl("disable", "--now", PSIPHON)
        systemctl("disable", "--now", PSINET)
    left = still_loaded()
    if left:
        raise Refusal("The capture is not fully removed: %s. See the logs." % ", ".join(left))


def check_site(site):
    kind, _, value = site.partition(":") if isinstance(site, str) else ("", "", "")
    if len(site if kind else "") > 200 or not re.fullmatch(SITES.get(kind, "(?!)"), value):
        hint = " Write a name with other letters in its xn-- form." if kind and not str(site).isascii() else ""
        raise Refusal("%s is not a site this page can add.%s" % (str(site)[:80], hint))


def why_refused(added, env):
    """xray's own words can quote a user ID or a key, so the reason is found by
    trying each new site alone, in a configuration that holds nothing else."""
    for site in added:
        with tempfile.TemporaryDirectory() as box:
            with open(box + "/probe.json", "w") as f:
                json.dump({"outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {
                    "rules": [{"type": "field", "domain": [site], "outboundTag": "direct"}]}}, f)
            if run("xray", "-test", "-confdir", box, env=env).returncode:
                kind, _, value = site.partition(":")
                if kind == "geosite":
                    return "xray does not know the list %s." % value
                return "xray does not accept %s." % site
    return ("xray refuses the configuration with this change. To check the one in use, "
            "run xray -test -confdir /etc/xray/conf on the router.")


def managed():
    """The files outside the confdir that a change may write, but for the
    proxies turned off."""
    found = [settings.SUBS, settings.CAPTURE, settings.REFRESH_DROP, settings.TIMER_DROP,
             settings.XRAY_DROP, settings.UIJSON, settings.WG_ENV, settings.TELEGRAM]
    return found + state_files(settings.WG_STATE)


def state_files(state):
    """WireGuard's keys and client files."""
    return sorted(glob.glob(state + "/server.*") + glob.glob(state + "/peers/*"))


def settings_values(request):
    """The changed settings, each checked, and then against one another."""
    new = {}
    for key, value in request["set"].items():
        if key not in settings.LABELS or not isinstance(value, str) or len(value) > 2000:
            raise Refusal("Unknown request.")
        new[key] = settings.checked(key, value.strip())
    if not new:
        return new
    now = settings.current()

    def of(key):
        return new[key] if key in new else settings.checked(key, now[key]) if now.get(key) else None

    if {"hard", "max"} & set(new) and of("hard") <= of("max"):
        raise Refusal("Stop a stuck refresh after must be longer than Give up after.")
    # refresh.sh looks at its deadline first, so a quiet time that ends past it never publishes
    if {"quiet", "check", "max"} & set(new) and of("quiet") + of("check") > of("max"):
        raise Refusal("Publish after no failure for and Look for failures every must together "
                      "be no longer than Give up after.")
    if {"tport", "pport", "vless", "ui"} & set(new):
        ports = [("tport", of("tport")), ("pport", of("pport")), ("ui", of("ui")),
                 ("vless", of("vless") and int(of("vless").rpartition(":")[2]))]
        for n, (key, port) in enumerate(ports):
            for other, same in ports[n + 1:]:
                if port and port == same:
                    raise Refusal("%s and %s both use %d." % (settings.LABELS[key], settings.LABELS[other], port))
    return new


def change_copy(box, request):
    """Make the change on a copy in box and test it. Returns what differs, as
    {path: new text, or None to remove it}."""
    conf, off = box + "/conf", box + "/disabled.json"
    chain = sub2xray.chain_path(conf)
    os.mkdir(conf)
    for path in glob.glob(CONFDIR + "/*.json") + glob.glob(CONFDIR + "/" + sub2xray.DOMAINS):
        shutil.copy(path, conf)
    if os.path.exists(DISABLED):
        shutil.copy(DISABLED, off)
    if os.path.exists(CHAIN):
        shutil.copy(CHAIN, chain)
    if os.path.exists(IDENTITY):
        shutil.copy(IDENTITY, sub2xray.warp_path(conf))
    psiconf, region = box + "/psiphon.config", box + "/region"
    for real, copy in ((PSICONF, psiconf), (PSIREGION, region)):
        if os.path.exists(real):
            shutil.copy(real, copy)
    state = box + "/wg"
    real = managed()
    copies = {path: state + path[len(settings.WG_STATE):] if path.startswith(settings.WG_STATE + "/")
              else "%s/file%d" % (box, n) for n, path in enumerate(real)}
    for path, copy in copies.items():
        if os.path.isfile(path):
            os.makedirs(os.path.dirname(copy), exist_ok=True)
            shutil.copy(path, copy)
    os.makedirs(state + "/peers", exist_ok=True)

    for item in request["files"]:
        if item["name"] not in settings.FILES:
            raise Refusal("Unknown request.")
        now = settings.file_text(item["name"])
        if not now or now["base"] != item["base"]:
            raise Refusal("%s changed since you opened it. Discard and edit it again." % item["name"])
        try:
            if not isinstance(json.loads(item["text"]), dict):
                raise ValueError
        except ValueError:
            raise Refusal("%s is not valid JSON." % item["name"])
        settings.check_log_targets(item["name"], item["text"], read_text(os.path.join(CONFDIR, item["name"])))
        settings.put(os.path.join(conf, item["name"]), item["text"])

    new = settings_values(request)
    free = request["free"]
    if "on" in free:
        new["free"] = settings.checked("free", "on" if free["on"] else "off")
    if "max" in free:
        new["fmax"] = settings.checked("fmax", free["max"].strip())
    ui = read_json(settings.UIJSON, {})
    kept = dict(ui)
    if "since" in new:
        ui["since"] = new["since"]
    if "days" in new:
        ui["days"] = new["days"]
    if "http" in new:
        ui["http"] = new["http"] == settings.SCHEMES[True]
    if "ui" in new and new["ui"] != ui.get("port", 2081):
        # the old port stays open until the page has loaded on the new one
        ui["old_port"] = ui.get("old_port", ui.get("port", 2081))
        ui["port"] = new["ui"]
        if ui["old_port"] == ui["port"]:
            del ui["old_port"]
    settings.set_inbounds(conf, new, ui)
    if ui != kept:
        settings.put(copies[settings.UIJSON], json.dumps(ui) + "\n")
    settings.set_choice(conf, new)
    if set(new) & {"limit", "size", "curl", "quiet", "check", "max", "amin", "hard", "every",
                   "boot", "rand", "rsec", "burst", "within", "nofile", "geo", "free", "fmax"}:
        settings.set_units(copies, new, settings.current())
    settings.set_telegram(copies[settings.TELEGRAM], new)
    settings.set_wg_env(copies[settings.WG_ENV], conf, new, state)
    if request.get("wg"):
        settings.wg_peer(conf, state, settings.wg_env(), "add" if request["wg"]["add"] else "remove",
                         request["wg"]["name"])

    # Before the proxies below, which are written with it.
    if request["fragment"] or request["links"] or request["psiphon"]:
        change_chain(conf, psiconf, region, request)

    subs = copies[settings.SUBS]
    if request["subs"] or request["unsub"]:
        settings.set_subscriptions(subs, request["subs"], request["unsub"])
    if free.get("lists"):
        settings.set_free_lists(subs, free["lists"])
    drop_free_pools(conf, subs, free)
    if request["put"] or request["drop"] or request["switch"]:
        sub2xray.change_proxies(conf, off, request["put"], request["drop"], request["switch"], "xray")
    if request["mode"] or request["add"] or request["remove"]:
        files = sub2xray.routing_change(conf, subs, request["mode"], request["add"], request["remove"])
        for path, text in files.items():
            sub2xray.replace_file(path, text)
    else:
        # What it says is of no use here, and would reach the journal as an error.
        with contextlib.redirect_stderr(io.StringIO()):
            sub2xray.sync_node_names(conf, subs)

    if set(new) & {"tport", "keep", "resv", "pport", "vless", "vid", "ui"} or \
            any(item["name"] == sub2xray.INBOUNDS for item in request["files"]):
        settings.set_capture(copies[settings.CAPTURE], new, settings.ports_of(conf) +
                             [ui[k] for k in ("port", "old_port") if k in ui] + ([] if "port" in ui else [2081]))

    names = {os.path.basename(path) for folder in (CONFDIR, conf)
             for path in glob.glob(folder + "/*.json")} | {sub2xray.DOMAINS}
    pairs = [(os.path.join(CONFDIR, n), os.path.join(conf, n)) for n in sorted(names)]
    for path in state_files(state):
        copies.setdefault(settings.WG_STATE + path[len(state):], path)
    pairs += copies.items()
    changes = {path: read_text(made) for path, made in pairs if read_text(path) != read_text(made)}
    if restarts(changes):
        sub2xray.check_outbounds(conf)
        env = assets()
        if "geo" in new:
            env = {"XRAY_LOCATION_ASSET": new["geo"]}
        settings.make_log(conf)
        if run("xray", "-test", "-confdir", conf, env=env).returncode:
            raise Refusal(why_refused(request["add"], env))
    if settings.CAPTURE in changes:
        settings.check_capture(box, copies[settings.CAPTURE])
    for real, made in ((DISABLED, off), (CHAIN, chain), (PSICONF, psiconf), (PSIREGION, region)):
        if read_text(real) != read_text(made):
            changes[real] = read_text(made)
    return changes


def check_psiphon_config(text):
    """Your settings file: never shown again, and no word of it in a refusal."""
    try:
        config = json.loads(text)
        if not all(isinstance(config[key], str) and config[key] for key in ("PropagationChannelId", "SponsorId")):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Refusal("That is not a Psiphon settings file. It is a JSON object with "
                      "PropagationChannelId and SponsorId.")


def change_chain(conf, psiconf, region, request):
    """Fragmentation, what stands after the proxies, and Psiphon's settings
    file ("" removes it) and country, on the copies."""
    psiphon = dict(request["psiphon"])
    text = psiphon.pop("config", None)
    if text:
        check_psiphon_config(text)
        settings.put(psiconf, text)
    elif text == "" and os.path.exists(psiconf):
        os.remove(psiconf)
    country = psiphon.get("region")
    if country is not None:
        if country not in REGIONS:
            raise Refusal("Psiphon's country is one from the list, or empty.")
        settings.put(region, country + "\n")
    sub2xray.set_chain(conf, request["fragment"], request["links"])
    if not (request["links"] or request["psiphon"]):
        return
    if sub2xray.read_chain(sub2xray.chain_path(conf))["after"] == "psiphon":
        if not os.path.exists(psiconf):
            raise Refusal("Add the Psiphon settings file first.")
        if not os.access(PSICLIENT, os.X_OK):
            raise Refusal("Psiphon's client is not built. Run sudo ./psiphon/build.sh on the router.")


def drop_free_pools(conf, subs, free):
    """What is turned off stops carrying traffic now, not at the next refresh."""
    off = {name for name, on in free.get("lists", {}).items() if not on}
    if free.get("on") is False:
        off |= set(sub2xray.free_lists(sub2xray.list_lines(read_text(subs)))[0])
    # a subscription's pool is never a free list's to remove
    off -= {name for _, name, _, _ in settings.subscriptions(read_text(subs))}
    for name in off:
        for path in sub2xray.pool_files(conf, name):
            os.remove(path)


def restarts(changes):
    """Whether xray has to start again for these."""
    return any(path == settings.XRAY_DROP or
               os.path.dirname(path) == CONFDIR and path.endswith(".json") for path in changes)


def mode_of(path):
    """For a file that is not there yet; one that is keeps its own."""
    if path in (DISABLED, CHAIN) or path.startswith(settings.WG_STATE + "/"):
        return 0o600
    if path in (PSICONF, PSIREGION):
        return 0o640      # the folder's group is xray-psiphon
    return 0o640 if path == settings.UIJSON or os.path.dirname(path) == CONFDIR else 0o644


def write_changes(changes):
    """A proxy on its way off, or back on, is in at least one of the two places
    at any moment: what is new in disabled.json first, what left it last."""
    if DISABLED in changes:
        old = sub2xray.read_disabled(DISABLED)
        text = changes[DISABLED]
        new = json.loads(text)["proxies"] if text else []
        both = old + [entry for entry in new if entry not in old]
        sub2xray.replace_file(DISABLED, sub2xray.json_text({"proxies": both}), 0o600)
    for path, text in sorted(changes.items(), key=lambda change: change[0] == DISABLED):
        if text is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            os.makedirs(os.path.dirname(path), mode=0o700 if path.startswith(settings.WG_STATE + "/") else 0o755,
                        exist_ok=True)
            sub2xray.replace_file(path, text, mode_of(path))


def restart():
    """Restart xray with the files as they are now; whether it listens."""
    run("systemctl", "reset-failed", XRAY, NFT)
    if run("systemctl", "restart", XRAY).returncode or not listening():
        return False
    run("systemctl", "start", NFT)
    return True


def take_up(changes, on):
    """Have systemd, nft and xray use what was written. Returns "" or, when
    they will not, what did not start."""
    drops = {settings.REFRESH_DROP, settings.TIMER_DROP, settings.XRAY_DROP} & set(changes)
    if drops:
        systemctl("daemon-reload")
    if settings.TIMER_DROP in changes:
        run("systemctl", "try-restart", TIMER)
    # The device has to be there before an xray that binds to it, and go after it.
    psiphon = on and bool({PSICONF, PSIREGION, os.path.join(CONFDIR, sub2xray.CHAIN_CONF)} & set(changes))
    wanted = psiphon and psiphon_on()
    if wanted and run("systemctl", "enable", "--now", PSINET).returncode:
        return "Psiphon's device did not start (journalctl -u xray-psiphon-net on the router says why)"
    # xray's Requires= goes before the restart, so that it starts when the device cannot
    if psiphon and not wanted:
        run("systemctl", "disable", PSINET)
    if on and restarts(changes) and not restart():
        return XRAY_FAILED
    if wanted:
        if run("systemctl", "enable", PSIPHON).returncode or run("systemctl", "restart", PSIPHON).returncode:
            return "Psiphon did not start (journalctl -u xray-psiphon on the router says why)"
    elif psiphon:
        run("systemctl", "disable", "--now", PSIPHON)
        run("systemctl", "stop", PSINET)
    if settings.CAPTURE in changes and show(NFT, "ActiveState")["ActiveState"] == "active":
        return XRAY_FAILED if run("systemctl", "reload", NFT).returncode else ""
    return ""


def apply(request):
    mode, add = request["mode"], request["add"]
    if mode not in ("", "listed", "all") \
            or not all(isinstance(s, str) for s in request["remove"] + request["drop"] + request["unsub"]) \
            or not all(shaped(item, {"tag": str, "name": str, "form": str, "text": str})
                       and item["form"] in FORMS for item in request["put"]) \
            or not all(shaped(item, {"id": str, "on": bool}) for item in request["switch"]) \
            or not all(shaped(item, {"name": str, "url": str, "on": bool}) for item in request["subs"]) \
            or not all(shaped(item, {"name": str, "text": str, "base": str}) for item in request["files"]) \
            or not all(key in sub2xray.FRAGMENT and type(value) is type(sub2xray.FRAGMENT[key])
                       and len(str(value)) <= 20 for key, value in request["fragment"].items()) \
            or not all(key in sub2xray.LINKS and value in ("off", "warp", "psiphon" if key == "after" else "warp")
                       for key, value in request["links"].items()) \
            or not all(key in ("region", "config") and type(value) is str and len(value) <= 100000
                       for key, value in request["psiphon"].items()) \
            or not free_shaped(request["free"]):
        raise Refusal("Unknown request.")
    for site in add:
        check_site(site)
    with open(CONFLOCK, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:     # a refresh is writing the pool; the page asks again
            return {"busy": True}
        try:
            with tempfile.TemporaryDirectory() as box:     # root's alone: it holds keys
                changes = change_copy(box, request)
        except sub2xray.Refusal as e:
            raise Refusal(str(e))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            raise Refusal("The configuration could not be read, so nothing was changed.")
        if not changes:
            return {"restarted": False, "off": False}
        on = is_on()
        old = {path: read_text(path) for path in changes}
        write_changes(changes)
        failed = take_up(changes, on)
        if not failed:
            done = {"restarted": on and restarts(changes), "off": not on and restarts(changes)}
            # the container reads its file only when it starts
            if settings.TELEGRAM in changes and run("docker", "restart", "xray-tgpush").returncode:
                done["note"] = "Saved. The Telegram container did not restart; see docker logs xray-tgpush."
            return done
        write_changes(old)
        again = not take_up(old, on)
        ran = (" and it runs again.", ". It still does not run. See its log.") if failed == XRAY_FAILED \
            else (" and xray runs.", ". xray does not run. See its log.")
        error = Refusal(failed + ", so the old settings are back" + ran[not again])
        error.rolled_back = True
        raise error


def nothing():
    return {"mode": "", "add": [], "remove": [], "put": [], "drop": [], "switch": [], "fragment": {}, "links": {}, "free": {},
            "psiphon": {},
            "set": {}, "subs": [], "unsub": [], "files": []}


def wireguard(name, add):
    """Add or remove a device, tested and taken up like any other change."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,24}", name):
        raise Refusal("A device's name is up to 24 letters, digits, - and _.")
    if add and settings.wg_env()["WG_ENDPOINT"] == settings.WG_EXAMPLE:
        raise Refusal("Set the address your devices dial first, and apply it.")
    if add and os.path.exists(settings.WG_STATE + "/peers/%s.key" % name):
        raise Refusal("You already have a device named %s." % name)
    return apply({**nothing(), "wg": {"name": name, "add": add}})


def warp_make(way):
    if way not in ("udp", "tcp"):
        raise Refusal("Unknown request.")
    if os.path.exists(IDENTITY):
        raise Refusal("The router has a WARP identity already. Remove it first.")
    sub2xray.replace_file(IDENTITY, sub2xray.json_text(warp.register(way)), 0o600)


def warp_remove():
    chain = chain_facts()
    if chain["chainProblem"] or "warp" in [chain[side] for side in sub2xray.LINKS]:
        raise Refusal("Turn WARP off and apply before you remove its identity.")
    if os.path.exists(IDENTITY):
        os.remove(IDENTITY)


def certificate(cert, key):
    """Your own certificate and key for the page, or with both empty the router's."""
    folder = os.path.dirname(settings.UIJSON)
    ui = read_json(settings.UIJSON, {})
    if cert or key:
        with tempfile.TemporaryDirectory() as box:
            for name, text in (("cert", cert), ("key", key)):
                settings.put(box + "/" + name, text)
            try:    # the empty password: an encrypted key is refused, not asked for
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(box + "/cert", box + "/key", lambda: "")
            except (ssl.SSLError, ValueError, OSError):
                raise Refusal("That is not a certificate and its key in PEM form, without a passphrase.")
        for name, text in (("own.crt", cert), ("own.key", key)):
            sub2xray.replace_file(folder + "/" + name, text, 0o640)
        ui.update(cert=folder + "/own.crt", key=folder + "/own.key")
    else:
        ui.pop("cert", None)
        ui.pop("key", None)
    sub2xray.replace_file(settings.UIJSON, json.dumps(ui) + "\n", 0o640)


def moved():
    """The page has loaded on its new port, so the old one closes."""
    ui = read_json(settings.UIJSON, {})
    old = ui.pop("old_port", None)
    if old is None:
        return
    sub2xray.replace_file(settings.UIJSON, json.dumps(ui) + "\n", 0o640)
    text = read_text(settings.CAPTURE)
    kept = settings.capture_values(text).get("KEEP_DIRECT_PORTS", [])
    if str(old) in kept and old not in settings.ports_of(CONFDIR):
        sub2xray.replace_file(settings.CAPTURE, settings.define(
            text, "KEEP_DIRECT_PORTS", "{ %s }" % ", ".join(p for p in kept if p != str(old))))
        run("systemctl", "reload", NFT)

def failing():
    """{tag: "14:21"} for each proxy that failed a test lately, and since xray
    last started: a refresh gives the tags to other proxies."""
    x = show(XRAY, "ActiveState", "ActiveEnterTimestampMonotonic")
    if x["ActiveState"] != "active":
        return {}
    start = x["ActiveEnterTimestampMonotonic"]
    started = time.time() - time.monotonic() + int(start) / 1e6 if start.isdigit() else 0
    done = run(ALIVE, "--failed", env={"XRAY_CONFDIR": CONFDIR,
                                       "ALIVE_SINCE": "@%d" % max(time.time() - 60 * read_json(settings.UIJSON, {}).get("since", 60),
                                                          started)})
    if done.returncode:
        raise Refusal("alive.sh failed, so the state of the proxies is unread.")
    return dict(line.split() for line in done.stdout.splitlines())


def published():
    text = read_text(PUBLISHED)
    return None if text is None else text.split()


def natural(name):
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def proxies():
    failed = failing()
    try:
        entries = sub2xray.proxy_entries(CONFDIR, DISABLED)
        found = [{"id": sub2xray.proxy_key(ob), "key": sub2xray.row_key(origin, ob),
                  "tag": ob["tag"], "name": sub2xray.own_name(ob["tag"]), "from": origin, "on": on, "failing": failed.get(ob["tag"], "") if on else "",
                  **sub2xray.describe(ob)} for origin, ob, on in entries]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        raise Refusal("The proxies could not be read. See the files in the confdir.")
    subs = [name for _, name, _, on in settings.subscriptions(read_text(SUBS)) if on]
    free = free_facts()
    names = {one["name"] for one in free["lists"] if not one["taken"]}
    subs += sorted({p["from"] for p in found if p["from"] and p["from"] not in subs} - names)
    links = published()
    return {"proxies": sorted(found, key=lambda p: natural(p["name"])), "subs": subs,
            "free": free, "published": None if links is None else len(links)}


def free_state():
    try:
        return sub2xray.read_free(CONFDIR)
    except (OSError, ValueError):
        return {}


def free_facts():
    free, state = settings.free_overview(), free_state()
    for one in free["lists"]:
        one["offered"] = state.get("offered", {}).get(one["name"])
    at = state.get("at")
    return dict(free, tried=state.get("tried"), answered=state.get("answered"),
                at=clock(at) if at else "")


def check(form, text, name):
    """What a link or JSON would add, before it goes into the list of changes."""
    if form not in FORMS:
        raise Refusal("Unknown request.")
    try:
        name, ob = sub2xray.new_proxy(form, text, name, "xray")
    except sub2xray.Refusal as e:
        raise Refusal(str(e))
    return {"name": name, **sub2xray.describe(ob)}


def one_proxy(tag):
    try:
        return sub2xray.proxy_forms(sub2xray.own_proxy(CONFDIR, DISABLED, tag))
    except sub2xray.Refusal as e:
        raise Refusal(str(e))


def one_link(tag, key):
    try:
        return {"text": sub2xray.proxy_link(CONFDIR, DISABLED, tag, key)}
    except sub2xray.Refusal as e:
        raise Refusal(str(e))


def working_list(block):
    links = published()
    if not links:
        raise Refusal("There is no published list yet. A refresh writes it.")
    text = "\n".join(links)
    # one block is what `sub2xray.py export --base64` prints
    return {"text": base64.b64encode(text.encode()).decode() if block else text}


def refresh():
    if not is_on():
        raise Refusal("Turn the proxy on first. A refresh would start it.")
    systemctl("start", "--no-block", REFRESH)


def set_schedule(on):
    if is_on():
        systemctl("enable" if on else "disable", "--now", TIMER)
    else:
        remember(on)


def free_shaped(free):
    """The free lists' part of a change: any of the switch, the limit and lists."""
    return all(key in ("on", "max", "lists") for key in free) \
        and type(free.get("on", True)) is bool and type(free.get("max", "")) is str \
        and len(free.get("max", "")) <= 20 and type(free.get("lists", {})) is dict \
        and all(type(on) is bool for on in free.get("lists", {}).values())


def shaped(value, shape):
    """Whether value is a dict with exactly these fields, of exactly these types."""
    return isinstance(value, dict) and set(value) == set(shape) and all(
        type(value[k]) is kind for k, kind in shape.items())


def answer(request):
    """Every request has exactly the fields named here, with exactly these types."""
    shapes = {"status": {}, "reach": {}, "on": {}, "off": {}, "refresh": {},
              "schedule": {"on": bool}, "log": {"unit": str},
              "apply": {"mode": str, "add": list, "remove": list, "put": list, "drop": list,
                        "switch": list, "fragment": dict, "links": dict, "free": dict, "psiphon": dict, "set": dict, "subs": list,
                        "unsub": list, "files": list},
              "settings": {}, "wg": {"name": str, "add": bool}, "qr": {"name": str},
              "warp": {"way": str}, "unwarp": {},
              "password": {"password": str}, "certificate": {"cert": str, "key": str}, "moved": {},
              "proxies": {}, "proxy": {"tag": str}, "link": {"tag": str, "id": str},
              "list": {"block": bool},
              "check": {"form": str, "text": str, "name": str}}
    op = request.get("op") if isinstance(request, dict) else None
    shape = shapes.get(op) if isinstance(op, str) else None
    if shape is None or not shaped(request, {"op": str, **shape}):
        raise Refusal("Unknown request.")
    if op == "status":
        return status()
    if op == "log":
        if request["unit"] not in LOGS:
            raise Refusal("Unknown request.")
        return {"lines": log_lines(LOGS[request["unit"]])}
    if op == "reach":       # on its own: it can take seconds, and status must not wait
        return {"broken": broken_link()}
    if op == "proxies":
        return proxies()
    if op == "proxy":
        return one_proxy(request["tag"])
    if op == "link":
        return one_link(request["tag"], request["id"])
    if op == "check":
        return check(request["form"], request["text"], request["name"])
    if op == "list":
        return working_list(request["block"])
    if op == "settings":
        return settings.overview()
    if op == "qr":
        return settings.qr(request["name"])
    with open(LOCK, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if op == "apply":
            return apply(request)
        if op == "wg":
            return wireguard(request["name"], request["add"])
        if op == "warp":
            warp_make(request["way"])
            return {}
        if op == "unwarp":
            warp_remove()
            return {}
        if op == "certificate":
            certificate(request["cert"], request["key"])
            return {}
        if op == "password":
            server.DIR = os.path.dirname(settings.UIJSON)
            server.set_password(request["password"], None if ROOT else "xray-ui")
            return {}
        if op == "moved":
            moved()
            return {}
        if op == "schedule":
            set_schedule(request["on"])
        else:
            {"on": turn_on, "off": turn_off, "refresh": refresh}[op]()
    return {}


def serve(stdin, stdout):
    try:
        try:
            request = json.loads(stdin.readline(300000))
        except ValueError:
            raise Refusal("Unknown request.")
        reply = {"ok": True, **answer(request)}
    except Refusal as e:
        reply = {"ok": False, "error": str(e), **({"rolledBack": True} if e.rolled_back else {})}
    stdout.write(json.dumps(reply) + "\n")


STUB = """#!/usr/bin/env python3
# Stands in for systemctl, nft, ip, ss, journalctl, xray, docker, wg,
# qrencode and curl: keeps unit states in a file and records every call.
import base64, glob, hashlib, json, os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
box = os.environ["XRAY_UI_ROOT"]
with open(box + "/calls", "a") as f:
    f.write(" ".join([name, *args]) + "\\n")
with open(box + "/state") as f:
    st = json.load(f)
if name == "curl" and any("127.0.0.1:" + port in " ".join(args) for port in st.get("failsport", [])):
    sys.exit(1)
if name in st.get("fails", []):
    sys.exit(1)
def save():
    with open(box + "/state", "w") as f:
        json.dump(st, f)
if name == "systemctl":
    verb, rest = args[0], [a for a in args[1:] if not a.startswith("-")]
    if verb == "show":
        unit, props = args[-1], args[args.index("-p") + 1].split(",")
        u = st["units"].setdefault(unit, {})
        known = {"ActiveState": u.get("active", "inactive"), "UID": "996",
                 "UnitFileState": "enabled" if u.get("enabled") else "disabled",
                 "ActiveEnterTimestampMonotonic": "1000000", "InactiveEnterTimestampMonotonic": "1000000",
                 "Environment": "XRAY_LOCATION_ASSET=/usr/share/xray" if unit == "xray.service" else "",
                 "MemoryCurrent": "36000000",
                 # a unit's values as systemd prints the shipped ones
                 "TimeoutStartUSec": "45min", "RandomizedDelayUSec": "3min", "RestartUSec": "5s",
                 "StartLimitBurst": "5", "StartLimitIntervalUSec": "2min", "LimitNOFILE": "65536",
                 "TimersMonotonic": "{ OnUnitInactiveUSec=30min ; next_elapse=0 }\\n"
                                    "TimersMonotonic={ OnBootUSec=5min ; next_elapse=1h }"}
        print("".join("%s=%s\\n" % (p, known[p]) for p in props), end="")
    elif verb == "list-timers":
        print("[]")
    elif verb != "reset-failed":
        net = "xray-psiphon-net.service"
        required = st.get("nodevice") and st["units"].get(net, {}).get("enabled")
        if st.get("nodevice") and net in rest and (verb == "start" or "--now" in args and verb == "enable"):
            st["units"].setdefault(net, {})["enabled"] = True
            save()
            sys.exit(1)
        if required and "xray.service" in rest and verb in ("start", "restart"):
            st["units"].setdefault("xray.service", {})["active"] = "failed"
            save()
            sys.exit(1)
        if st.get("noclient") and verb == "restart" and rest == ["xray-psiphon.service"]:
            sys.exit(1)
        for unit in rest:
            u = st["units"].setdefault(unit, {})
            if verb == "enable":
                u["enabled"] = True
            if verb == "disable":
                u["enabled"] = False
            if verb in ("start", "restart") or (verb == "enable" and "--now" in args):
                # "boom" stands for a configuration that passes -test and then does not run
                boom = unit == "xray.service" and st.get("boom") and any(
                    st["boom"] in open(path).read() for path in glob.glob(box + "/etc/xray/conf/*.json"))
                u["active"] = "failed" if unit in st.get("broken", []) or boom else "active"
                if unit == "xray.service":
                    st["loaded"] = u["active"] == "active"
            if verb == "stop" or (verb == "disable" and "--now" in args):
                u["active"] = "inactive"
                if unit == "xray-nftables.service" and not st.get("stuck"):
                    st["loaded"] = False
        save()
elif name == "nft" and "-c" in args:
    sys.exit(1 if st.get("nftrefuses") else 0)
elif name == "nft":
    sys.exit(0 if st.get("loaded") else 1)
elif name == "ip":
    if st.get("loaded"):
        print("100: from all fwmark 0x1 lookup 100" if args[0] == "rule" else "local default dev lo")
elif name == "ss":
    if args[-1] == "sport = :12345":
        print("LISTEN 0 4096 *:12345 *:* uid:996 ino:1 sk:1 <->")
    elif args[-1] == "sport = :12346":         # another program has this one
        print("LISTEN 0 128 *:12346 *:* ino:2 sk:2 <->")   # ss names no uid for root
elif name == "wg":
    given = os.urandom(32) if args[0] == "genkey" else hashlib.sha256(sys.stdin.buffer.read()).digest()
    print(base64.b64encode(given).decode())
elif name == "qrencode":
    print("<svg/>")
elif name == "journalctl":
    unit = args[args.index("-u") + 1]
    for i, (pid, priority, message) in enumerate(st.get("journal", {}).get(unit, [])):
        if "cat" in args:
            print(message)
            continue
        print(json.dumps({"__REALTIME_TIMESTAMP": str((1798000000 + i) * 10**6), "_PID": pid,
                          "PRIORITY": str(priority), "MESSAGE": message}))
elif name == "xray" and args[-1] == "stdin:":
    sys.exit(23 if "refused-key" in sys.stdin.read() else 0)
elif name == "xray":
    text = "".join(open(os.path.join(args[-1], f)).read() for f in os.listdir(args[-1])
                   if f.endswith(".json"))
    path = os.path.join(args[-1], "00-inbounds.json")
    log = json.load(open(path))["log"].get("access", "") if os.path.exists(path) else ""
    if log.startswith("/") and not os.path.exists(box + log):   # xray opens it to test
        sys.exit(23)
    sys.exit(23 if st.get("refused") or "nosuchlist" in text else 0)
"""


def selftest():
    """The web page's on, off, schedule, refresh, status, logs, routing switch and
    listed sites, and the rule that the helper takes only fixed requests."""
    here = os.path.abspath(__file__)

    def ok(what):
        print("  ok - " + what)

    with tempfile.TemporaryDirectory() as box:
        for d in ("/bin", "/etc/xray/conf", "/run"):
            os.makedirs(box + d)
        for name in ("systemctl", "nft", "ip", "ss", "journalctl", "xray", "docker", "wg", "qrencode", "curl"):
            with open(box + "/bin/" + name, "w") as f:
                f.write(STUB)
            os.chmod(box + "/bin/" + name, 0o755)
        with open(box + "/etc/xray/conf/10-routing.json", "w") as f:
            json.dump({"routing": {"rules": [{"network": "tcp,udp", "outboundTag": "direct"}]}}, f)
        with open(box + "/etc/xray/conf/50-pool-main-01.json", "w") as f:
            json.dump({"outbounds": [{"tag": "prox-main-1"}, {"tag": "prox-main-2"}]}, f)
        env = dict(os.environ, XRAY_UI_ROOT=box, PATH=box + "/bin:" + os.environ["PATH"])

        def state(**change):
            if change:
                with open(box + "/state", "w") as f:
                    json.dump(change, f)
            with open(box + "/state") as f:
                return json.load(f)

        def ask(request):
            open(box + "/calls", "w").close()
            line = request if isinstance(request, str) else json.dumps(request)
            out = subprocess.run([sys.executable, here], input=line + "\n", env=env,
                                 capture_output=True, text=True, check=True).stdout
            return json.loads(out)

        def calls():
            with open(box + "/calls") as f:
                return f.read().splitlines()

        def changes():
            return [c for c in calls() if c.split()[:2] != ["systemctl", "show"]]

        def on_units():
            return {XRAY: {"active": "active", "enabled": True},
                    NFT: {"active": "active", "enabled": True},
                    TIMER: {"active": "active", "enabled": True}}

        state(units=on_units(), loaded=True)
        for bad in ("nonsense", '["on"]', {"op": "stop"}, {"op": "on", "unit": "sshd.service"},
                    {"op": "log", "unit": "sshd.service"}, {"op": "log", "unit": ["xray"]},
                    {"op": "schedule", "on": "yes"}, {"op": ["on"]}):
            reply = ask(bad)
            assert reply == {"ok": False, "error": "Unknown request."}, (bad, reply)
            assert not calls(), (bad, calls())
        ok("an unknown request, an extra field or another unit runs nothing")

        assert ask({"op": "off"}) == {"ok": True}
        order = [c for c in changes() if c.startswith("systemctl ")]
        assert order == ["systemctl disable --now xray-refresh.timer",
                         "systemctl stop xray-refresh.service",
                         "systemctl disable --now xray-nftables.service",
                         "systemctl disable --now xray.service"], order
        assert not any(u.get("enabled") for u in state()["units"].values())
        ok("off stops the schedule and a refresh first, then disables both services")

        reply = ask({"op": "status"})
        assert (reply["on"], reply["schedule"], reply["dead"]) == (False, True, False), reply
        assert [u["text"] for u in reply["units"]][:3] == ["Off", "Off", "Paused while off"], reply
        assert (reply["mode"], reply["proxies"], reply["every"]) == ("listed", 2, "30min"), reply
        ok("status while off says so and keeps the schedule's setting")

        reply = ask({"op": "refresh"})
        assert not reply["ok"] and not any("start" in c for c in calls()), reply
        ok("no refresh starts while off")

        assert ask({"op": "on"}) == {"ok": True}
        units = state()["units"]
        assert all(units[u]["enabled"] and units[u]["active"] == "active"
                   for u in (XRAY, NFT, TIMER)), units
        ok("on enables both services and brings the schedule back")

        # as from a second device whose page still shows the proxy on
        assert ask({"op": "off"}) == {"ok": True} and ask({"op": "off"}) == {"ok": True}
        assert ask({"op": "on"}) == {"ok": True} and state()["units"][TIMER]["enabled"]
        ok("a second off keeps the schedule for the next on")

        assert ask({"op": "schedule", "on": False}) == {"ok": True}
        assert ask({"op": "off"}) == {"ok": True}
        assert ask({"op": "on"}) == {"ok": True}
        assert not state()["units"][TIMER]["enabled"]
        ok("a schedule that was off stays off")

        assert ask({"op": "off"}) == {"ok": True}
        assert ask({"op": "schedule", "on": True}) == {"ok": True}
        assert not state()["units"][TIMER]["enabled"] and ask({"op": "on"})["ok"]
        assert state()["units"][TIMER]["enabled"]
        ok("the schedule switch works while off and applies at the next on")

        state(units={}, refused=True)
        reply = ask({"op": "on"})
        assert not reply["ok"] and "refuses the configuration" in reply["error"], reply
        assert not any(c.startswith(("systemctl enable", "systemctl start")) for c in calls()), calls()
        ok("a configuration xray refuses changes nothing")

        state(units={}, broken=[XRAY])
        reply = ask({"op": "on"})
        assert reply == {"ok": False, "error": "xray did not start. See its log."}, reply
        reply = ask({"op": "status"})
        assert reply["dead"] and reply["units"][0]["state"] == "bad", reply
        assert reply["units"][1]["text"] == "Unloaded by itself", reply
        ok("an xray that does not start is reported, not passed off as on")

        # A refresh restarts xray, more than once, and that is not a fault.
        for passing in ("activating", "deactivating"):
            state(units={XRAY: {"active": passing, "enabled": True},
                         NFT: {"active": "inactive", "enabled": True}})
            reply = ask({"op": "status"})
            assert not reply["dead"], (passing, reply)
            assert [(u["state"], u["text"]) for u in reply["units"][:2]] == [
                ("idle", "Starting"), ("idle", "Loading")], (passing, reply)
        ok("an xray on its way up or down is not reported as broken")

        for tool in ("systemctl", "journalctl"):
            state(units=on_units(), loaded=True, fails=[tool])
            reply = ask({"op": "status"})
            assert not reply["ok"] and tool in reply["error"], (tool, reply)
        state(units=on_units(), loaded=True, fails=["systemctl"])
        assert not ask({"op": "off"})["ok"] and not any(" disable " in c for c in calls()), calls()
        ok("a systemctl or journalctl that fails is an error, not a proxy that is off")

        state(units=on_units(), loaded=True, stuck=True)
        reply = ask({"op": "off"})
        assert not reply["ok"] and "not fully removed" in reply["error"], reply
        ok("off fails loudly when the capture stays loaded")

        def journalled(*entries):
            state(units=on_units(), journal={REFRESH: entries})
            return ask({"op": "status"})["last"]

        start = ["1", 6, "Starting xray-refresh.service - Refresh the xray pool..."]
        published = ["7", 6, "14:05:31 published 5 of 6 pool node(s) to /var/lib/xray/working.txt"]
        done = ["1", 6, "Finished xray-refresh.service - Refresh the xray pool..."]
        last = journalled(start, published, done)
        assert (last["result"], last["kept"]) == ("ok", ["5", "6"]), last
        last = journalled(start, published, done, start,
                          ["1", 4, "xray-refresh.service: Failed with result 'exit-code'."])
        assert last["result"] == "failed", last
        # systemd's two lines for a run the page's Off stopped
        assert journalled(start, ["1", 4, "xray-refresh.service: Failed with result 'signal'."],
                          ["1", 6, "Stopped xray-refresh.service - Refresh..."])["result"] == "stopped"
        ok("the last refresh is read as finished, failed or stopped")

        state(units=on_units(), journal={XRAY: [
            ["9", 6, "2026/12/23 00:22:37.047795 [Warning] app/observatory/burst: error ping"],
            ["9", 6, "2026/12/23 00:22:38.000001 [Info] app/dispatcher: taking detour"]]})
        lines = ask({"op": "log", "unit": "xray"})["lines"]
        assert [(line["msg"][:9], line["bad"]) for line in lines] == [
            ("[Warning]", True), ("[Info] ap", False)], lines
        assert "journalctl -u xray.service -n 500 -o json --no-pager" in calls(), calls()
        ok("a unit's log marks its problems and drops the second timestamp")

        confdir = box + "/etc/xray/conf"

        def files():
            found = {}
            for name in ("10-routing.json", "domains.txt"):
                with open(os.path.join(confdir, name)) as f:
                    found[name] = f.read()
            return found

        def change(mode="", add=(), remove=(), put=(), drop=(), switch=()):
            return ask({"op": "apply", **nothing(), "mode": mode, "add": list(add),
                        "remove": list(remove), "put": list(put), "drop": list(drop),
                        "switch": list(switch)})

        with open(confdir + "/10-routing.json", "w") as f:
            json.dump(sub2xray.routing_conf("3m", "selective", ["geosite:netflix"]), f)
        with open(confdir + "/domains.txt", "w") as f:
            f.write("# mine\ngeosite:netflix\n")

        state(units=on_units(), loaded=True)
        assert change("all", ["domain:example.org"]) == {
            "ok": True, "restarted": True, "off": False}
        assert [c for c in changes() if c.startswith("systemctl ")] == [
            "systemctl reset-failed xray.service xray-nftables.service",
            "systemctl restart xray.service", "systemctl start xray-nftables.service"], changes()
        reply = ask({"op": "status"})
        assert (reply["mode"], reply["dnsThrough"], reply["problem"]) == ("all", True, ""), reply
        assert reply["sites"] == ["geosite:netflix", "domain:example.org"], reply
        ok("a change is tested, written and xray restarted on it")

        before = files()
        reply = change(add=["geosite:nosuchlist"])
        assert reply == {"ok": False, "error": "xray does not know the list nosuchlist."}, reply
        assert files() == before and not any(" restart " in c for c in calls()), calls()
        ok("a list xray does not know is named, and nothing changes")

        for bad in ("example.org", "domain:a b", "domain:x.org\n{}", "ext:/etc/passwd",
                    "domain:" + "a" * 200, 7):
            reply = change(add=[bad])
            assert not reply["ok"] and "not a site" in reply["error"], (bad, reply)
            assert not calls() and files() == before, (bad, calls())
        assert change("everything") == {"ok": False, "error": "Unknown request."}
        ok("a value that is not a site or a position runs nothing")

        state(units=on_units(), loaded=True, boom="boom.example")
        reply = change("listed", ["domain:boom.example"])
        assert reply == {"ok": False, "rolledBack": True, "error":
                         "xray did not start with the change, so the old settings are back"
                         " and it runs again."}, reply
        assert files() == before and state()["units"][XRAY]["active"] == "active"
        ok("a change xray does not come up with is taken back")

        state(units=on_units(), loaded=True)
        with open(box + "/run/xray-conf.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            assert change("listed") == {"ok": True, "busy": True}
        assert files() == before and not calls(), calls()
        ok("while a refresh writes the pool a change waits and writes nothing")

        twins = confdir + "/50-pool-twin-01.json"
        with open(twins, "w") as f:
            json.dump({"outbounds": [{"tag": "prox-twin-1", "protocol": "freedom"}] * 2}, f)
        reply = change("listed")
        assert not reply["ok"] and "share the tag prox-twin-1" in reply["error"], reply
        assert files() == before and not any(" restart " in c for c in calls()), calls()
        os.remove(twins)
        ok("two proxies under one tag are refused before anything is written")

        state(units={})
        assert change("listed") == {"ok": True, "restarted": False, "off": True}
        assert files() != before and not any(" restart " in c or " start " in c
                                             for c in calls()), calls()
        assert ask({"op": "status"})["mode"] == "listed"
        ok("a change while off is saved and starts nothing")

        # Your own proxies, and every proxy on and off.
        off_file, own_file = box + "/etc/xray/disabled.json", confdir + "/60-manual.json"
        pool_file = confdir + "/50-pool-main-01.json"
        os.makedirs(box + "/var/lib/xray")

        def vless(tag, host, uid="11111111-1111-4111-8111-111111111111"):
            return {"tag": tag, "protocol": "vless", "settings": {
                "address": host, "port": 443, "id": uid, "encryption": "none"},
                "streamSettings": {"security": "tls", "sockopt": {"mark": 2}}}

        def read(path):
            with open(path) as f:
                return json.load(f)

        def tags(path):
            return [o["tag"] for o in read(path)["outbounds"]] if os.path.exists(path) else []

        def put(name, text, form="link", tag=""):
            return {"tag": tag, "name": name, "form": form, "text": text}

        def listed():
            reply = ask({"op": "proxies"})
            return {p["name"]: p for p in reply["proxies"]}

        def restarted():
            return any(" restart " in c for c in calls())

        with open(pool_file, "w") as f:
            json.dump({"outbounds": [vless("prox-main-1", "one.example"),
                                     vless("prox-main-2", "two.example")]}, f)
        with open(box + "/etc/xray/subscriptions.txt", "w") as f:
            f.write("# mine\nmain https://sub.example/list\nlater https://sub.example/other\n")
        link = "trojan://secretpw@tokyo.example:443?security=tls&sni=tokyo.example#tokyo"

        state(units=on_units(), loaded=True)
        reply = ask({"op": "check", "form": "link", "name": "", "text": link})
        assert reply == {"ok": True, "name": "tokyo", "proto": "Trojan",
                         "addr": "tokyo.example:443"}, reply
        assert not os.path.exists(own_file) and not restarted(), calls()
        reply = ask({"op": "check", "form": "link", "name": "", "text": link.replace("#tokyo", "#my home")})
        assert reply["name"] == "my-home", reply
        assert change(put=[put("", link)]) == {"ok": True, "restarted": True, "off": False}
        assert tags(own_file) == ["prox-manual-tokyo"] and restarted(), tags(own_file)
        assert os.stat(own_file).st_mode & 0o777 == 0o640, oct(os.stat(own_file).st_mode)
        ok("a link is added as your own proxy, named by the link, and xray restarted")

        old_form = json.dumps({"tag": "kyoto", "protocol": "vless", "settings": {"vnext": [{
            "address": "kyoto.example", "port": 8443, "users": [{
                "id": "22222222-2222-4222-8222-222222222222", "encryption": "none"}]}]},
            "streamSettings": {"security": "tls"}})
        assert change(put=[put("", old_form, "json")])["ok"]
        added = read(own_file)["outbounds"][-1]
        assert added["tag"] == "prox-manual-kyoto" and added["settings"] == {
            "address": "kyoto.example", "port": 8443, "encryption": "none",
            "id": "22222222-2222-4222-8222-222222222222"}, added
        assert added["streamSettings"]["sockopt"] == {"mark": 2}, added
        ok("JSON in the old form is stored flat, with the mark the capture needs")

        before = read(own_file)
        for bad, why in ((put("", "https://example.org"), "xray has no https proxy"),
                         (put("", "hello"), "not one link"),
                         (put("", "not json", "json"), "not valid JSON"),
                         (put("", '{"protocol": "freedom", "settings": {}}', "json"), "no server address"),
                         (put("", "trojan://refused-key@x.example:443"), "xray does not accept"),
                         (put("tokyo", link), "already have a proxy named tokyo")):
            reply = change(put=[bad])
            assert not reply["ok"] and why in reply["error"], (bad, reply)
            assert "secretpw" not in reply["error"] and "refused-key" not in reply["error"], reply
            assert read(own_file) == before and not restarted(), (bad, calls())
        ok("a link or JSON xray would not take, and a name in use, change nothing")

        ids = {name: p["id"] for name, p in listed().items()}
        assert change(switch=[{"id": ids["tokyo"], "on": False}, {"id": ids["main-1"], "on": False}])["restarted"]
        assert tags(own_file) == ["prox-manual-kyoto"] and tags(pool_file) == ["prox-main-2"]
        kept = {e["outbound"]["tag"]: e["from"] for e in read(off_file)["proxies"]}
        assert kept == {"prox-manual-tokyo": "", "prox-main-1": "main"}, kept
        assert os.stat(off_file).st_mode & 0o777 == 0o600, oct(os.stat(off_file).st_mode)
        now = listed()
        assert [now[n]["on"] for n in ("tokyo", "main-1", "kyoto", "main-2")] == [False, False, True, True]
        assert now["tokyo"]["id"] == ids["tokyo"] and now["main-1"]["from"] == "main", now
        assert ask({"op": "proxies"})["subs"] == ["main", "later"]
        ok("a proxy turned off is kept whole, in a file only root reads")

        assert change(put=[put("tokyo", link)])["error"] == "You already have a proxy named tokyo."
        ok("a turned-off proxy keeps its name")

        reply = change(switch=[{"id": ids["kyoto"], "on": False}, {"id": ids["main-2"], "on": False}])
        assert not reply["ok"] and "No proxy would be left on" in reply["error"], reply
        assert tags(pool_file) == ["prox-main-2"] and not restarted(), calls()
        ok("turning off the last proxy is refused")

        assert change(switch=[{"id": ids["tokyo"], "on": True}, {"id": ids["main-1"], "on": True}])["restarted"]
        assert sorted(tags(own_file)) == ["prox-manual-kyoto", "prox-manual-tokyo"]
        assert sorted(tags(pool_file)) == ["prox-main-1", "prox-main-2"] and read(off_file) == {"proxies": []}
        assert "no longer there" in change(switch=[{"id": "0" * 16, "on": False}])["error"]
        ok("turned on, each goes back where it was")

        forms = ask({"op": "proxy", "tag": "prox-manual-tokyo"})
        assert forms["link"].startswith("trojan://secretpw@tokyo.example:443?"), forms
        stored = [o for o in read(own_file)["outbounds"] if o["tag"] == "prox-manual-tokyo"][0]
        assert change(put=[put("tokyo", forms["link"], "link", "prox-manual-tokyo")]) == {
            "ok": True, "restarted": False, "off": False}
        assert change(put=[put("tokyo", forms["link"].replace("tokyo.example:443", "osaka.example:443"),
                               "link", "prox-manual-tokyo")])["restarted"]
        assert listed()["tokyo"]["addr"] == "osaka.example:443" and stored["tag"] in tags(own_file)
        custom = dict(vless("x", "custom.example"), mux={"enabled": True})
        assert change(put=[put("custom", json.dumps(custom), "json")])["ok"]
        assert ask({"op": "proxy", "tag": "prox-manual-custom"})["link"] == ""
        ok("an edit keeps the name; what a link cannot say is offered as JSON only")

        # asked for: copy the link of one proxy, your own and the subscriptions'
        def copied(name):
            p = listed()[name]
            return ask({"op": "link", "tag": p["tag"], "id": p["id"]})

        assert copied("tokyo") == {"ok": True, "text": "trojan://secretpw@osaka.example:443"
                                   "?sni=tokyo.example&fp=chrome&security=tls#prox-manual-tokyo"}, copied("tokyo")
        with open(pool_file) as f:
            pool_before = f.read()
        ws = vless("prox-main-3", "two.example")
        ws["streamSettings"].update(network="ws", wsSettings={"path": "/ws", "host": "two.example"})
        with open(pool_file, "w") as f:
            json.dump({"outbounds": [*json.loads(pool_before)["outbounds"], ws]}, f)
        two = "vless://11111111-1111-4111-8111-111111111111@two.example:443?"
        assert [copied(n)["text"] for n in ("main-2", "main-3")] == [
            two + "security=tls#prox-main-2",
            two + "type=ws&path=%2Fws&host=two.example&security=tls#prox-main-3"]
        with open(pool_file, "w") as f:
            f.write(pool_before)
        key = listed()["main-1"]["id"]
        assert change(switch=[{"id": key, "on": False}])["ok"]
        assert copied("main-1")["text"] == two.replace("two", "one") + "security=tls#prox-main-1"
        assert change(switch=[{"id": key, "on": True}])["ok"]
        ok("one proxy's link is given, also of one that is off or shares its server")

        assert ask({"op": "link", "tag": "prox-main-2", "id": key}) == {
            "ok": False, "error": "That proxy is no longer there."}
        assert copied("custom") == {"ok": False, "error": "No link can hold all of this proxy's "
                                    "settings. Edit shows them as JSON."}, copied("custom")
        ok("a tag a refresh gave to another proxy, or settings a link would lose, give no link")

        key = listed()["custom"]["id"]
        assert change(switch=[{"id": key, "on": False}])["restarted"]
        moved = json.dumps(dict(custom, settings=dict(custom["settings"], address="moved.example")))
        reply = change(put=[put("custom", moved, "json", "prox-manual-custom")])
        assert reply == {"ok": True, "restarted": False, "off": False}, reply
        assert "prox-manual-custom" not in tags(own_file), tags(own_file)
        assert [e["outbound"]["settings"]["address"] for e in read(off_file)["proxies"]] == ["moved.example"]
        assert change(drop=["prox-manual-custom"]) == {"ok": True, "restarted": False, "off": False}
        assert change(drop=["prox-manual-kyoto"])["restarted"]
        assert sorted(listed()) == ["main-1", "main-2", "tokyo"], listed()
        ok("a proxy is removed, and removing one that is off restarts nothing")

        assert change(put=[put("spare", link.replace("tokyo.example", "spare.example"))])["ok"]
        reply = change(switch=[{"id": listed()["spare"]["id"], "on": False}], drop=["prox-manual-spare"])
        assert reply["ok"] and "spare" not in listed(), reply
        ok("a proxy switched and then removed in one batch is removed")

        reply = change(put=[put("tokyo", link)], drop=["prox-manual-tokyo"])
        assert reply["ok"] and listed()["tokyo"]["addr"] == "tokyo.example:443", reply
        ok("a removed proxy's name is free for a new one in the same batch")

        # Asked for: delete several proxies at once, the subscriptions' too.
        ws = vless("prox-main-2", "two.example")
        ws["streamSettings"]["network"] = "ws"
        pool = [vless("prox-main-1", "one.example"), ws, vless("prox-main-3", "two.example"),
                vless("prox-main-4", "four.example")]

        def fetched(*outbounds):
            with open(pool_file, "w") as f:
                json.dump({"outbounds": outbounds}, f)

        fetched(*pool)
        assert change(put=[put("copy", json.dumps(pool[0]), "json")])["ok"]
        assert change(switch=[{"id": listed()["main-4"]["id"], "on": False}])["ok"]
        rows = listed()
        assert change(drop=[rows[n]["key"] for n in ("main-1", "main-2", "main-4", "tokyo")]) == {
            "ok": True, "restarted": True, "off": False}
        assert sorted(listed()) == ["copy", "main-3"] and read(off_file) == {"proxies": []}, listed()
        ok("several go at once, but not your copy of one or the same server set up another way")

        fetched(dict(pool[3], tag="prox-main-1"), dict(pool[0], tag="prox-main-4"))
        assert change(drop=[rows["main-1"]["key"], rows["main-2"]["key"]])["ok"]
        assert [p["addr"] for p in listed().values() if p["from"]] == ["four.example:443"], listed()
        ok("after a refresh gave its tag to another proxy, the one you chose goes")

        whole = [p["key"] for p in listed().values()]
        kept = read(own_file), read(pool_file)
        reply = change(drop=whole)
        assert not reply["ok"] and "No proxy would be left on" in reply["error"], reply
        assert (read(own_file), read(pool_file)) == kept and not restarted(), calls()
        assert change(put=[put("tokyo", link)], drop=whole)["restarted"]
        assert list(listed()) == ["tokyo"], listed()
        ok("removing all is refused, unless another proxy comes in the same batch")
        fetched(vless("prox-main-1", "one.example"), vless("prox-main-2", "two.example"))

        assert change(put=[put("boom", link.replace("tokyo.example", "boom.example"))])["ok"]
        key = listed()["boom"]["id"]
        assert change(switch=[{"id": key, "on": False}])["ok"]
        kept = read(own_file), read(off_file)
        state(units=on_units(), loaded=True, boom="boom.example")
        reply = change(switch=[{"id": key, "on": True}])
        assert reply["rolledBack"] and (read(own_file), read(off_file)) == kept, reply
        ok("a proxy change xray does not come up with is taken back")

        state(units=on_units(), loaded=True, journal={XRAY: [["9", 6,
              "2026/12/23 14:21:10.000001 [Warning] app/observatory/burst: error ping https://x"
              " with prox-manual-tokyo: context deadline exceeded"]]})
        assert [listed()[n]["failing"] for n in ("tokyo", "main-1")] == ["14:21", ""], listed()
        ok("a proxy that failed a test is shown failing since then")

        # Fragmentation, set on the Routing page.
        chain_file = box + "/etc/xray/chain.json"

        def set_fragment(**values):
            return ask({"op": "apply", **nothing(), "fragment": values})

        def lengths(path):
            return {o["tag"]: [m["settings"]["length"] for m in
                               o["streamSettings"].get("finalmask", {}).get("tcp", [])]
                    for o in read(path)["outbounds"]}

        state(units=on_units(), loaded=True)
        assert ask({"op": "status"})["fragment"] == {
            "on": False, "length": "10-20", "pieces": "10-20", "wait": "10-20"}
        assert set_fragment(on=True) == {"ok": True, "restarted": True, "off": False}
        assert os.stat(chain_file).st_mode & 0o777 == 0o600, oct(os.stat(chain_file).st_mode)
        for path in (own_file, pool_file):
            assert all(v == ["10-20", "220-420"] for v in lengths(path).values()), lengths(path)
        assert ask({"op": "status"})["fragment"]["on"] is True
        ok("fragmentation goes on to your own proxies and the subscriptions', kept in a file only root reads")

        key = listed()["main-1"]["id"]
        assert change(switch=[{"id": key, "on": False}])["ok"]
        assert set_fragment(length="30-40")["ok"]
        assert change(switch=[{"id": key, "on": True}])["ok"]
        assert lengths(pool_file) == {"prox-main-1": ["30-40", "440-840"],
                                      "prox-main-2": ["30-40", "440-840"]}, lengths(pool_file)
        ok("a proxy turned on again takes the setting that holds now")

        before = read(chain_file), read(own_file), read(pool_file)
        state(units=on_units(), loaded=True)
        for bad in ({"length": "0-20"}, {"pieces": "20-10"}, {"wait": "10"}):
            reply = set_fragment(**bad)
            assert reply == {"ok": False, "error": "Write each number as a range, such as 10-20."}, reply
        assert set_fragment(on="yes")["error"] == "Unknown request."
        assert (read(chain_file), read(own_file), read(pool_file)) == before and not restarted(), calls()
        ok("a number that is not a range changes nothing")

        assert set_fragment(on=False)["restarted"]
        assert all(v == [] for v in [*lengths(own_file).values(), *lengths(pool_file).values()])
        assert read(chain_file)["fragment"]["length"] == "30-40"
        ok("turned off, the proxies are as before and the numbers are kept")

        # WARP before the proxies or after them, never both (one identity works in one
        # place), and its keys never in a reply (the ask).
        identity_file, extra = box + "/etc/xray/warp.json", box + "/etc/xray/conf/20-chain.json"

        def links(**values):
            return ask({"op": "apply", **nothing(), "links": values})

        def dialers(path):
            return {o["streamSettings"].get("sockopt", {}).get("dialerProxy") for o in read(path)["outbounds"]}

        state(units=on_units(), loaded=True)
        assert links(before="warp") == {"ok": False, "error": "Get a WARP identity first."}
        secrets = {"privateKey": base64.b64encode(b"k" * 32).decode(), "token": "made-up-token-5d1e"}
        with open(identity_file, "w") as f:
            json.dump(dict(secrets, way="udp", made=int(time.time()), id="made-up-device", endpoint="162.159.192.5",
                           port=2408, peer=base64.b64encode(b"p" * 32).decode(), reserved=[1, 2, 3],
                           address=["172.16.0.2/32", "2606:4700:110:8a36::2/128"]), f)
        assert links(before="warp", after="warp")["error"] == \
            "WARP works in one place: before the proxies or after them."
        assert links(before="psiphon")["error"] == "Unknown request."
        assert links(before="warp") == {"ok": True, "restarted": True, "off": False}
        assert dialers(own_file) == dialers(pool_file) == {"warp"}, read(pool_file)
        assert os.stat(extra).st_mode & 0o777 == 0o640, oct(os.stat(extra).st_mode)
        told = [ask({"op": op}) for op in ("status", "proxies", "settings")]
        assert told[0]["before"] == "warp" and told[0]["warp"]["way"] == "udp", told[0]
        assert not any(secret in json.dumps(told) for secret in secrets.values()), "a key in a reply"
        assert ask({"op": "unwarp"})["error"] == "Turn WARP off and apply before you remove its identity."
        assert ask({"op": "warp", "way": "udp"})["error"] == \
            "The router has a WARP identity already. Remove it first."
        ok("WARP goes before the proxies, and no reply holds its keys")

        assert "broken" not in told[0] and ask({"op": "reach"}) == {"ok": True, "broken": ""}, told[0]
        os.remove(box + "/run/xray-ui-link.json")
        state(units=on_units(), loaded=True, fails=["curl"])
        assert ask({"op": "reach"})["broken"] == "before"
        ok("a page that does not come through WARP names it as the broken link")

        # the helper takes no option for curl from a file others can write (AGENTS.md)
        routing_file = box + "/etc/xray/conf/10-routing.json"
        routing = read(routing_file)
        for url, asks in (("-K/tmp/options", 0), ("https://example.com/generate_204", 1)):
            with open(routing_file, "w") as f:
                json.dump(dict(routing, burstObservatory={"pingConfig": {"destination": url}}), f)
            with contextlib.suppress(FileNotFoundError):
                os.remove(box + "/run/xray-ui-link.json")
            state(units=on_units(), loaded=True)
            ask({"op": "reach"})
            curls = [c for c in calls() if c.startswith("curl ")]
            assert len(curls) == asks and all(c.startswith("curl -sf ") and c.endswith(" -- " + url) for c in curls), curls
        ok("only a web address reaches curl, and after --")

        state(units=on_units(), loaded=True)
        assert links(before="off", after="warp")["ok"]
        assert dialers(pool_file) == {None} and read(extra)["outbounds"][0]["tag"] == "after"
        # no proxy answers either, so WARP is not the broken link (the approved plan names it)
        routing = dict(read(routing_file), burstObservatory={"pingConfig": {"destination": "http://example.com/204"}})
        with open(routing_file, "w") as f:
            json.dump(routing, f)
        os.remove(box + "/run/xray-ui-link.json")
        state(units=on_units(), loaded=True, fails=["curl"])
        assert ask({"op": "reach"})["broken"] == ""
        assert [c.split()[-3] for c in calls() if c.startswith("curl ")] == \
            ["socks5h://127.0.0.1:2083", "socks5h://127.0.0.1:2085"], calls()
        ok("while no proxy answers, WARP after them is not blamed")
        state(units=on_units(), loaded=True)
        assert links(after="off")["ok"] and not os.path.exists(extra)
        assert ask({"op": "unwarp"}) == {"ok": True} and not os.path.exists(identity_file)
        assert ask({"op": "warp", "way": "quic"})["error"] == "Unknown request."
        ok("turned off, WARP leaves nothing behind, and its identity can be removed")

        # Registration, against answers in the shape Cloudflare gives (as wgcf and usque read it).
        config = {"client_id": "AQID", "interface": {"addresses": {"v4": "172.16.0.2", "v6": "fd00::2"}},
                  "peers": [{"public_key": "made-up-peer",
                             "endpoint": {"v4": "162.159.192.5:0", "host": "engage.cloudflareclient.com:2408"}}]}
        asked, real = [], (warp.call, warp.wireguard_keys)
        warp.call = lambda method, url, body, token="": asked.append((method, token)) or \
            {"id": "made-up-device", "token": "made-up-token", "config": config}
        warp.wireguard_keys = lambda: ("private", "public")
        try:
            got = warp.register("udp")
        finally:
            warp.call, warp.wireguard_keys = real
        assert asked == [("POST", "")] and (got["endpoint"], got["port"], got["reserved"]) == \
            ("162.159.192.5", 2408, [1, 2, 3]), (asked, got)
        assert got["address"] == ["172.16.0.2/32", "fd00::2/128"] and got["peer"] == "made-up-peer", got
        ok("a registration is read as Cloudflare answers it")

        assert "no published list" in ask({"op": "list", "block": False})["error"]
        with open(box + "/var/lib/xray/working.txt", "w") as f:
            f.write("trojan://a@a.example:443\nvless://b@b.example:443\n")
        assert ask({"op": "list", "block": False})["text"] == (
            "trojan://a@a.example:443\nvless://b@b.example:443")
        assert ask({"op": "list", "block": True})["text"] == (
            "dHJvamFuOi8vYUBhLmV4YW1wbGU6NDQzCnZsZXNzOi8vYkBiLmV4YW1wbGU6NDQz")
        assert ask({"op": "proxies"})["published"] == 2
        ok("the published list is given as links or as one block")

        # Every other setting, from the plan's settings table: what the page shows,
        # where each is kept, and that a bad one changes nothing.
        xray_etc, units = box + "/etc/xray", box + "/etc/systemd/system"
        for folder in (xray_etc + "/ui", box + "/checkout/telegram"):
            os.makedirs(folder, exist_ok=True)
        shutil.copy(os.path.join(settings.CHECKOUT, "capture.nft"), xray_etc + "/capture.nft")
        shutil.copy(os.path.join(settings.CHECKOUT, "nftables.conf"), xray_etc + "/nftables.conf")
        with open(confdir + "/10-routing.json", "w") as f:
            json.dump(sub2xray.routing_conf("3m", "selective", ["geosite:netflix"]), f)
        with open(confdir + "/00-inbounds.json", "w") as f:
            json.dump(sub2xray.inbounds_conf(12345, "0.0.0.0", 2080, "", "", "warning", "none"), f)
        state(units=on_units(), loaded=True)

        def text(path):
            with open(path) as f:
                return f.read()

        def shown():
            reply = ask({"op": "settings"})
            assert reply["ok"], reply
            return {f["key"]: f for f in reply["fields"]}

        def values(*keys):
            now = shown()
            return [now[k]["value"] for k in keys]

        def apply_settings(**change_):
            return ask({"op": "apply", **nothing(), "set": change_})

        # the defaults in the plan's table, read from the scripts and the units
        assert values("limit", "size", "curl", "quiet", "check", "max", "amin") == [
            "150", "50", "60", "300", "30", "1800", "1"], values("limit", "size", "curl", "quiet")
        assert values("every", "boot", "rand", "hard", "since") == ["30", "5", "3", "45", "60"]
        assert values("rsec", "burst", "within", "nofile", "geo") == [
            "5", "5", "120", "65536", "/usr/share/xray"]
        assert values("strat", "probe", "paddr", "pport", "vless", "tport", "log", "acc") == [
            "leastPing", "3m", "0.0.0.0", "2080", "", "12345", "warning", "none"]
        assert values("keep", "ui", "days", "wge", "wgd", "wgs", "wgp") == [
            "22, 2080, 2081, 8585", "2081", "30", "vpn.example.com:51820", "1.1.1.1", "10.100.0", "51820"]
        assert "tid" not in shown(), "Telegram settings without its config.ini"
        ok("every setting is shown with the value in effect")

        os.makedirs(box + "/usr/share/xray")
        for name in ("geoip.dat", "geosite.dat"):
            open(box + "/usr/share/xray/" + name, "w").close()
        state(units=on_units(), loaded=True)
        reply = apply_settings(limit="20", quiet="90", hard="40", every="15")
        assert reply == {"ok": True, "restarted": False, "off": False}, reply
        refresh = text(units + "/xray-refresh.service.d/zz-xray-ui.conf")
        assert refresh.splitlines()[1:] == ["[Service]", "Environment=REFRESH_LIMIT=20",
                                            "Environment=REFRESH_QUIET=90", "TimeoutStartSec=2400s"], refresh
        timer = text(units + "/xray-refresh.timer.d/zz-xray-ui.conf")
        assert timer.splitlines()[1:] == ["[Timer]", "OnBootSec=", "OnUnitInactiveSec=", "OnBootSec=300s",
                                          "OnUnitInactiveSec=900s", "RandomizedDelaySec=180s"], timer
        assert "systemctl daemon-reload" in calls() and not any(" restart " in c for c in calls()), calls()
        ok("refresh and timer settings are kept in drop-ins and restart nothing")

        reply = apply_settings(rsec="10", within="60", nofile="2048")
        assert reply == {"ok": True, "restarted": True, "off": False}, reply
        assert text(units + "/xray.service.d/zz-xray-ui.conf").splitlines()[1:] == [
            "[Unit]", "StartLimitIntervalSec=60s", "[Service]", "RestartSec=10s", "LimitNOFILE=2048"]
        ok("service settings are kept in a drop-in and xray restarted on them")

        def everything():
            found = {}
            for top in (box + "/etc", box + "/checkout"):
                for folder, _, names in os.walk(top):
                    for name in names:
                        found[os.path.join(folder, name)] = text(os.path.join(folder, name))
            return found

        state(units=on_units(), loaded=True)
        before = everything()
        for key, value, why in (
                ("hard", "30", "longer than Give up after"), ("limit", "-1", "from 0 to"),
                ("limit", "20\n[Service]\nExecStartPre=/bin/true", "from 0 to"),
                ("pport", "2081", "both use 2081"), ("tport", "2080", "both use 2080"),
                ("paddr", "everywhere", "not an IP address"), ("vless", "8585", "an address and a port"),
                ("resv", "10.0.0.0", "not a network"), ("resv", "10.0.0.0/8 } ; drop", "not a network"),
                ("keep", "22, ssh", "not a port"), ("probe", "soon", "such as 30s"),
                ("strat", "fastest", "Unknown request"), ("http", "HTTP only", "Unknown request"),
                ("acc", "/etc/shadow", "a file in /var/log/xray"),
                ("geo", "/etc/xray", "does not hold geoip.dat"), ("ui", "99999", "from 1 to"),
                ("wge", "vpn.example", "a port"), ("path", "/tmp", "Unknown request"),
                # bug: with these no refresh could ever publish
                ("quiet", "1771", "no longer than Give up after"), ("max", "100", "no longer than Give up after")):
            reply = apply_settings(**{key: value})
            assert not reply["ok"] and why in reply["error"], (key, value, reply)
        assert everything() == before and not any(" restart " in c or "reload" in c for c in calls())
        ok("a value that would not work, or says more than a value, changes nothing")

        reply = apply_settings(pport="3128", tport="12346")
        # bug: a capture port another program listens on was reported as applied
        assert not reply["ok"] and reply["rolledBack"], reply
        assert everything() == before, "a port xray does not come up on stayed"
        state(units=on_units(), loaded=True)
        reply = apply_settings(pport="3128", resv="10.0.0.0/8, 127.0.0.0/8", keep="22")
        assert reply == {"ok": True, "restarted": True, "off": False}, reply
        capture = text(xray_etc + "/capture.nft")
        assert "define KEEP_DIRECT_PORTS = { 22, 3128, 2081 }" in capture, capture
        assert "define RESERVED_IP = {\n    10.0.0.0/8,\n    127.0.0.0/8\n}" in capture, capture
        assert "# must match User= in systemd/xray.service" in capture
        assert any(c.startswith("nft -c -f ") for c in calls()), calls()
        assert "systemctl reload xray-nftables.service" in calls(), calls()
        assert read(confdir + "/00-inbounds.json")["inbounds"][1]["port"] == 3128
        ok("ports and networks reach both files, and the page's and proxy's ports stay out of the capture")

        state(units=on_units(), loaded=True, nftrefuses=True)
        before = everything()
        reply = apply_settings(resv="10.0.0.0/8")
        assert not reply["ok"] and "nft refuses" in reply["error"], reply
        assert everything() == before and "systemctl reload xray-nftables.service" not in calls()
        ok("capture values nft refuses are not written")

        state(units=on_units(), loaded=True)
        reply = apply_settings(vless="192.168.1.1:8585", strat="leastLoad", probe="1m", log="info")
        assert reply["restarted"], reply
        inbounds = read(confdir + "/00-inbounds.json")
        outside = inbounds["inbounds"][-1]
        uid = outside["settings"]["clients"][0]["id"]
        assert (outside["tag"], outside["listen"], outside["port"]) == ("inbound-external", "192.168.1.1", 8585)
        assert inbounds["log"]["loglevel"] == "info" and len(uid) == 36
        routing = read(confdir + "/10-routing.json")
        assert routing["routing"]["balancers"][0]["strategy"] == {"type": "leastLoad", "settings": {"expected": 3}}
        assert routing["burstObservatory"]["pingConfig"] == {
            "destination": "https://www.gstatic.com/generate_204", "interval": "1m",
            "sampling": 5, "timeout": "5s"}
        assert apply_settings(vless="")["restarted"]
        assert "inbound-external" not in text(confdir + "/00-inbounds.json") and values("vid") == [uid]
        assert apply_settings(vless="0.0.0.0:8585")["restarted"] and values("vid") == [uid]
        ok("proxy choice, logging and the VLESS listener change value by value; the user ID stays")

        # bug: Xray refused a connection log whose folder was not there
        reply = apply_settings(acc="/var/log/xray/access.log")
        assert reply["ok"] and values("acc") == ["/var/log/xray/access.log"], reply
        assert os.path.isfile(box + "/var/log/xray/access.log")
        assert apply_settings(acc="none")["restarted"]
        ok("a connection log file is there before the configuration is tested")

        with open(xray_etc + "/subscriptions.txt", "w") as f:
            f.write("# mine\nmain https://sub.example/list\nlater https://sub.example/other\n")

        def subscribe(*items, unsub=()):
            return ask({"op": "apply", **nothing(), "unsub": list(unsub),
                        "subs": [{"name": n, "url": u, "on": on} for n, u, on in items]})

        state(units=on_units(), loaded=True)
        assert subscribe(("main", "https://sub.example/list", False),
                         ("more", "https://more.example/a", True), unsub=["later"]) == {
            "ok": True, "restarted": False, "off": False}
        assert text(xray_etc + "/subscriptions.txt") == (
            "# mine\n#off main https://sub.example/list\nmore https://more.example/a\n")
        assert ask({"op": "settings"})["subs"] == [
            {"name": "main", "url": "https://sub.example/list", "on": False},
            {"name": "more", "url": "https://more.example/a", "on": True}]
        before = everything()
        for bad in (("manual", "https://x.example", True), ("a b", "https://x.example", True),
                    ("x", "file:///etc/shadow", True), ("x", "https://x.example/\nrm", True)):
            reply = subscribe(bad)
            assert not reply["ok"] and everything() == before, (bad, reply)
        ok("subscriptions are added, turned off and removed, and comments stay")

        # The Proxies page's free lists: every switch arrives off, one limit, and
        # what is turned off stops carrying traffic at once.
        def free(**change_):
            return ask({"op": "apply", **nothing(), "free": change_})

        def pool(name, host):
            with open("%s/50-pool-%s-01.json" % (confdir, name), "w") as f:
                json.dump({"outbounds": [{"tag": "prox-%s-1" % name, "protocol": "vless", "settings": {
                    "address": host, "port": 443, "id": "u", "encryption": "none"}}]}, f)

        facts = ask({"op": "proxies"})["free"]
        assert (facts["on"], facts["max"]) == (False, "60"), facts
        assert [(x["name"], x["on"]) for x in facts["lists"]] == [
            (name, False) for name in ("mahsa", "solispirit", "shadowmere", "hidashimora",
                                       "arshiacomplus", "openproxylist")], facts["lists"]
        state(units=on_units(), loaded=True)
        assert free(on=True, max="40", lists={"mahsa": True, "shadowmere": True})["ok"]
        drop = text(units + "/xray-refresh.service.d/zz-xray-ui.conf")
        assert "Environment=REFRESH_FREE=on\n" in drop and "Environment=REFRESH_FREE_LIMIT=40\n" in drop, drop
        lines = text(xray_etc + "/subscriptions.txt").splitlines()
        assert lines[:3] == ["# mine", "#off main https://sub.example/list", "more https://more.example/a"], lines
        added = [line.split() for line in lines[3:]]
        assert [w[0] for w in added] == ["mahsa"] * 8 + ["shadowmere"], added
        assert all(w[-1] == "free" for w in added), added
        assert [s_["name"] for s_ in ask({"op": "settings"})["subs"]] == ["main", "more"]
        before = everything()
        assert subscribe(("shadowmere", "https://x.example/a", True))["error"] == "shadowmere is the name of a free list."
        assert free(lists={"more": True})["error"] == "more is already one of your subscriptions."
        for bad in ({"max": "0"}, {"max": "1\n[Service]"}, {"lists": {"nosuch": True}}, {"on": "yes"}, {"url": "x"}):
            assert not free(**bad)["ok"], bad
        assert everything() == before
        pool("more", "paid.example")
        pool("mahsa", "m.example")
        pool("shadowmere", "s.example")
        reply = ask({"op": "proxies"})
        assert "more" in reply["subs"] and not {"mahsa", "shadowmere"} & set(reply["subs"]), reply["subs"]
        assert free(lists={"mahsa": False})["restarted"]
        assert not glob.glob(confdir + "/50-pool-mahsa-*") and glob.glob(confdir + "/50-pool-shadowmere-*")
        assert free(on=False)["restarted"]
        assert not glob.glob(confdir + "/50-pool-shadowmere-*") and glob.glob(confdir + "/50-pool-more-*")
        assert "#off mahsa " in text(xray_etc + "/subscriptions.txt")
        ok("free lists are switched with one limit, and a turned off one leaves the pool")

        ini = box + "/checkout/telegram/config.ini"
        shutil.copy(os.path.join(settings.CHECKOUT, "telegram/config.ini.example"), ini)
        assert [shown()[k]["value"] for k in ("tint", "tcap")] == [
            "30", "{n} new node(s) - {total} working - {when}"]
        state(units=on_units(), loaded=True)
        reply = apply_settings(tid="12345")
        assert not reply["ok"] and "fill in all" in reply["error"], reply
        secret = "0123456789abcdef0123456789abcdef"
        assert apply_settings(tid="12345", thash=secret, tbot="123456:" + "A" * 30, tchat="-1001234567890",
                              tcap="{n} new, 100% up")["ok"]
        assert "docker restart xray-tgpush" in calls(), calls()
        parser = configparser.ConfigParser()
        parser.read(ini)
        assert (parser["telegram"]["api_hash"], parser["watch"]["caption"], parser["watch"]["path"]) == (
            secret, "{n} new, 100% up", "/var/lib/xray/working.txt")
        assert "# @BotFather -> /newbot." in text(ini)
        assert secret not in json.dumps(ask({"op": "settings"})) and shown()["thash"]["saved"]
        before = everything()
        for bad in ("{nodes} new", "two\nlines", "{n"):
            assert not apply_settings(tcap=bad)["ok"] and everything() == before, bad
        ok("Telegram settings keep the comments, never send a secret back, and restart the container")

        # bug: on a router without Docker the helper crashed after saving
        os.rename(box + "/bin/docker", box + "/docker.kept")
        os.makedirs(box + "/py")                        # for the stubs' own python3
        os.symlink(sys.executable, box + "/py/python3")
        path, env["PATH"] = env["PATH"], box + "/bin:" + box + "/py"    # no real docker
        reply = apply_settings(tint="900")
        env["PATH"] = path
        assert reply["ok"] and "did not restart" in reply["note"], reply
        os.replace(box + "/docker.kept", box + "/bin/docker")
        ok("without Docker the settings are saved and the page says the container did not restart")

        def filed(name, content, base=None):
            base = base or {f["name"]: f["base"] for f in ask({"op": "settings"})["files"]}[name]
            return ask({"op": "apply", **nothing(), "files": [{"name": name, "text": content, "base": base}]})

        routing = text(confdir + "/10-routing.json")
        state(units=on_units(), loaded=True)
        before = everything()
        reply = filed("10-routing.json", "{ nope")
        assert reply["error"] == "10-routing.json is not valid JSON.", reply
        reply = filed("10-routing.json", routing, base="0" * 64)
        assert "changed since you opened it" in reply["error"], reply
        assert not filed("../nftables.conf", "{}", base="0")["ok"] and everything() == before
        assert filed("10-routing.json", routing.replace("8.8.8.8", "9.9.9.9"))["restarted"]
        assert "9.9.9.9" in text(confdir + "/10-routing.json")
        state(units=on_units(), loaded=True, boom="boom.example")
        before = everything()
        reply = filed("10-routing.json", routing.replace("8.8.8.8", "boom.example"))
        assert reply["rolledBack"] and everything() == before, reply
        ok("a configuration file is edited as text, tested, and taken back when xray does not come up")

        # AGENTS.md: the helper never takes a path it writes to; xray -test, run
        # as root, opens the log files of whatever it is given
        state(units=on_units(), loaded=True)
        routing = text(confdir + "/10-routing.json")
        before = everything()
        for log in ('"log": {"access": "/etc/shadow"}', '"log": {"error": "/var/log/xray/own.log"}',
                    '"Log": {"Access": "/etc/shadow"}', '"log": {"access": "/etc/shadow"}, "log": {}'):
            reply = filed("10-routing.json", "{%s, %s" % (log, routing.lstrip()[1:]))
            assert not reply["ok"] and "log.access may only be" in reply["error"], (log, reply)
            assert everything() == before and not any(c.startswith("xray -test") for c in calls()), log
        reply = filed("10-routing.json",
                      '{"log": {"access": "/var/log/xray/own.log"}, %s' % routing.lstrip()[1:])
        assert reply["ok"] and os.path.isfile(box + "/var/log/xray/own.log"), reply
        assert filed("10-routing.json", routing)["ok"]
        ok("a file edited as text cannot name a log file anywhere but the connection log's folder")

        state(units=on_units(), loaded=True)
        assert apply_settings(ui="2443", days="7", since="10")["ok"]
        ui = xray_etc + "/ui/ui.json"
        assert read(ui) == {"port": 2443, "old_port": 2081, "days": 7, "since": 10, "vless_id": uid}
        assert "define KEEP_DIRECT_PORTS = { 22, 3128, 2081, 8585, 2443 }" in text(xray_etc + "/capture.nft"), \
            text(xray_etc + "/capture.nft")
        assert ask({"op": "moved"}) == {"ok": True}
        assert read(ui) == {"port": 2443, "days": 7, "since": 10, "vless_id": uid}
        assert "define KEEP_DIRECT_PORTS = { 22, 3128, 8585, 2443 }" in text(xray_etc + "/capture.nft")
        ok("a new port is opened beside the old one, which closes once the page has loaded")

        # Asked for: HTTPS is the default, and plain HTTP beside it is a setting.
        assert values("http") == ["HTTPS only"] and shown()["http"]["group"] == "This page"
        assert apply_settings(http="HTTPS and HTTP") == {"ok": True, "restarted": False, "off": False}
        assert read(ui)["http"] is True and values("http") == ["HTTPS and HTTP"]
        assert apply_settings(http="HTTPS only")["ok"] and read(ui)["http"] is False
        ok("plain HTTP is off until it is turned on, and is turned off again")

        assert ask({"op": "password", "password": "a new password"}) == {"ok": True}
        stored = read(xray_etc + "/ui/password")
        assert server.scrypt("a new password", stored["salt"]) == stored["hash"]
        reply = ask({"op": "certificate", "cert": "not a certificate", "key": "nor a key"})
        assert not reply["ok"] and not os.path.exists(xray_etc + "/ui/own.crt"), reply
        assert ask({"op": "qr", "name": "../../etc/shadow"}) == {"ok": False, "error": "Unknown request."}
        assert "Set the address" not in ask({"op": "wg", "name": "a/b", "add": True})["error"]
        assert "Set the address" in ask({"op": "wg", "name": "phone", "add": True})["error"]
        ok("a password is stored hashed; a bad certificate or device name does nothing")

        # The plan: devices are added and removed on the page, and a changed
        # address, port or DNS server reaches the files the devices are set up from.
        state(units=on_units(), loaded=True)
        assert apply_settings(wge="router.example:51820", wgd="1.1.1.1, 8.8.8.8")["ok"]
        assert values("wgd") == ["1.1.1.1, 8.8.8.8"]
        assert ask({"op": "wg", "name": "phone", "add": True})["ok"]
        wg = confdir + "/05-wireguard.json"
        client = xray_etc + "/wg-peer/peers/phone.conf"
        inbound = read(wg)["inbounds"][0]
        assert inbound["port"] == 51820 and [p["allowedIPs"] for p in inbound["settings"]["peers"]] == [
            ["10.100.0.2/32"]]
        assert "Endpoint = router.example:51820\n" in text(client)
        assert "DNS = 1.1.1.1, 8.8.8.8\n" in text(client)
        assert ask({"op": "settings"})["devices"] == [{"name": "phone", "ip": "10.100.0.2"}]
        assert ask({"op": "qr", "name": "phone"})["svg"] == "<svg/>\n"
        reply = apply_settings(wgp="51999", wge="home.example:51999")
        assert reply["ok"] and reply["restarted"], reply
        assert read(wg)["inbounds"][0]["port"] == 51999
        assert "Endpoint = home.example:51999\n" in text(client)
        assert "WG_PORT=51999\n" in text(xray_etc + "/wg-peer.env")
        assert ask({"op": "wg", "name": "phone", "add": False})["ok"]
        assert read(wg)["inbounds"][0]["settings"]["peers"] == [] and not os.path.exists(client)
        ok("a WireGuard device is added, follows a changed address and port, and is removed")

        # Asked for: "Connecting psiphone after the config connection", switched
        # and shown on the page, its settings file never shown or logged.
        def psiphon(on=None, **change_):
            links = {} if on is None else {"after": "psiphon" if on else "off"}
            return ask({"op": "apply", **nothing(), "links": links, "psiphon": change_})

        def sent():
            return [r.get("outboundTag") or r["balancerTag"]
                    for r in read(confdir + "/10-routing.json")["routing"]["rules"]]

        plain = sent()

        secrets_ = xray_etc + "/psiphon"
        mine = json.dumps({"PropagationChannelId": "MARKER-CHANNEL", "SponsorId": "MARKER-SPONSOR"})
        state(units=on_units(), loaded=True)
        before = everything()
        assert psiphon(on=True)["error"] == "Add the Psiphon settings file first."
        assert "not built" in psiphon(on=True, config=mine)["error"]
        os.makedirs(box + "/usr/local/lib/xray-psiphon")
        with open(box + "/usr/local/lib/xray-psiphon/client", "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(box + "/usr/local/lib/xray-psiphon/client", 0o755)
        reply = psiphon(config='{"SponsorId": "MARKER-SPONSOR"')
        assert reply["error"].startswith("That is not a Psiphon settings file") and "MARKER" not in reply["error"]
        for bad in ({"region": "XX"}, {"path": "/etc/shadow"}, {"on": "yes"}):
            assert not psiphon(**bad)["ok"], bad
        assert everything() == before and sent() == plain
        ok("Psiphon stays off without its settings file and its client, and a bad request changes nothing")

        assert psiphon(on=True, region="DE", config=mine) == {"ok": True, "restarted": True, "off": False}
        order = [c for c in changes() if c.startswith("systemctl ") and ("psiphon" in c or " restart " in c)]
        assert order == ["systemctl enable --now xray-psiphon-net.service", "systemctl restart xray.service",
                         "systemctl enable xray-psiphon.service", "systemctl restart xray-psiphon.service"], order
        assert sent()[:2] == ["after", "lb"] and os.path.exists(confdir + "/20-chain.json")
        assert text(secrets_ + "/psiphon.config") == mine and text(secrets_ + "/region") == "DE\n"
        for name in ("psiphon.config", "region"):
            assert os.stat(secrets_ + "/" + name).st_mode & 0o777 == 0o640, name
        os.makedirs(box + "/run/xray-psiphon")

        def row(connected, since):
            with open(box + "/run/xray-psiphon/state", "w") as f:
                json.dump({"connected": connected, "since": since}, f)
            reply = ask({"op": "status"})
            return [u["text"] for u in reply["units"] if u["unit"] == "xray-psiphon"], reply

        assert row(True, time.time())[0] == ["Connected, 36 MB"]
        assert row(False, time.time())[0] == ["Connecting"]
        shown_, reply = row(False, time.time() - 600)
        assert shown_[0].startswith("No tunnel since "), shown_
        assert reply["after"] == "psiphon" and reply["psiphon"]["region"] == "DE" and reply["psiphon"]["added"]
        # which link the page blames: Psiphon only while the proxies answer on their own
        def blamed(**st):
            with contextlib.suppress(FileNotFoundError):
                os.remove(box + "/run/xray-ui-link.json")
            state(units=on_units(), loaded=True, **st)
            return ask({"op": "reach"})["broken"]

        with open(confdir + "/10-routing.json") as f:
            routing = json.load(f)
        with open(confdir + "/10-routing.json", "w") as f:
            json.dump(dict(routing, burstObservatory={"pingConfig": {"destination": "http://example.com/204"}}), f)
        assert blamed() == "" and blamed(fails=["curl"]) == ""
        assert blamed(failsport=["2083"]) == "after"
        ok("a page that comes through the proxies and not through Psiphon names it as the broken link")
        identity = box + "/etc/xray/warp.json"
        with open(identity, "w") as f:
            json.dump({"way": "udp", "privateKey": base64.b64encode(b"k" * 32).decode(), "made": int(time.time()),
                       "peer": base64.b64encode(b"p" * 32).decode(), "endpoint": "162.159.192.5", "port": 2408,
                       "reserved": [1, 2, 3], "address": ["172.16.0.2/32"]}, f)
        state(units=on_units(), loaded=True)
        assert ask({"op": "apply", **nothing(), "links": {"before": "warp"}})["ok"]
        assert sent()[:2] == ["after", "lb"] and os.path.exists(confdir + "/20-chain.json")
        assert blamed(failsport=["2083"]) == "after" and blamed(fails=["curl"]) == "before"
        state(units=on_units(), loaded=True)
        assert ask({"op": "unwarp"})["error"] == "Turn WARP off and apply before you remove its identity."
        assert ask({"op": "apply", **nothing(), "links": {"before": "off"}})["ok"]
        assert ask({"op": "unwarp"}) == {"ok": True}, "Psiphon keeps an unused WARP identity from being removed"
        ok("WARP before the proxies stands beside Psiphon after them, and each is blamed for its own break")
        replies = [reply, ask({"op": "settings"}), ask({"op": "proxies"})]
        assert "MARKER" not in json.dumps(replies), "a reply carries the settings file"
        assert psiphon(config="")["error"] == "Add the Psiphon settings file first."
        ok("Psiphon on routes through it, says whether it is connected, and no reply holds its file")

        state(units=on_units(), loaded=True)
        assert ask({"op": "off"}) == {"ok": True}
        assert "systemctl disable --now xray-psiphon-net.service" in changes(), changes()
        assert row(False, 0)[0] == ["Paused while off"]
        assert ask({"op": "on"}) == {"ok": True}
        order = [c for c in changes() if c in ("systemctl enable --now xray-psiphon-net.service",
                 "systemctl start xray.service", "systemctl enable --now xray-psiphon.service")]
        assert order == ["systemctl enable --now xray-psiphon-net.service", "systemctl start xray.service",
                         "systemctl enable --now xray-psiphon.service"], order
        ok("Psiphon stops and starts with the proxy, its device there before xray")

        state(units=on_units(), loaded=True)
        assert psiphon(on=False, config="") == {"ok": True, "restarted": True, "off": False}
        order = [c for c in changes() if c.startswith("systemctl ") and ("psiphon" in c or " restart " in c)]
        assert order == ["systemctl disable xray-psiphon-net.service", "systemctl restart xray.service",
                         "systemctl disable --now xray-psiphon.service",
                         "systemctl stop xray-psiphon-net.service"], order
        assert sent() == plain and not os.path.exists(confdir + "/20-chain.json")
        assert not os.path.exists(secrets_ + "/psiphon.config")
        assert [u for u in ask({"op": "status"})["units"] if u["unit"] == "xray-psiphon"] == []
        ok("turned off and removed, xray lets go of the device before it goes")

        # The README promises the old files back when xray does not start, and the
        # page must be able to turn a broken link off.
        state(units=on_units(), loaded=True, nodevice=True)
        before = everything()
        reply = psiphon(on=True, config=mine)
        assert not reply["ok"] and reply["rolledBack"], reply
        assert reply["error"] == ("Psiphon's device did not start (journalctl -u xray-psiphon-net on the router "
                                  "says why), so the old settings are back and xray runs."), reply
        assert everything() == before and sent() == plain, "the change stayed"
        assert not state()["units"]["xray-psiphon-net.service"]["enabled"]
        assert state()["units"]["xray.service"]["active"] == "active"
        ok("a device that cannot start takes the change back, and xray runs as before")

        state(units=on_units(), loaded=True, noclient=True)
        reply = psiphon(on=True, config=mine)
        assert reply["rolledBack"] and reply["error"].startswith(
            "Psiphon did not start (journalctl -u xray-psiphon on the router says why)"), reply
        assert everything() == before and sent() == plain, "the change stayed"
        ok("a client that cannot start takes the change back and is named as what failed")

        state(units=on_units(), loaded=True)
        assert psiphon(on=True, config=mine)["ok"]
        stuck = on_units()
        stuck[XRAY]["active"] = "failed"
        stuck["xray-psiphon-net.service"] = {"enabled": True}
        state(units=stuck, nodevice=True, loaded=False)
        assert psiphon(on=False) == {"ok": True, "restarted": True, "off": False}
        assert state()["units"]["xray.service"]["active"] == "active" and sent() == plain
        ok("Psiphon is turned off although its device cannot start")

        state(units=on_units(), loaded=True)
        assert psiphon(on=True)["ok"] and ask({"op": "off"}) == {"ok": True}
        state(units=state()["units"], nodevice=True)
        reply = ask({"op": "on"})
        assert not reply["ok"] and "proxy stays off" in reply["error"], reply
        assert not state()["units"]["xray.service"]["enabled"]
        assert not state()["units"]["xray-psiphon-net.service"]["enabled"]
        ok("the proxy is not turned on while its device cannot start")
        state(units=on_units(), loaded=True)
        assert psiphon(on=False, config="")["ok"]

    print("selftest ok")


def main():
    if sys.argv[1:] == ["selftest"]:
        selftest()
    elif sys.argv[1:] in (["-h"], ["--help"]):
        print(__doc__, end="")
    elif sys.argv[1:]:
        sys.exit("usage: %s [selftest]   (--help for the rest)" % sys.argv[0])
    else:
        serve(sys.stdin, sys.stdout)


if __name__ == "__main__":
    main()

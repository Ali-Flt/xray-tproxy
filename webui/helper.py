#!/usr/bin/env python3
"""The one part of the web page that runs as root.

xray-ui-helper.socket starts it once per request: one JSON line in, one out.
It knows a fixed list of requests and takes no command and no path from any.

  helper.py             answer the request on stdin
  helper.py selftest    stubbed systemctl, nft, ip, ss, journalctl and xray
"""
import fcntl
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# The routing edits are sub2xray.py's, from the checkout this file is linked
# into. No bytecode, so root leaves nothing in the checkout.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
import sub2xray

# Only the selftest sets this. systemd starts the helper with a clean environment.
ROOT = os.environ.get("XRAY_UI_ROOT", "")
CONFDIR = ROOT + "/etc/xray/conf"
SUBS = ROOT + "/etc/xray/subscriptions.txt"
CONFLOCK = ROOT + "/run/xray-conf.lock"     # shared with refresh.sh
CAPTURE = ROOT + "/etc/xray/capture.nft"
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
LOGS = {"xray": XRAY, "xray-nftables": NFT,
        "xray-refresh.timer": TIMER, "xray-refresh": REFRESH}


class Refusal(Exception):
    rolled_back = False


def run(*cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env=env and {**os.environ, **env})


def systemctl(*args):
    if run("systemctl", *args).returncode:
        raise Refusal("systemctl %s failed. See the logs." % " ".join(args))


def show(unit, *props):
    done = run("systemctl", "show", "-p", ",".join(props), unit)
    if done.returncode:     # an empty answer would read as "off"
        raise Refusal("systemctl show failed. See the logs.")
    found = dict.fromkeys(props, "")
    for line in done.stdout.splitlines():
        name, _, value = line.partition("=")
        if name in found:       # a timer has one line for each of its triggers
            found[name] += ("\n" if found[name] else "") + value
    return found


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
                    mode = "all" if "balancerTag" in rule else "listed"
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
        facts["dnsThrough"] = "balancerTag" in direct
    except sub2xray.Refusal as e:
        facts["problem"] = str(e)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        facts["problem"] = "10-routing.json could not be read. sub2xray.py init writes it."
    return facts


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
    units = [{"unit": u, "state": s, "text": text} for u, (s, text) in (
        ("xray", xray), ("xray-nftables", capture),
        ("xray-refresh.timer", timer), ("xray-refresh", refresh))]
    return {"host": socket.gethostname(), "on": on, "dead": dead, "units": units,
            "schedule": schedule, "every": every.group(1) if every else "",
            "running": running, "last": last,
            "quiet": int(quiet.group(1)) if quiet else 300,
            "mode": mode, "proxies": proxies, **routing_facts()}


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
        state = show(XRAY, "ActiveState")["ActiveState"]
        if state == "failed":
            break
        if state == "active" and run("ss", "-ltnH", "sport = :" + capture_port()).stdout.strip():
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
                      "To see why, run on the router: xray -test -confdir /etc/xray/conf")
    run("systemctl", "reset-failed", XRAY, NFT)
    schedule = remembered()
    systemctl("enable", XRAY, NFT)
    # systemd loads the capture along with xray; the second start is for a unit
    # file kept from an older install that does not ask for it.
    systemctl("start", XRAY)
    up = listening()
    if up:
        systemctl("start", NFT)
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
            "run on the router: xray -test -confdir /etc/xray/conf")


def test_copy(files, added):
    env = assets()
    with tempfile.TemporaryDirectory() as box:     # root's alone: it holds keys
        for path in glob.glob(CONFDIR + "/*.json"):
            shutil.copy(path, box)
        for path, text in files.items():
            with open(os.path.join(box, os.path.basename(path)), "w") as f:
                f.write(text)
        sub2xray.check_outbounds(box)
        if run("xray", "-test", "-confdir", box, env=env).returncode:
            raise Refusal(why_refused(added, env))


def restart():
    """Restart xray with the files as they are now; whether it listens."""
    run("systemctl", "reset-failed", XRAY, NFT)
    if run("systemctl", "restart", XRAY).returncode or not listening():
        return False
    run("systemctl", "start", NFT)
    return True


def apply(mode, add, remove):
    if mode not in ("", "listed", "all") or not all(isinstance(s, str) for s in remove):
        raise Refusal("Unknown request.")
    for site in add:
        check_site(site)
    with open(CONFLOCK, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:     # a refresh is writing the pool; the page asks again
            return {"busy": True}
        try:
            files = sub2xray.routing_change(CONFDIR, SUBS, mode, add, remove)
            if not files:
                return {"restarted": False, "off": False}
            test_copy(files, add)
        except sub2xray.Refusal as e:
            raise Refusal(str(e))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise Refusal("The configuration could not be read, so nothing was changed.")
        on = is_on()
        old = {}
        for path in files:
            with open(path) as f:
                old[path] = f.read()
        for path, text in files.items():
            sub2xray.replace_file(path, text)
        if not on:
            return {"restarted": False, "off": True}
        if restart():
            return {"restarted": True, "off": False}
        for path, text in old.items():
            sub2xray.replace_file(path, text)
        error = Refusal("xray did not start with the change, so the old settings are back" +
                        (" and it runs again." if restart() else
                         ". It still does not run. See its log."))
        error.rolled_back = True
        raise error


def refresh():
    if not is_on():
        raise Refusal("Turn the proxy on first. A refresh would start it.")
    systemctl("start", "--no-block", REFRESH)


def set_schedule(on):
    if is_on():
        systemctl("enable" if on else "disable", "--now", TIMER)
    else:
        remember(on)


def answer(request):
    """Every request has exactly the fields named here, with exactly these types."""
    shapes = {"status": {}, "on": {}, "off": {}, "refresh": {},
              "schedule": {"on": bool}, "log": {"unit": str},
              "apply": {"mode": str, "add": list, "remove": list}}
    op = request.get("op") if isinstance(request, dict) else None
    shape = shapes.get(op) if isinstance(op, str) else None
    if shape is None or set(request) != {"op", *shape} or any(
            type(request[k]) is not kind for k, kind in shape.items()):
        raise Refusal("Unknown request.")
    if op == "status":
        return status()
    if op == "log":
        if request["unit"] not in LOGS:
            raise Refusal("Unknown request.")
        return {"lines": log_lines(LOGS[request["unit"]])}
    with open(LOCK, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if op == "apply":
            return apply(request["mode"], request["add"], request["remove"])
        if op == "schedule":
            set_schedule(request["on"])
        else:
            {"on": turn_on, "off": turn_off, "refresh": refresh}[op]()
    return {}


def serve(stdin, stdout):
    try:
        try:
            request = json.loads(stdin.readline(20000))
        except ValueError:
            raise Refusal("Unknown request.")
        reply = {"ok": True, **answer(request)}
    except Refusal as e:
        reply = {"ok": False, "error": str(e), **({"rolledBack": True} if e.rolled_back else {})}
    stdout.write(json.dumps(reply) + "\n")


STUB = """#!/usr/bin/env python3
# Stands in for systemctl, nft, ip, ss, journalctl and xray: keeps unit states in
# a file and records every call.
import json, os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
box = os.environ["XRAY_UI_ROOT"]
with open(box + "/calls", "a") as f:
    f.write(" ".join([name, *args]) + "\\n")
with open(box + "/state") as f:
    st = json.load(f)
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
        known = {"ActiveState": u.get("active", "inactive"),
                 "UnitFileState": "enabled" if u.get("enabled") else "disabled",
                 "ActiveEnterTimestampMonotonic": "1000000", "InactiveEnterTimestampMonotonic": "1000000",
                 "Environment": "XRAY_LOCATION_ASSET=/usr/share/xray" if unit == "xray.service" else "",
                 "TimersMonotonic": "{ OnUnitInactiveUSec=30min ; next_elapse=0 }\\n"
                                    "TimersMonotonic={ OnBootUSec=5min ; next_elapse=1h }"}
        print("".join("%s=%s\\n" % (p, known[p]) for p in props), end="")
    elif verb == "list-timers":
        print("[]")
    elif verb != "reset-failed":
        for unit in rest:
            u = st["units"].setdefault(unit, {})
            if verb == "enable":
                u["enabled"] = True
            if verb == "disable":
                u["enabled"] = False
            if verb in ("start", "restart") or (verb == "enable" and "--now" in args):
                # "boom" stands for a configuration that passes -test and then does not run
                boom = unit == "xray.service" and st.get("boom") and st["boom"] in open(
                    box + "/etc/xray/conf/10-routing.json").read()
                u["active"] = "failed" if unit in st.get("broken", []) or boom else "active"
                if unit == "xray.service":
                    st["loaded"] = u["active"] == "active"
            if verb == "stop" or (verb == "disable" and "--now" in args):
                u["active"] = "inactive"
                if unit == "xray-nftables.service" and not st.get("stuck"):
                    st["loaded"] = False
        save()
elif name == "nft":
    sys.exit(0 if st.get("loaded") else 1)
elif name == "ip":
    if st.get("loaded"):
        print("100: from all fwmark 0x1 lookup 100" if args[0] == "rule" else "local default dev lo")
elif name == "ss":
    if args[-1] == "sport = :12345":
        print("LISTEN 0 4096 *:12345 *:*")
elif name == "journalctl":
    unit = args[args.index("-u") + 1]
    for i, (pid, priority, message) in enumerate(st.get("journal", {}).get(unit, [])):
        print(json.dumps({"__REALTIME_TIMESTAMP": str((1798000000 + i) * 10**6), "_PID": pid,
                          "PRIORITY": str(priority), "MESSAGE": message}))
elif name == "xray":
    text = "".join(open(os.path.join(args[-1], f)).read() for f in os.listdir(args[-1])
                   if f.endswith(".json"))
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
        for name in ("systemctl", "nft", "ip", "ss", "journalctl", "xray"):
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

        def change(mode="", add=(), remove=()):
            return ask({"op": "apply", "mode": mode, "add": list(add), "remove": list(remove)})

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

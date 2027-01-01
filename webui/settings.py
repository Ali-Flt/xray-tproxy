"""The settings of the web page: where each is kept, how it is checked, and how
it is written into a copy of that place. helper.py tests the copy and swaps it in.

Every value goes into a file systemd, nft, a shell script or xray reads as
root or for root, so each one is matched in full before it is written.
"""
import configparser
import glob
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import uuid

sys.dont_write_bytecode = True
CHECKOUT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, CHECKOUT)
import sub2xray

# Only the selftest sets this. systemd starts the helper with a clean environment.
ROOT = os.environ.get("XRAY_UI_ROOT", "")
CONFDIR = ROOT + "/etc/xray/conf"
SUBS = ROOT + "/etc/xray/subscriptions.txt"
CAPTURE = ROOT + "/etc/xray/capture.nft"
NFTCONF = ROOT + "/etc/xray/nftables.conf"
UIJSON = ROOT + "/etc/xray/ui/ui.json"
WG_ENV = ROOT + "/etc/xray/wg-peer.env"
WG_STATE = ROOT + "/etc/xray/wg-peer"
UNITDIR = ROOT + "/etc/systemd/system"
# "zz-" sorts after a drop-in written by hand, so what the page saves takes effect.
DROP = "zz-xray-ui.conf"
REFRESH_DROP = UNITDIR + "/xray-refresh.service.d/" + DROP
TIMER_DROP = UNITDIR + "/xray-refresh.timer.d/" + DROP
XRAY_DROP = UNITDIR + "/xray.service.d/" + DROP
TELEGRAM = (ROOT + "/checkout" if ROOT else CHECKOUT) + "/telegram/config.ini"
ACCESS_DIR = "/var/log/xray"        # the one folder the connection log may go to
ACCESS_FILE = ACCESS_DIR + r"/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,60}"
WG_EXAMPLE = "vpn.example.com:51820"
FILES = (sub2xray.ROUTING, sub2xray.INBOUNDS)
STRATEGIES = ("leastPing", "leastLoad", "random", "roundRobin")
LEVELS = ("debug", "info", "warning", "error", "none")
SCHEMES = ("HTTPS only", "HTTPS and HTTP")      # by ui.json's "http"

# (key, group, label, unit, help, kept in). The page draws them from this.
FIELDS = (
    ("limit", "Subscriptions", "Proxies kept per subscription", "",
     "A random sample, new at each refresh. 0 keeps all.", "REFRESH_LIMIT, refresh drop-in"),
    ("size", "Subscriptions", "Proxies per file", "", "0 puts them all in one.", "REFRESH_SIZE, refresh drop-in"),
    ("curl", "Subscriptions", "Give up on a download after", "seconds", "",
     "REFRESH_CURL_TIMEOUT, refresh drop-in"),
    ("every", "Refresh", "Time between refreshes", "minutes",
     "Counted from the end of the last one.", "timer drop-in"),
    ("boot", "Refresh", "First refresh after a start", "minutes", "", "timer drop-in"),
    ("rand", "Refresh", "Random extra delay", "minutes", "", "timer drop-in"),
    ("quiet", "Refresh", "Publish after no failure for", "seconds", "", "REFRESH_QUIET, refresh drop-in"),
    ("check", "Refresh", "Look for failures every", "seconds", "", "REFRESH_EVERY, refresh drop-in"),
    ("max", "Refresh", "Give up after", "seconds", "Then the old published list stays.",
     "REFRESH_MAX, refresh drop-in"),
    ("hard", "Refresh", "Stop a stuck refresh after", "minutes", "Must be longer than Give up after.",
     "TimeoutStartSec, refresh drop-in"),
    ("amin", "Refresh", "Never leave fewer proxies than", "", "", "ALIVE_MIN, refresh drop-in"),
    ("since", "Refresh", "Count failures over the last", "minutes", "For the state shown on Proxies.",
     "ui.json"),
    ("strat", "Proxy choice", "Which proxy carries the traffic", "",
     "leastPing uses the fastest one. leastLoad spreads over the three steadiest.", "10-routing.json"),
    ("probe", "Proxy choice", "Test every proxy each", "", "Such as 30s, 3m or 1h.", "10-routing.json"),
    ("paddr", "Ports and capture", "SOCKS and HTTP proxy listens on", "",
     "Has no password. 0.0.0.0 is every network.", "00-inbounds.json"),
    ("pport", "Ports and capture", "SOCKS and HTTP proxy port", "", "", "00-inbounds.json"),
    ("vless", "Ports and capture", "VLESS listener", "", "Empty is off. Example: 192.168.1.1:8585",
     "00-inbounds.json"),
    ("vid", "Ports and capture", "VLESS user ID", "", "Made on first use.", "00-inbounds.json"),
    ("tport", "Ports and capture", "Capture port", "", "One field sets both places.",
     "00-inbounds.json, capture.nft"),
    ("keep", "Ports and capture", "Ports that never use the proxy", "",
     "This page's port and the proxy's ports always stay in.", "capture.nft"),
    ("resv", "Ports and capture", "Networks never captured", "", "", "capture.nft"),
    ("log", "Logging", "Log level", "", "With error or none, failing proxies cannot be found.",
     "00-inbounds.json"),
    ("acc", "Logging", "Connection log", "",
     "none, empty for the xray log, or a file in " + ACCESS_DIR + ". A file keeps growing: "
     "empty it with truncate -s 0, never delete it.", "00-inbounds.json"),
    ("rsec", "Services", "Restart xray after a crash in", "seconds", "", "xray drop-in"),
    ("burst", "Services", "Stop trying after", "starts", "", "xray drop-in"),
    ("within", "Services", "Counted within", "seconds", "", "xray drop-in"),
    ("nofile", "Services", "Open connections limit", "", "", "xray drop-in"),
    ("geo", "Services", "Folder of the geo lists", "", "It holds geoip.dat and geosite.dat.", "xray drop-in"),
    ("wge", "WireGuard", "Address your devices dial", "", "A name or address, then the port.", "wg-peer.env"),
    ("wgd", "WireGuard", "DNS server for devices", "", "", "wg-peer.env"),
    ("wgs", "WireGuard", "Address range", "", "The router is .1, devices start at .2.", "wg-peer.env"),
    ("wgp", "WireGuard", "Port", "", "", "wg-peer.env, 05-wireguard.json"),
    ("tid", "Telegram", "API ID", "", "", "telegram/config.ini"),
    ("thash", "Telegram", "API hash", "", "Hidden once saved.", "telegram/config.ini"),
    ("tbot", "Telegram", "Bot token", "", "Hidden once saved.", "telegram/config.ini"),
    ("tchat", "Telegram", "Chat ID", "", "", "telegram/config.ini"),
    ("tint", "Telegram", "Look for new proxies every", "seconds", "", "telegram/config.ini"),
    ("tcap", "Telegram", "Message header", "", "{n} new, {total} working, {when} and {stamp} the time.",
     "telegram/config.ini"),
    ("ui", "This page", "Port", "", "Kept out of the capture, on every network.", "ui.json"),
    ("http", "This page", "Open this page over", "",
     "HTTP is not encrypted. It needs a private address, such as 192.168.1.1.", "ui.json"),
    ("days", "This page", "Stay signed in for", "days", "For new sign-ins.", "ui.json"),
)
# The free lists' switch and limit are on the Proxies page, not with the fields.
LABELS = {**{f[0]: f[2] for f in FIELDS}, "fmax": "Keep at most"}
SECRETS = ("thash", "tbot")
TELEGRAM_KEYS = {"tid": ("telegram", "api_id"), "thash": ("telegram", "api_hash"),
                 "tbot": ("telegram", "bot_token"), "tchat": ("telegram", "chat_id"),
                 "tint": ("watch", "interval"), "tcap": ("watch", "caption")}
# What the page shows and does not change, with why.
FIXED = (
    ("Folders and files", "XRAY_CONFDIR, --outdir, REFRESH_SUBS, REFRESH_OUT, REFRESH_LOCK, WG_STATE, "
     "WG_CONF_NAME, XRAY_CONF, TGPUSH_CONFIG, path, state, session, chain.json, warp.json, /etc/xray/psiphon",
     "The page, the services and the container all find each other through them."),
    ("The account xray runs as", "XRAY_USER, User=, REFRESH_FETCH_USER",
     "The three must match, or xray captures its own traffic."),
    ("Service names", "ALIVE_UNIT, ALIVE_SCOPE, XRAY_UNIT, xray-psiphon", "The page controls exactly these services."),
    ("Container log size", "max-size, max-file", "Docker applies it only when the container is built again."),
)
ENV = {"limit": "REFRESH_LIMIT", "size": "REFRESH_SIZE", "curl": "REFRESH_CURL_TIMEOUT",
       "quiet": "REFRESH_QUIET", "check": "REFRESH_EVERY", "max": "REFRESH_MAX", "amin": "ALIVE_MIN",
       "free": "REFRESH_FREE", "fmax": "REFRESH_FREE_LIMIT"}
NUMBERS = {"limit": (0, 100000), "size": (0, 100000), "curl": (1, 3600), "quiet": (1, 86400),
           "check": (1, 3600), "max": (1, 86400), "amin": (0, 100000), "since": (1, 10080),
           "every": (1, 10080), "boot": (1, 10080), "rand": (0, 1440), "hard": (1, 2880),
           "rsec": (1, 3600), "burst": (1, 1000), "within": (1, 86400), "nofile": (1024, 1048576),
           "days": (1, 365), "tint": (1, 86400), "wgp": (1, 65535), "pport": (1, 65535),
           "tport": (1, 65535), "ui": (1, 65535), "fmax": (1, 100000)}


class Refusal(Exception):
    rolled_back = False


def run(*cmd, env=None, stdin=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", input=stdin,
                              env=env and {**os.environ, **env})
    except FileNotFoundError:       # docker and qrencode need not be installed
        return subprocess.CompletedProcess(cmd, 127, "", "")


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


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


# ---- reading ----------------------------------------------------------------

SPANS = {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600, "d": 86400, "w": 604800,
         "month": 2629800, "y": 31557600}


def seconds(span):
    """A time span as systemd writes one, such as "1min 30s"."""
    parts = re.findall(r"([\d.]+)(us|ms|min|month|s|h|d|w|y)", span or "")
    return int(sum(float(n) * SPANS[u] for n, u in parts))


def in_minutes(total):
    return str(total // 60) if total % 60 == 0 else "%ds" % total


def script_default(script, name):
    """The value a script uses when the variable is not set, from the script."""
    text = read_text(os.path.join(CHECKOUT, script)) or ""
    found = re.search(r'\$\{%s:-([^}"$]*)\}' % name, text)
    return found.group(1) if found else ""


def environment(unit_env):
    return dict(w.split("=", 1) for w in unit_env.split() if "=" in w)


def capture_values(text):
    """The define lines of capture.nft, the sets as lists."""
    found = {}
    for name, value in re.findall(r"^define (\w+) = (\{[^}]*\}|[^\s#]+)", text or "", re.M):
        found[name] = [v for v in re.split(r"[\s,]+", value.strip("{}")) if v] \
            if value.startswith("{") else value.strip('"')
    return found


def inbound(conf, tag):
    return next((i for i in conf.get("inbounds", []) if i.get("tag") == tag), None)


def balancer(conf):
    return next(b for b in conf["routing"]["balancers"] if b.get("tag") == "lb")


def wg_env():
    """wg-peer.env's values over wg-peer.sh's own defaults."""
    values = {name: script_default("wg-peer.sh", name)
              for name in ("WG_ENDPOINT", "WG_DNS", "WG_SUBNET", "WG_PORT")}
    for line in (read_text(WG_ENV) or "").splitlines():
        name, eq, value = line.partition("=")
        if eq and name in values:
            values[name] = value
    return values


def wg_inbound(confdir):
    conf = read_json(confdir + "/" + sub2xray.WIREGUARD, {})
    return next((i for i in conf.get("inbounds", []) if i.get("protocol") == "wireguard"), None)


def telegram_parser(text):
    parser = configparser.ConfigParser()
    parser.read_string(text)
    return parser


def subscriptions(text):
    """[(line number, name, url, on)] of subscriptions.txt, but for the free lists."""
    return [line[:4] for line in sub2xray.list_lines(text) if not line[4]]


def free_catalogue():
    """{name: [url, ...]} of the free lists that come with the checkout."""
    text = read_text(os.path.join(CHECKOUT, "subscriptions.txt.example"))
    return sub2xray.free_lists(sub2xray.list_lines(text))[0]


def free_overview():
    """The free lists as the Proxies page shows them, without what a refresh found."""
    env = environment(show("xray-refresh.service", "Environment")["Environment"])
    lines = sub2xray.list_lines(read_text(SUBS))
    own, clash = sub2xray.free_lists(lines)
    on = {name for _, name, _, used, free in lines if free and used}
    taken = {name for _, name, _, _, free in lines if not free}
    lists = [{"name": name, "url": urls[0], "on": name in on and name not in taken,
              "taken": name in taken}
             for name, urls in {**free_catalogue(), **own}.items()]
    return {"on": env.get("REFRESH_FREE", script_default("refresh.sh", "REFRESH_FREE")) == "on",
            "max": env.get("REFRESH_FREE_LIMIT", script_default("refresh.sh", "REFRESH_FREE_LIMIT")),
            "lists": lists}


def current():
    """{key: text} for every field; a key whose place cannot be read is absent."""
    values = {}
    refresh = show("xray-refresh.service", "Environment", "TimeoutStartUSec")
    env = environment(refresh["Environment"])
    for key, name in ENV.items():
        script = "alive.sh" if name == "ALIVE_MIN" else "refresh.sh"
        values[key] = env.get(name, script_default(script, name))
    values["hard"] = in_minutes(seconds(refresh["TimeoutStartUSec"]))
    timer = show("xray-refresh.timer", "TimersMonotonic", "RandomizedDelayUSec")
    for key, prop in (("every", "OnUnitInactiveUSec"), ("boot", "OnBootUSec")):
        found = re.search(prop + r"=(.+?) ;", timer["TimersMonotonic"])
        if found:
            values[key] = in_minutes(seconds(found.group(1)))
    values["rand"] = in_minutes(seconds(timer["RandomizedDelayUSec"]))
    xray = show("xray.service", "Environment", "RestartUSec", "StartLimitBurst",
                "StartLimitIntervalUSec", "LimitNOFILE")
    values.update(rsec=str(seconds(xray["RestartUSec"])), burst=xray["StartLimitBurst"],
                  within=str(seconds(xray["StartLimitIntervalUSec"])), nofile=xray["LimitNOFILE"],
                  geo=environment(xray["Environment"]).get("XRAY_LOCATION_ASSET", ""))
    ui = read_json(UIJSON, {})
    values.update(since=str(ui.get("since", 60)), ui=str(ui.get("port", 2081)), days=str(ui.get("days", 30)),
                  http=SCHEMES[ui.get("http") is True])
    try:
        conf = read_json(CONFDIR + "/" + sub2xray.ROUTING, {})
        values["strat"] = balancer(conf)["strategy"]["type"]
        values["probe"] = conf["burstObservatory"]["pingConfig"]["interval"]
    except (KeyError, TypeError, AttributeError, StopIteration):
        pass
    try:
        conf = read_json(CONFDIR + "/" + sub2xray.INBOUNDS, None)
        door, proxy, vless = (inbound(conf, t) for t in ("all-in", "local_proxy", "inbound-external"))
        values.update(log=conf["log"].get("loglevel", "warning"), acc=conf["log"].get("access", ""))
        if proxy:
            values.update(paddr=proxy.get("listen", "0.0.0.0"), pport=str(proxy["port"]))
        if door:
            values["tport"] = str(door["port"])
        values["vless"] = "%s:%s" % (vless.get("listen", "0.0.0.0"), vless["port"]) if vless else ""
        values["vid"] = vless["settings"]["clients"][0]["id"] if vless else ui.get("vless_id", "")
    except (KeyError, TypeError, AttributeError, IndexError):
        pass
    capture = capture_values(read_text(CAPTURE))
    if "KEEP_DIRECT_PORTS" in capture:
        values["keep"] = ", ".join(capture["KEEP_DIRECT_PORTS"])
    if "RESERVED_IP" in capture:
        values["resv"] = ", ".join(capture["RESERVED_IP"])
    wg = wg_env()
    listener = wg_inbound(CONFDIR)
    values.update(wge=wg["WG_ENDPOINT"], wgd=wg["WG_DNS"], wgs=wg["WG_SUBNET"],
                  wgp=str(listener["port"]) if listener else wg["WG_PORT"])
    text = read_text(TELEGRAM)
    if text is not None:
        try:
            parser = telegram_parser(text)
            for key, (section, name) in TELEGRAM_KEYS.items():
                values[key] = parser.get(section, name, fallback="").strip()
        except configparser.Error:
            pass
    return values


def file_text(name):
    text = read_text(CONFDIR + "/" + name)
    return None if text is None else {"name": name, "text": text,
                                      "base": hashlib.sha256(text.encode()).hexdigest()}


def devices():
    """[{"name", "ip"}] of the WireGuard peers. A peer in the config that has no
    keys in the state folder has no name, and the page cannot remove it."""
    listener = wg_inbound(CONFDIR)
    ips = [ip.split("/")[0] for p in (listener or {}).get("settings", {}).get("peers", [])
           for ip in p.get("allowedIPs", [])[:1]]
    named = {}
    for path in glob.glob(WG_STATE + "/peers/*.conf"):
        found = re.search(r"^Address *= *([\d.]+)/32", read_text(path) or "", re.M)
        if found:
            named[found.group(1)] = os.path.basename(path)[:-len(".conf")]
    return [{"name": named.get(ip, ""), "ip": ip} for ip in ips]


def overview():
    """All the Settings page shows."""
    values = current()
    telegram = read_text(TELEGRAM) is not None
    fields = []
    for key, group, label, unit, more, kept in FIELDS:
        if group == "Telegram" and not telegram:
            continue
        field = {"key": key, "group": group, "label": label, "unit": unit, "help": more,
                 "kept": kept, "value": values.get(key)}
        if key in NUMBERS:
            field["number"] = True
        if key == "strat":
            field["options"] = STRATEGIES
        if key == "log":
            field["options"] = LEVELS
        if key == "http":
            field["options"] = SCHEMES
        if key in SECRETS:
            field.update(secret=True, value="", saved=bool(values.get(key)))
        fields.append(field)
    tools = [t for t in ("wg", "jq", "qrencode") if not shutil.which(t)]
    return {"fields": fields, "telegram": telegram,
            "subs": [{"name": n, "url": u, "on": on} for _, n, u, on in subscriptions(read_text(SUBS))],
            "devices": devices(), "missing": tools,
            "files": [f for f in map(file_text, FILES) if f],
            "fixed": [{"what": w, "names": n, "why": y} for w, n, y in FIXED],
            "ownCert": read_json(UIJSON, {}).get("cert", "").endswith("/own.crt")}


# ---- checking ---------------------------------------------------------------

def refuse(key, why):
    raise Refusal("%s: %s" % (LABELS[key], why))


def number(key, value):
    low, high = NUMBERS[key]
    if key in ("every", "boot", "rand", "hard") and re.fullmatch(r"\d{1,9}s", value):
        total = int(value[:-1])
        if low <= total / 60 <= high:
            return total
    elif re.fullmatch(r"\d{1,9}", value) and low <= int(value) <= high:
        return int(value) * (60 if key in ("every", "boot", "rand", "hard") else 1)
    refuse(key, "write a number from %d to %d." % (low, high))


def port_list(key, value):
    items = [v for v in re.split(r"[\s,]+", value) if v]
    for item in items:
        ends = item.split("-")
        if not (re.fullmatch(r"\d{1,5}(-\d{1,5})?", item) and all(0 < int(e) < 65536 for e in ends)
                and int(ends[0]) <= int(ends[-1])):
            refuse(key, "%s is not a port." % item[:40])
    return items


def address(key, text):
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        refuse(key, "%s is not an IP address." % text[:60])


def checked(key, value):
    """The value as it will be written, or a Refusal."""
    if key in NUMBERS:
        return number(key, value)
    if key == "free" and value in ("on", "off"):
        return value
    if key == "strat" and value in STRATEGIES or key == "log" and value in LEVELS \
            or key == "http" and value in SCHEMES:
        return value
    if key == "probe":
        if re.fullmatch(r"[1-9]\d{0,5}(s|m|h)", value):
            return value
        refuse(key, "write a time such as 30s, 3m or 1h.")
    if key == "paddr":
        return address(key, value)
    if key == "vless":
        if not value:
            return value
        host, _, port = value.rpartition(":")
        if not (re.fullmatch(r"\d{1,5}", port) and 0 < int(port) < 65536 and host):
            refuse(key, "write an address and a port, such as 192.168.1.1:8585.")
        return "%s:%d" % (address(key, host), int(port))
    if key == "vid":
        try:
            if len(value) == 36:
                return str(uuid.UUID(value))
        except ValueError:
            pass
        refuse(key, "write a UUID, such as 11111111-1111-4111-8111-111111111111.")
    if key == "keep":
        return port_list(key, value)
    if key == "resv":
        nets = []
        for item in filter(None, re.split(r"[\s,]+", value)):
            try:
                if "/" not in item:
                    raise ValueError
                nets.append(str(ipaddress.IPv4Network(item)))
            except ValueError:
                refuse(key, "%s is not a network, such as 10.0.0.0/8." % item[:40])
        if not nets:
            refuse(key, "keep at least one network.")
        return nets
    if key == "acc":
        if value in ("none", "") or re.fullmatch(ACCESS_FILE, value):
            return value
        refuse(key, "write none, leave it empty, or name a file in %s." % ACCESS_DIR)
    if key == "geo":
        if re.fullmatch(r"(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+", value) and all(
                os.path.isfile(ROOT + value + "/" + f) for f in ("geoip.dat", "geosite.dat")):
            return value
        refuse(key, "that folder does not hold geoip.dat and geosite.dat.")
    if key == "wge":
        found = re.fullmatch(r"([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]+\]):(\d{1,5})", value)
        if found and 0 < int(found.group(2)) < 65536:
            return value
        refuse(key, "write a name or address and a port, such as vpn.example.com:51820.")
    if key == "wgd":
        return ", ".join(address(key, v.strip()) for v in value.split(","))
    if key == "wgs":
        if re.fullmatch(r"((25[0-5]|2[0-4]\d|1?\d?\d)\.){2}(25[0-5]|2[0-4]\d|1?\d?\d)", value):
            return value
        refuse(key, "write the first three numbers, such as 10.100.0.")
    patterns = {"tid": (r"[1-9]\d{0,19}", "write the number from my.telegram.org."),
                "thash": (r"[0-9A-Fa-f]{8,64}", "write the hash from my.telegram.org."),
                "tbot": (r"\d{3,20}:[A-Za-z0-9_-]{10,100}", "write the token from @BotFather."),
                "tchat": (r"-?[1-9]\d{0,19}", "write the chat's number, such as -1001234567890.")}
    if key in patterns:
        if re.fullmatch(patterns[key][0], value):
            return value
        refuse(key, patterns[key][1])
    if key == "tcap":
        try:
            if value.strip() == value and value and value.isprintable() and len(value) <= 500:
                value.format(n=1, total=1, when="now", stamp="now")
                return value
        except (ValueError, KeyError, IndexError, AttributeError):
            pass
        refuse(key, "write one line; only {n}, {total}, {when} and {stamp} may stand in braces.")
    raise Refusal("Unknown request.")


# ---- writing into the copy --------------------------------------------------

def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def set_subscriptions(path, upsert, remove):
    lines = (read_text(path) or "").splitlines()
    for item in upsert:
        name, url = item["name"], item["url"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,24}", name) or name == "manual":
            raise Refusal("A subscription's name is up to 24 letters, digits, - and _, and not \"manual\".")
        if not (re.fullmatch(r"https?://[!-~]{1,2000}", url)):
            raise Refusal("%s: write an address that starts with http:// or https://." % name)
        if any(line[1] == name and line[4] for line in sub2xray.list_lines("\n".join(lines))):
            raise Refusal("%s is the name of a free list." % name)
        found = [i for i, n, _, _ in subscriptions("\n".join(lines)) if n == name]
        line = "%s%s %s" % ("" if item["on"] else "#off ", name, url)
        if found:
            lines[found[0]] = line
        else:
            lines.append(line)
    gone = {i for i, n, _, _ in subscriptions("\n".join(lines)) if n in remove}
    put(path, "".join(line + "\n" for i, line in enumerate(lines) if i not in gone))


def set_free_lists(path, switch):
    """switch: {name: on}. A list that is not in the file yet is added from the
    catalogue."""
    lines = (read_text(path) or "").splitlines()
    for name, on in switch.items():
        found = [line for line in sub2xray.list_lines("\n".join(lines)) if line[1] == name]
        if any(not line[4] for line in found):
            raise Refusal("%s is already one of your subscriptions." % name)
        urls = [line[2] for line in found] or free_catalogue().get(name)
        if not urls:
            raise Refusal("Unknown request.")
        new = ["%s%s %s free" % ("" if on else "#off ", name, url) for url in urls]
        for line, text in zip(found, new):
            lines[line[0]] = text
        lines += new[len(found):]
    put(path, "".join(line + "\n" for line in lines))


def define(text, name, value):
    changed, count = re.subn(r"^(define %s = )(\{[^}]*\}|[^\s#]+)" % name,
                             lambda m: m.group(1) + value, text, flags=re.M)
    if count != 1:
        raise Refusal("capture.nft has no line \"define %s\", so nothing was changed." % name)
    return changed


def set_capture(path, new, ports):
    """ports: what has to stay out of the capture whatever the list says."""
    text = read_text(path)
    if text is None:
        if {"tport", "keep", "resv"} & set(new):
            raise Refusal("There is no capture.nft. Run sudo ./install.sh --force-units on the router.")
        return
    values = capture_values(text)
    if "tport" in new:
        text = define(text, "TPROXY_PORT", str(new["tport"]))
    kept = new.get("keep", values.get("KEEP_DIRECT_PORTS"))
    if kept is not None:
        covered = lambda port: any(int(e.split("-")[0]) <= port <= int(e.split("-")[-1]) for e in kept)
        missing = [str(p) for p in dict.fromkeys(ports) if not covered(p)]
        if "keep" in new or missing:
            text = define(text, "KEEP_DIRECT_PORTS", "{ %s }" % ", ".join(kept + missing))
    if "resv" in new:
        text = define(text, "RESERVED_IP", "{\n    %s\n}" % ",\n    ".join(new["resv"]))
    put(path, text)


def check_capture(box, path):
    """nft -c on the new values, without loading anything."""
    conf = read_text(NFTCONF)
    real = CAPTURE[len(ROOT):]
    if conf is None or 'include "%s"' % real not in conf:
        raise Refusal("nftables.conf is from an older install. Run sudo ./install.sh --force-units on the router.")
    put(box + "/check.nft", conf.replace('include "%s"' % real, 'include "%s"' % path))
    if run("nft", "-c", "-f", box + "/check.nft").returncode:
        raise Refusal("nft refuses these capture values, so nothing was changed.")


def ports_of(confdir):
    """The listeners of 00-inbounds.json that must not be captured."""
    conf = read_json(confdir + "/" + sub2xray.INBOUNDS, {})
    return [i["port"] for i in (inbound(conf, t) for t in ("local_proxy", "inbound-external")) if i]


def set_inbounds(confdir, new, ui):
    """ui: the page's settings, which keep the VLESS user ID while it is off."""
    keys = {"paddr", "pport", "vless", "vid", "tport", "log", "acc"} & set(new)
    if not keys:
        return
    path = confdir + "/" + sub2xray.INBOUNDS
    conf = read_json(path, None)
    try:
        if "log" in new:
            conf["log"]["loglevel"] = new["log"]
        if "acc" in new:
            conf["log"]["access"] = new["acc"]
        if "tport" in new:
            inbound(conf, "all-in")["port"] = new["tport"]
        if "paddr" in new:
            inbound(conf, "local_proxy")["listen"] = new["paddr"]
        if "pport" in new:
            inbound(conf, "local_proxy")["port"] = new["pport"]
        listener = inbound(conf, "inbound-external")
        uid = new.get("vid") or (listener["settings"]["clients"][0]["id"] if listener else ui.get("vless_id"))
        if "vless" in new or "vid" in new:
            where = new["vless"] if "vless" in new else \
                ("%s:%s" % (listener.get("listen", "0.0.0.0"), listener["port"]) if listener else "")
            uid = uid or str(uuid.uuid4())
            ui["vless_id"] = uid
            conf["inbounds"] = [i for i in conf["inbounds"] if i is not listener]
            if where:
                host, _, port = where.rpartition(":")
                made = sub2xray.inbounds_conf(12345, "", 0, where, uid, "", "")["inbounds"][-1]
                if listener:        # what was edited by hand stays
                    made = {**listener, "listen": host, "port": int(port)}
                    made["settings"]["clients"][0]["id"] = uid
                else:
                    made.update(listen=host, port=int(port))
                conf["inbounds"].append(made)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise Refusal("00-inbounds.json is not in the expected shape. sub2xray.py init writes it.")
    put(path, sub2xray.json_text(conf))


def log_targets(text):
    """{(field, path)} of log.access and log.error in a config file, read as
    xray reads it: keys in any case, and a repeated one adds to the earlier."""
    try:
        top = json.loads(text or "", object_pairs_hook=tuple)
    except ValueError:
        return set()
    pairs = lambda value: value if isinstance(value, tuple) else ()
    return {(field.casefold(), path) for key, log in pairs(top) if key.casefold() == "log"
            for field, path in pairs(log)
            if field.casefold() in ("access", "error") and isinstance(path, str)}


def check_log_targets(name, text, live):
    """xray -test runs as root and opens these files for writing."""
    for field, path in log_targets(text) - log_targets(live):
        if path in ("", "none") or field == "access" and re.fullmatch(ACCESS_FILE, path):
            continue
        raise Refusal("%s: log.access may only be empty, none or a file in %s, and log.error empty or none."
                      % (name, ACCESS_DIR))


def make_log(confdir):
    """The connection log's file, before xray -test: the test opens it, and one
    it made as root could not be written by the service."""
    for file in glob.glob(confdir + "/*.json"):
        for field, path in log_targets(read_text(file)):
            if not (field == "access" and re.fullmatch(ACCESS_FILE, path)):
                continue
            os.makedirs(ROOT + ACCESS_DIR, exist_ok=True)   # root's, so xray cannot plant links in it
            fd = os.open(ROOT + path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
            try:
                if not ROOT:
                    os.fchown(fd, pwd.getpwnam("xray").pw_uid, -1)
            finally:
                os.close(fd)


def set_choice(confdir, new):
    if not {"strat", "probe"} & set(new):
        return
    path = confdir + "/" + sub2xray.ROUTING
    conf = read_json(path, None)
    try:
        if "strat" in new:
            lb, ping = balancer(conf), conf["burstObservatory"]["pingConfig"]
            usual = 5 if lb["strategy"]["type"] == "leastLoad" else 3
            lb["strategy"] = sub2xray.strategy_conf(new["strat"])
            if ping.get("sampling") == usual:       # not set by hand
                ping["sampling"] = 5 if new["strat"] == "leastLoad" else 3
        if "probe" in new:
            conf["burstObservatory"]["pingConfig"]["interval"] = new["probe"]
    except (KeyError, TypeError, AttributeError, StopIteration):
        raise Refusal("10-routing.json is not in the expected shape. sub2xray.py init writes it.")
    put(path, sub2xray.json_text(conf))


def drop_in(path):
    """{(section, name): value} of a drop-in this file wrote."""
    found, section = {}, ""
    for line in (read_text(path) or "").splitlines():
        if line.startswith("["):
            section = line
        elif line.startswith("Environment="):
            name, _, value = line[len("Environment="):].partition("=")
            found[section, "Environment=" + name] = value
        elif "=" in line and line.split("=", 1)[1]:
            found[section, line.split("=", 1)[0]] = line.split("=", 1)[1]
    return found


def write_drop(path, values, reset=()):
    lines = ["# Written by the web page. Delete this file to go back to the unit's values."]
    for section in dict.fromkeys(s for s, _ in values):
        lines.append(section)
        lines += [name + "=" for s, name in reset if s == section]
        lines += ["%s=%s" % (name, value) for (s, name), value in values.items() if s == section]
    put(path, "\n".join(lines) + "\n")


def set_units(paths, new, now):
    """The three drop-ins. paths: their copies; now: the values in effect."""
    refresh = drop_in(paths[REFRESH_DROP])
    before = dict(refresh)
    for key, name in ENV.items():
        if key in new:
            refresh["[Service]", "Environment=" + name] = str(new[key])
    if "hard" in new:
        refresh["[Service]", "TimeoutStartSec"] = "%ds" % new["hard"]
    if "geo" in new:        # a refresh tests the configuration too
        refresh["[Service]", "Environment=XRAY_LOCATION_ASSET"] = new["geo"]
    if refresh != before:
        write_drop(paths[REFRESH_DROP], refresh)
    if {"every", "boot", "rand"} & set(new):
        timer = {}
        for key, name in (("boot", "OnBootSec"), ("every", "OnUnitInactiveSec"), ("rand", "RandomizedDelaySec")):
            value = new[key] if key in new else number(key, now.get(key) or "0")
            timer["[Timer]", name] = "%ds" % value
        # monotonic triggers add up across drop-ins, so the old ones are cleared first
        write_drop(paths[TIMER_DROP], timer,
                   reset=(("[Timer]", "OnBootSec"), ("[Timer]", "OnUnitInactiveSec")))
    xray = drop_in(paths[XRAY_DROP])
    before = dict(xray)
    for key, where, form in (("within", ("[Unit]", "StartLimitIntervalSec"), "%ds"),
                             ("burst", ("[Unit]", "StartLimitBurst"), "%d"),
                             ("rsec", ("[Service]", "RestartSec"), "%ds"),
                             ("nofile", ("[Service]", "LimitNOFILE"), "%d"),
                             ("geo", ("[Service]", "Environment=XRAY_LOCATION_ASSET"), "%s")):
        if key in new:
            xray[where] = form % new[key]
    if xray != before:
        write_drop(paths[XRAY_DROP], xray)


def set_telegram(path, new):
    keys = set(TELEGRAM_KEYS) & set(new)
    if not keys:
        return
    text = read_text(path)
    if text is None:
        raise Refusal("There is no telegram/config.ini.")
    lines = text.splitlines()
    for key in keys:
        section, name = TELEGRAM_KEYS[key]
        value = str(new[key]).replace("%", "%%")
        here, at = "", None
        for i, line in enumerate(lines):
            if re.match(r"\[.*\]", line):
                here = line.strip()[1:-1]
            elif here == section and re.match(r"%s\s*[=:]" % name, line, re.I):
                at = i
                break
        if at is None:
            if "[%s]" % section not in (l.strip() for l in lines):
                lines.append("[%s]" % section)
                lines.append("%s = %s" % (name, value))
            else:
                lines.insert(next(i for i, l in enumerate(lines) if l.strip() == "[%s]" % section) + 1,
                             "%s = %s" % (name, value))
        else:
            end = at + 1        # an indented line runs the old value on
            while end < len(lines) and lines[end][:1].isspace() and lines[end].strip():
                end += 1
            lines[at:end] = ["%s = %s" % (name, value)]
    text = "\n".join(lines) + "\n"
    try:
        parser = telegram_parser(text)
        parser.get("watch", "caption", fallback="")
    except configparser.Error:
        raise Refusal("telegram/config.ini could not be read, so nothing was changed.")
    for key in ("tid", "thash", "tbot", "tchat"):
        section, name = TELEGRAM_KEYS[key]
        if not parser.get(section, name, fallback="").strip():
            refuse(key, "fill in all of the API ID, API hash, bot token and chat ID.")
    put(path, text)


def set_wg_env(path, confdir, new, state):
    """wg-peer.env, the listening port, and the client files that name what changed."""
    keys = {"wge": "WG_ENDPOINT", "wgd": "WG_DNS", "wgs": "WG_SUBNET", "wgp": "WG_PORT"}
    if not set(keys) & set(new):
        return
    values = wg_env()
    listener = wg_inbound(confdir)
    if listener:
        values["WG_PORT"] = str(listener["port"])
    values.update({keys[k]: str(new[k]) for k in keys if k in new})
    put(path, "# Read by wg-peer.sh; written by the web page.\n" +
        "".join("%s=%s\n" % (k, v) for k, v in values.items()))
    if "wgp" in new and listener:
        file = confdir + "/" + sub2xray.WIREGUARD
        conf = read_json(file, None)
        for i in conf["inbounds"]:
            if i.get("protocol") == "wireguard":
                i["port"] = new["wgp"]
        put(file, sub2xray.json_text(conf))
    if {"wge", "wgd"} & set(new) and listener and glob.glob(state + "/peers/*.key"):
        wg_peer(confdir, state, values, "regen")


def wg_peer(confdir, state, values, *args):
    """Run wg-peer.sh on copies. It restarts no service: the unit named is none."""
    done = run(os.path.join(CHECKOUT, "wg-peer.sh"), *args, env={
        **values, "XRAY_CONFDIR": confdir, "XRAY_CONF": confdir + "/" + sub2xray.WIREGUARD,
        "WG_STATE": state, "WG_NOQR": "1", "WG_ENV": "/dev/null", "XRAY_UNIT": "xray-ui-none"})
    if done.returncode:
        raise Refusal("wg-peer.sh could not do that, so nothing was changed. "
                      "It needs wg, jq and qrencode, and 10-routing.json.")


def qr(name):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,24}", name):
        raise Refusal("Unknown request.")
    conf = read_text(WG_STATE + "/peers/%s.conf" % name)
    if conf is None:
        raise Refusal("There is no device named %s." % name)
    done = run("qrencode", "-t", "svg", "-o", "-", stdin=conf)
    if done.returncode:
        raise Refusal("qrencode failed. Install it on the router.")
    return {"name": name, "svg": done.stdout}

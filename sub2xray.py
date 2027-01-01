#!/usr/bin/env python3
"""sub2xray: build an Xray confdir from subscriptions.

    python3 sub2xray.py init                          # once: inbounds + routing
    python3 sub2xray.py pool --name de --size 20 sub.txt
    curl -s "$SUBURL" | python3 sub2xray.py pool --name nl --size 20
    xray run -confdir conf
    python3 sub2xray.py export > working.txt   # the pool, back as URIs

`init`, `pool` and `export` are apart because they have different lifecycles.
`init` writes the config you then hand-edit and rarely touch; `pool` rewrites
node files every refresh, and in 10-routing.json only the dns-nodes names, which
`names` also brings up to date. Conflating them is how a subscription refresh silently reverts your routing.
`pool` leaves out the proxies the web page turned off, which wait in
disabled.json beside the confdir.
`free` writes the pools of the free lists for refresh.sh, and keeps free.json
beside the confdir.
`export` is the way back out: it rebuilds each URI from the outbound, so after
`alive.sh --prune` it prints what survived, but for what free.json holds back
as Mahsa's.

This owns the secret-free half of the confdir. The wireguard inbound
(05-wireguard.json) belongs to wg-peer.sh, because only it can generate the
server key - Xray rejects an empty one, so there is no useful stub to write.

Input may be a base64 subscription blob or a plain list of vless://, vmess://,
trojan://, ss://, hysteria2:// or socks:// URIs. Anything else is counted and
named on stderr, never dropped quietly - a subscription that silently halves is
indistinguishable from one full of dead nodes.
"""
import argparse
import base64
import contextlib
import hashlib
import io
import glob
import ipaddress
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlparse, urlsplit, parse_qs, unquote, urlencode, quote

# The seed for domains.txt, used only when that file does not exist yet.
# The live list is the FILE, not this: edit $XRAY_CONFDIR/domains.txt and
# re-run `init --force`. Which destinations selective mode proxies, and
# which names resolve at the exit node, both come from it, so the two
# cannot disagree about what is proxied.
DOMAINS_HEADER = """\
# One matcher per line. Blank lines and # comments are ignored.
#
#   domain:example.com    the domain and its subdomains
#   full:example.com      that name exactly
#   geosite:netflix       a named set from the geosite data
#   keyword:exampl        substring match
#   regexp:^ex.*[.]com$   a regular expression
#
# In selective mode these are the destinations that exit through the pool, and
# the names that are resolved at the exit node rather than here. Edit, then
# apply with:  sub2xray.py init --force
#
# The list below is a starting point. Add what you need; a geosite set is
# usually a better answer than a page of hostnames, because it is maintained
# upstream and follows the service when it moves.
#
# WARNING: an unknown geosite: name is a HARD startup failure, not a warning
# like a mistyped prefix is. xray refuses to load the whole config and the
# service will not come up. Check a new one with:
#   xray -test -confdir <confdir>
#
"""

DEFAULT_DOMAINS = [
    # A starting point, not a curated list. Nine geosite sets rather than a
    # hundred hand-listed hostnames: each one is maintained upstream in the
    # geosite data and covers the domains that service actually uses today,
    # including the ones it moves to next month.
    "geosite:google",        # accounts, gstatic, googleapis, ggpht, gemini
    "geosite:youtube",       # and ytimg
    "geosite:telegram",
    "geosite:meta",          # instagram, facebook, whatsapp
    "geosite:openai",
    "geosite:netflix",
    "geosite:spotify",
    "geosite:reddit",
    "geosite:discord",
]

FWMARK = 2
SOCKOPT = {"mark": FWMARK}


TAG_PREFIX = "prox"      # the selector in ROUTING; kept in step below
# How many skipped nodes get NAMED per scheme; the rest are only counted.
# See build() for why this is not "all of them".
SKIP_NAMES = 5

# One confdir, shared with wg-peer.sh via the same env var and the same default.
# If these two ever disagree you get a config that looks fine and routes nothing,
# so wg-peer refuses to seed unless it finds ROUTING beside it.
CONFDIR = os.environ.get("XRAY_CONFDIR", "conf")   # ./conf, relative to cwd
# Retirement lived here: a .retired deny-list of identities, retagged dead-* so
# subjectSelector stopped matching them. Removed 2026-08-09. It was only needed
# because the live config was generated straight from the subscription with no
# quality gate - absence from a list was how a dead node was kept out. The
# health check is that gate now, so a deny-list has no job beside it. See
# alive.sh, which archives what it deletes.
INBOUNDS = "00-inbounds.json"    # sub2xray init
WIREGUARD = "05-wireguard.json"  # wg-peer - it holds the server key
ROUTING = "10-routing.json"      # sub2xray init
# An INPUT, not a generated file. `--force` regenerates the two above FROM
# this one and never rewrites it - otherwise the edit-then-apply flow would
# reset the very list it is applying. Not .json, because -confdir would then
# try to parse it as config.
DOMAINS = "domains.txt"          # yours to edit; seeded if missing
MANUAL = "60-manual.json"        # your own proxies; never pruned or published
MANUAL_PREFIX = TAG_PREFIX + "-manual-"
DISABLED = "disabled.json"       # proxies turned off, beside the confdir
CHAIN = "chain.json"             # what is done to every proxy's connection, beside it too
CHAIN_CONF = "20-chain.json"     # the outbounds of what stands before or after the proxies
WARP = "warp.json"               # the router's WARP identity, beside the confdir: it holds a key
FREE = "free.json"               # what the last refresh made of the free lists, beside it too
# The DNS server that looks the proxies' own names up directly when everything
# goes through the proxies; without it those lookups wait for a proxy.
NODES = "dns-nodes"


# What xray reads as a matcher rather than as a literal substring. An unknown
# prefix is NOT an error to xray: "geosit:x" is matched as the plain string
# "geosit:x", which nothing is ever equal to. A typo is therefore a rule that
# silently never fires, which is worth a word on stderr.
DOMAIN_PREFIXES = ("domain:", "geosite:", "full:", "regexp:", "keyword:", "ext:")


def ensure_domains(path):
    """Seed domains.txt if missing, then read it back. Never overwrites."""
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(DOMAINS_HEADER)
            f.write("".join(d + "\n" for d in DEFAULT_DOMAINS))
        print(f"wrote {path} (seeded - edit it, then: init --force)", file=sys.stderr)
    return read_domains(path)


def read_domains(path):
    """One matcher per line, order preserved, comments and duplicates dropped.

    `#` starts a comment only at the start of a line or after whitespace, so a
    regexp: entry that contains one survives.

    Deduping here rather than at the point of definition is what makes pasting
    safe: a list assembled by hand over time repeats itself, and whatever goes
    in, xray is handed each matcher once.
    """
    out, seen = [], set()
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = matcher(line)
            if not line:
                continue
            if ":" in line and not line.startswith(DOMAIN_PREFIXES):
                print(f"{path}:{n}: {line.split(':')[0]!r} is not a matcher xray "
                      f"knows, so this line will match nothing", file=sys.stderr)
            if line not in seen:
                seen.add(line)
                out.append(line)
    return out


def matcher(line):
    """A domains.txt line without its comment."""
    return re.sub(r"(^|\s)#.*", "", line).strip()


def b64d(s):
    """Decode base64, tolerating percent-encoding, missing padding and urlsafe alphabet."""
    s = unquote(s).strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


class Refusal(ValueError):
    """Why a link is skipped, in words that are safe to log.

    Any other exception may quote the link, credentials included.
    """


def url_path(path):
    """A path xray can build a request URL from, or a refusal.

    A path that cannot go in a URL is a node that can never connect, so it is
    refused here and named rather than emitted and left to fail quietly later.

    Go's url.Parse rejects exactly two things, so those are what this checks:
    ASCII control bytes, and a % that is not followed by two hex digits.

    A missing leading slash is NOT one of them - `path=xyz` and `path=?ed=2048`
    are ordinary in these subscriptions (a leading / is easy to lose when a
    panel builds the URI by hand), every client normalises them, and refusing
    them threw away 153 otherwise-valid nodes across the sources here. So it
    is repaired rather than refused.
    """
    if not path.startswith("/"):
        path = "/" + path
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in path):
        raise Refusal("path has a control character")
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        raise Refusal("path has an invalid percent-escape")
    return path


def url_host(host):
    """An XHTTP host xray can build a request from, or a refusal.

    `xray -test` passes any host, but a probe of the node can then end a running
    xray. 26.3.27 dies over each host that does not fit in a URL. Later
    releases, 26.12.22 included, can still die over a non-ASCII host that has
    no punycode form. Other non-ASCII names work, but are refused with them:
    written in punycode, they pass.

    A link without host and sni falls back to its server's address. An IPv6
    one needs brackets, so it gets them. Its zone names an interface of one
    machine, so it goes.
    """
    literal = re.fullmatch(r"\[(.*)\](:[0-9]*)?", host)
    address, port = literal.groups("") if literal else (host, "")
    try:
        return f"[{ipaddress.IPv6Address(address.partition('%')[0])}]{port}"
    except ValueError:
        pass
    if re.fullmatch(r"[^\x00-\x20#/:?@\[\\^`{|}\x7f-\U0010ffff]+(:[0-9]*)?", host):
        return host
    raise Refusal("the XHTTP host is not an ASCII host name")


def security_type(value, proto):
    """The transport security xray will accept, or a refusal.

    ⚠ A bad value here costs more than the node. An unknown security makes
    xray refuse THE WHOLE CONFDIR - `Unknown security "false"` - so one
    subscription line spelling security=false takes down every pool file at
    once, and the refresh cycle with it, and leaves the running service on
    whatever it loaded last. A named skip is the cheap outcome, so anything
    not on this list is refused here rather than passed through and trusted.
    """
    v = (value or "").strip().lower()
    if v in ("", "none", "false", "0"):
        return "none"
    if v == "xtls":            # legacy XTLS, removed in Xray 5.x
        return "tls"
    if v in ("tls", "reality"):
        return v
    raise Refusal(f"{proto} unknown security: {value!r}")


def transport_type(value, security, proto):
    """The transport xray will accept, or a refusal - it too is fatal to the
    whole confdir when wrong.
    """
    net = str(value).lower()
    # xray removed the HTTP transport in favour of XHTTP; splithttp is XHTTP's
    # old name.
    if net in ("http", "h2", "splithttp"):
        net = "xhttp"
    if net not in ("tcp", "raw", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "mkcp"):
        raise Refusal(f"{proto} unknown transport: {value!r}")
    if security == "reality" and net not in ("tcp", "raw", "grpc", "xhttp"):
        raise Refusal(f"xray does not carry REALITY over {net}")
    return net


# Where xray still accepts vless and trojan without TLS.
PLAINTEXT_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "::1/128", "fe80::/10")]


def require_tls(host, proto):
    """Refuse a plaintext node on a public server.

    Xray 26.9.9 and later refuses the whole confdir over one. It also allows a
    few local domain names; those are refused here, so give their IP instead.
    """
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is None or not any(ip in net for net in PLAINTEXT_NETS):
        raise Refusal(f"{proto} without TLS: xray allows it only to a private IP")


def stream(net, security, sni, host, path, service, fp, pbk, sid):
    """Shared streamSettings - identical between vless and vmess."""
    ss = {"network": net, "security": security, "sockopt": dict(SOCKOPT)}
    if net == "ws":
        # `host`, not headers.Host. xray warns once per outbound that the
        # header form is "deprecated ... being migrated to independent host"
        # and will be removed - which with a few hundred ws nodes is most of
        # the startup log. The xhttp branch below has always used the
        # independent field and has never drawn a warning.
        ss["wsSettings"] = {"path": url_path(path or "/"), "host": host or sni}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": service}
    elif net == "xhttp":
        # XHTTP (formerly HTTP transport): needs a path, defaults to /.
        # host is optional — if absent, serverName is used.
        ss["xhttpSettings"] = {
            "path": url_path(path or "/"),
            "host": url_host(host or sni),
        }
    elif net == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": url_path(path or "/"), "host": host or sni}
    # tcp and kcp need nothing extra
    if security == "tls":
        ss["tlsSettings"] = {"serverName": sni, "fingerprint": fp or "chrome"}
    elif security == "reality":
        ss["realitySettings"] = {
            "serverName": sni, "fingerprint": fp or "chrome",
            "publicKey": pbk, "shortId": sid,
        }
    return ss


def parse_vless(uri, tag):
    u = urlparse(uri)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    sni = q.get("sni", u.hostname)
    security = security_type(q.get("security", "none"), "vless")
    net = transport_type(q.get("type", "tcp"), security, "vless")
    encryption = q.get("encryption", "none")
    if security == "none" and encryption == "none":
        require_tls(u.hostname, "vless")
    # REALITY requires a public key; without it the node is broken
    if security == "reality" and not q.get("pbk"):
        raise Refusal("reality without public key (pbk)")
    out = {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "address": u.hostname, "port": u.port or 443,
            "id": u.username, "encryption": encryption, "flow": q.get("flow", ""),
        },
        "streamSettings": stream(
            net, security, sni,
            q.get("host", ""), q.get("path", "/"),
            q.get("serviceName", ""), q.get("fp", ""),
            q.get("pbk", ""), q.get("sid", "")),
    }
    return out


def parse_trojan(uri, tag):
    # Manual parse: trojan passwords can contain +, /, @ which confuse
    # urlparse.  Strip scheme, then split fragment -> query -> userinfo@hostport.
    body = uri[9:]  # strip 'trojan://'
    body, _, frag = body.partition("#")
    body, _, query = body.partition("?")
    q = {k: v[0] for k, v in parse_qs(query).items()}
    at_idx = body.rfind("@")
    if at_idx == -1:
        # No password in this URI - xray will refuse it anyway
        raise Refusal("trojan without a password (no @ in URI)")
    password = unquote(body[:at_idx])
    hostport = body[at_idx + 1:].rstrip("/")
    host, _, port = hostport.rpartition(":")
    sni = q.get("sni", host)
    # trojan is TLS unless it says otherwise, which is the opposite of vless.
    security = security_type(q.get("security", "tls"), "trojan")
    net = transport_type(q.get("type", "tcp"), security, "trojan")
    if security == "none":
        require_tls(host, "trojan")
    # REALITY requires a public key; without it the node is broken
    if security == "reality" and not q.get("pbk"):
        raise Refusal("reality without public key (pbk)")
    out = {
        "tag": tag,
        "protocol": "trojan",
        "settings": {
            "address": host.strip("[]"), "port": int(port) if port else 443,
            "password": password,
        },
        "streamSettings": stream(
            net, security, sni,
            q.get("host", ""), q.get("path", "/"),
            q.get("serviceName", ""), q.get("fp", ""),
            q.get("pbk", ""), q.get("sid", "")),
    }
    return out


def parse_vmess(uri, tag):
    # The name lives inside the base64 as "ps", but some subscriptions append a
    # #fragment anyway. It is not part of the payload, and left on it the
    # decode fails with "Incorrect padding" and the node is lost.
    c = json.loads(b64d(uri[len("vmess://"):].split("#", 1)[0]))
    sni = c.get("sni") or c.get("host") or c.get("add")
    security = "tls" if str(c.get("tls", "")) in ("tls", "true", "1") else "none"
    net = transport_type(c.get("net", "tcp"), security, "vmess")
    out = {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "address": c["add"], "port": int(c["port"]),
            "id": c["id"], "alterId": int(c.get("aid", 0)),
            "security": c.get("scy", "auto"),
        },
        "streamSettings": stream(
            net, security, sni, c.get("host", ""), c.get("path", "/"),
            c.get("path", "") if net == "grpc" else "", c.get("fp", ""), "", ""),
    }
    return out


# What xray-core's shadowsocks outbound will actually accept. The legacy stream
# ciphers (aes-256-cfb, rc4-md5, ...) and "none"/"plain" were removed upstream,
# so a node using one is unusable here however well it parses - refuse it by
# name rather than let xray fail the whole config later with "unknown cipher
# method".
SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}


def parse_ss(uri, tag):
    """ss:// in both shapes that appear in the wild.

    SIP002  ss://<b64url(method:password)>@host:port?...#name
            ss://method:password@host:port#name        (2022 ciphers, plain)
    legacy  ss://<b64(method:password@host:port)>#name

    The two are told apart by where the '@' is: in SIP002 it is in the URI, in
    the legacy form it is inside the base64. Anything with ?plugin= is refused -
    v2ray-plugin and friends are separate processes that xray cannot host.
    """
    body = uri[len("ss://"):]
    body = body.split("#", 1)[0]
    body, _, query = body.partition("?")
    if "plugin" in parse_qs(query):
        raise Refusal("ss plugin= is not supported by xray-core")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:              # SIP002 encodes only the userinfo
            userinfo = b64d(userinfo)
    else:                                    # legacy: the whole body is base64
        userinfo, _, hostport = b64d(body).rpartition("@")
    if not re.match(r"\s*[\w-]+\s*:", userinfo):
        raise Refusal("ss link without method:password")
    method, _, password = userinfo.partition(":")
    host, _, port = hostport.rpartition(":")
    method = method.strip().lower()
    # Shadowsocks 2022 keys may be URL-encoded (%3A -> :, %2B -> +, etc.).
    # Xray's client splits on ':' to get the per-user keys, so keep colons.
    if method.startswith("2022-"):
        password = unquote(password)
    if method not in SS_METHODS:
        raise Refusal(f"ss method {method!r} is not in xray-core")
    if not host or not port.isdigit():
        raise Refusal("ss address is not host:port")
    return {
        "tag": tag,
        "protocol": "shadowsocks",
        "settings": {
            "address": host.strip("[]"),     # IPv6 arrives bracketed; xray wants it bare
            "port": int(port), "method": method, "password": password,
        },
        # sockopt ONLY. Plain shadowsocks is raw TCP: network and security are
        # left unset so xray keeps its defaults (raw/none) - naming a security
        # here would make it negotiate TLS and every ss node would fail. But the
        # block cannot be omitted altogether, which is what it used to be: with
        # no streamSettings there is no fwmark, so every ss dial was caught by
        # the tproxy inbound and dispatched a second time. Most public pools are
        # majority shadowsocks, so that was most of the pool looping.
        "streamSettings": {"sockopt": dict(SOCKOPT)},
    }


def parse_hysteria2(uri, tag):
    """hysteria2://password@host:port?sni=…&obfs=salamander&obfs-password=…#name

    Xray registers this as protocol "hysteria" with version 2 - there is no
    "hysteria2" config id. `settings` holds only the address: the password and
    TLS belong to the transport, and xray ignores a password left in `settings`.

    insecure=1 is dropped, because xray removed allowInsecure. A server with a
    self-signed certificate therefore fails its probes and is pruned.

    ⚠ Validate before emitting. A hysteria outbound with a missing address does
    not fail -test, it PANICS xray on load - so one malformed subscription entry
    would take the service down rather than being rejected.
    """
    u = urlparse(uri)
    host, port = u.hostname, u.port or 443
    if not host:
        raise Refusal("hysteria2 without a host would panic xray on load")
    if not 0 < port < 65536:
        raise Refusal(f"hysteria2 port {port} out of range")
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    ss = {
        # xray refuses to load a hysteria outbound on any other network
        "network": "hysteria",
        "security": "tls",
        # the whole userinfo: a server with user names expects "user:password"
        "hysteriaSettings": {"version": 2, "auth": unquote(u.netloc.rpartition("@")[0])},
        "tlsSettings": {"serverName": q.get("sni", host)},
        # ⚠ Whether its QUIC dialer HONOURS the mark is not something this repo
        # verifies - it opens its own socket. That is why nftables also skips
        # xray's uid: the mark is the belt, the uid rule is the braces, and for
        # a protocol like this one only the braces are load-bearing.
        "sockopt": dict(SOCKOPT),
    }
    obfs = q.get("obfs", "none")
    if obfs == "salamander":
        ss["finalmask"] = {"udp": [{"type": "salamander", "settings": {
            "password": q.get("obfs-password", "")}}]}
    elif obfs != "none":
        raise Refusal(f"hysteria2 obfs {obfs!r} is not supported")
    return {
        "tag": tag,
        "protocol": "hysteria",
        "settings": {"version": 2, "address": host, "port": port},
        "streamSettings": ss,
    }


def parse_socks(uri, tag):
    """socks://<b64(user:password)>@host:port#name, or user:password in the clear.

    Without a user, apps write the base64 of ":" or leave it out.
    """
    body = uri[len("socks://"):].split("#", 1)[0].split("?", 1)[0]
    userinfo, _, hostport = body.rpartition("@")
    if ":" in userinfo:
        user, colon, password = (unquote(part) for part in userinfo.partition(":"))
    else:
        user, colon, password = b64d(userinfo).partition(":")
    if userinfo and not colon:
        raise Refusal("socks sign-in is not user:password")
    host, _, port = hostport.rstrip("/").rpartition(":")
    if not host or not port.isdigit():
        raise Refusal("socks address is not host:port")
    settings = {"address": host.strip("[]"), "port": int(port)}
    if user:
        settings.update(user=user, **{"pass": password})
    return {
        "tag": tag,
        "protocol": "socks",
        "settings": settings,
        "streamSettings": {"sockopt": dict(SOCKOPT)},
    }


def parse(uri, tag):
    if uri.startswith("vless://"):
        return parse_vless(uri, tag)
    if uri.startswith("vmess://"):
        return parse_vmess(uri, tag)
    if uri.startswith("trojan://"):
        return parse_trojan(uri, tag)
    if uri.startswith("ss://"):
        return parse_ss(uri, tag)
    if uri.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(uri, tag)
    if uri.startswith("socks://"):
        return parse_socks(uri, tag)
    if uri.startswith(("hysteria://", "hy://")):
        # Not "unsupported": xray HAS a hysteria outbound, it just refuses
        # anything but version 2 - "version != 2". v1 is dead upstream anyway.
        raise Refusal("hysteria v1: xray's hysteria outbound only speaks version 2")
    return None  # anything else: no such outbound in xray-core


def _hostport(address, port):
    """host:port, re-bracketing an IPv6 literal that was stored bare."""
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _stream_query(ss):
    """streamSettings back into the query parameters parse() reads them from."""
    q = {}
    net = ss.get("network", "tcp")
    if net != "tcp":
        q["type"] = net
    if net == "ws":
        w = ss.get("wsSettings", {})
        q["path"] = w.get("path", "/")
        # Either shape: pool files written before the migration carry
        # headers.Host, and an export must not silently drop it.
        host = w.get("host") or w.get("headers", {}).get("Host", "")
        if host:
            q["host"] = host
    elif net == "grpc":
        q["serviceName"] = ss.get("grpcSettings", {}).get("serviceName", "")
    elif net == "xhttp":
        x = ss.get("xhttpSettings", {})
        q["path"] = x.get("path", "/")
        if x.get("host"):
            q["host"] = x["host"]
    elif net == "httpupgrade":
        h = ss.get("httpupgradeSettings", {})
        q["path"] = h.get("path", "/")
        if h.get("host"):
            q["host"] = h["host"]
    tls = ss.get("tlsSettings") or ss.get("realitySettings") or {}
    for key, field in (("sni", "serverName"), ("fp", "fingerprint"),
                       ("pbk", "publicKey"), ("sid", "shortId")):
        if tls.get(field):
            q[key] = tls[field]
    return q


def server_settings(ob):
    """An outbound's server and credentials, as parse() writes them.

    A pool file from before an update nests them in "vnext" or "servers",
    which current xray refuses.
    """
    st = ob.get("settings", {})
    server = (st.get("vnext") or st.get("servers") or [st])[0]
    return {**server, **server.get("users", [{}])[0]}


def to_uri(ob):
    """The inverse of parse(): one outbound back to the URI it came from.

    Nothing keeps the original URI list - a subscription is refetched, not
    stored - so the pool files are the only record of a node, and exporting
    means rebuilding the URI from what xray is actually configured with. That
    is exact for everything that reaches xray, and drops exactly what parse()
    dropped on the way in:

      - the node's display name. The tag stands in for it, which is more
        useful anyway: it names the pool the node came from.
      - hysteria2's insecure=. parse_hysteria2 does not keep it, so it is not
        in this config either; a URI carrying it would be claiming more than
        xray was told.

    Returns None for an outbound with no URI form (direct, block, dns-out),
    so that a hand-added file in the confdir cannot break an export.
    """
    proto, tag = ob.get("protocol"), ob.get("tag", "")
    st, ss = server_settings(ob), ob.get("streamSettings", {})
    frag = "#" + quote(tag, safe="") if tag else ""
    if proto == "vless":
        q = _stream_query(ss)
        # vless defaults to security=none, so it is omitted when it is that
        if ss.get("security", "none") != "none":
            q["security"] = ss["security"]
        if st.get("encryption", "none") != "none":
            q["encryption"] = st["encryption"]
        if st.get("flow"):
            q["flow"] = st["flow"]
        return (f"vless://{quote(st['id'], safe='')}@"
                f"{_hostport(st['address'], st['port'])}?{urlencode(q)}{frag}")
    if proto == "trojan":
        q = _stream_query(ss)
        # ...trojan defaults to tls, so security is always explicit here: an
        # omitted one would be read back as tls whatever it actually is.
        q["security"] = ss.get("security", "tls")
        return (f"trojan://{quote(st['password'], safe='')}@"
                f"{_hostport(st['address'], st['port'])}?{urlencode(q)}{frag}")
    if proto == "vmess":
        net = ss.get("network", "tcp")
        q = _stream_query(ss)
        conf = {
            "v": "2", "ps": tag, "add": st["address"], "port": str(st["port"]),
            "id": st["id"], "aid": str(st.get("alterId", 0)),
            "scy": st.get("security", "auto"), "net": net,
            "host": q.get("host", ""),
            # grpc has no path: parse_vmess reads the service name out of it
            "path": (ss.get("grpcSettings", {}).get("serviceName", "")
                     if net == "grpc" else q.get("path", "")),
            "tls": "tls" if ss.get("security") == "tls" else "",
            "sni": q.get("sni", ""), "fp": q.get("fp", ""),
        }
        return "vmess://" + base64.b64encode(
            json.dumps(conf).encode()).decode()
    if proto == "shadowsocks":
        method, password = st["method"], st["password"]
        if method.startswith("2022-"):
            # 2022 keys are base64 already and the spec keeps them in the
            # clear; base64ing the pair again is the shape clients get wrong.
            userinfo = f"{method}:{quote(password, safe='')}"
        else:
            userinfo = base64.urlsafe_b64encode(
                f"{method}:{password}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{_hostport(st['address'], st['port'])}{frag}"
    if proto == "hysteria":
        # Pool files written by an older version hold the password in settings.
        auth = ss.get("hysteriaSettings", {}).get("auth") or st.get("password", "")
        q = {}
        if ss.get("tlsSettings"):
            q["sni"] = ss["tlsSettings"]["serverName"]
        for mask in ss.get("finalmask", {}).get("udp", []):
            q.update({"obfs": mask["type"], "obfs-password": mask["settings"]["password"]})
        return (f"hysteria2://{quote(auth, safe='')}@"
                f"{_hostport(st['address'], st['port'])}?{urlencode(q)}{frag}")
    if proto == "socks":
        userinfo = base64.urlsafe_b64encode(
            f"{st.get('user', '')}:{st.get('pass', '')}".encode()).decode().rstrip("=")
        return f"socks://{userinfo}@{_hostport(st['address'], st['port'])}{frag}"
    return None


def _where(uri):
    """The server's address for a skip message, which ends up in the journal.

    Nothing else of the link: the rest holds the credentials.
    """
    scheme, _, body = uri.partition("://")
    body = body.split("#", 1)[0]
    try:
        if scheme == "vmess":
            c = json.loads(b64d(body))
            body = f"@{c['add']}:{c['port']}"
        elif scheme == "ss" and "@" not in body:
            body = b64d(body)
    except (ValueError, KeyError, TypeError):
        pass
    _, at, server = body.split("?", 1)[0].rpartition("@")
    server = server.split("/", 1)[0]
    # Hysteria v1 has no @. In any other link without one, this may be a credential.
    if (at or scheme in ("hysteria", "hy")) and re.fullmatch(r"[\w.:\[\]-]+", server):
        return server
    return "address unreadable"


def refused_by_xray(xray, nodes):
    """The (link, outbound) pairs xray will not load, found by halving the list.

    Asked, not copied from xray's source: which keys, flows and fingerprints it
    accepts differs between releases. Its error is thrown away, because it
    quotes the refused value, and that can be a user id or a key.
    """
    conf = json.dumps({"outbounds": [ob for _, ob in nodes]})
    if subprocess.run([xray, "-test", "-c", "stdin:"], input=conf, text=True,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return []
    if len(nodes) < 2:
        return nodes
    half = len(nodes) // 2
    return refused_by_xray(xray, nodes[:half]) + refused_by_xray(xray, nodes[half:])


def build(raw, pool, xray=None, empty_ok=False):
    """One pool file: outbounds only, all tagged <TAG_PREFIX>-<pool>-<n>.

    The pool name is in every tag because -confdir merges files by tag, and a
    tag appearing in two files is *silently overwritten* - no error, one node
    quietly gone. The namespace is what makes pool files independent.

    With the path of an xray binary, the nodes it refuses are skipped too.
    """
    # Input is either base64 of the URI list, or the URIs already.
    text = raw if "://" in raw else b64d(raw)
    nodes, skipped, seen, dupes = [], {}, set(), 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        scheme = line.split("://", 1)[0] if "://" in line else "(not a URI)"
        try:
            ob = parse(line, "")
        except Exception as e:            # one bad node must not kill the batch
            why = e if isinstance(e, Refusal) else "malformed link"
            skipped.setdefault(scheme, []).append(f"{_where(line)} - {why}")
            continue
        if ob:
            # Before --limit, which is applied by the caller: a subscription
            # that repeats itself would otherwise spend the budget on clones,
            # and the observatory would probe one server as though it were six.
            ident = config_id(ob)
            if ident in seen:
                dupes += 1
                continue
            seen.add(ident)
            nodes.append((line, ob))
        else:
            skipped.setdefault(scheme, []).append(
                f"{_where(line)} - no {scheme} outbound exists in xray-core")
    refused = refused_by_xray(xray, nodes) if xray else []
    for line, _ in refused:
        why = Refusal("the installed xray refuses a value in this link")
        skipped.setdefault(line.split("://", 1)[0], []).append(f"{_where(line)} - {why}")
    outbounds = [node[1] for node in nodes if node not in refused]
    for i, ob in enumerate(outbounds, 1):
        ob["tag"] = f"{TAG_PREFIX}-{pool}-{i}"
    # Counted AND named. A subscription that quietly halves looks exactly like
    # one full of dead nodes, and the alive-count would then be measured against
    # a pool that lost members without saying so.
    for scheme, why in sorted(skipped.items()):
        print(f"skipped {len(why)} {scheme} node(s):", file=sys.stderr)
        # Counted in full, named up to a limit. Naming every one was the
        # original rule and it does not survive contact with these lists: one
        # aggregator alone skips ~900 ss lines that are really mislabelled
        # vmess blobs, and printing each meant ~900 lines of decoded binary in
        # the journal every refresh, burying the four lines that say what the
        # cycle actually did. The COUNT is what tells you a subscription
        # halved; the names are only there to tell you why, and a handful of
        # examples does that as well as a thousand.
        for w in why[:SKIP_NAMES]:
            print(f"  {w}", file=sys.stderr)
        if len(why) > SKIP_NAMES:
            print(f"  ...and {len(why) - SKIP_NAMES} more, not listed",
                  file=sys.stderr)
    if dupes:
        # Counted, not named, and that is not the inconsistency it looks like:
        # a skip is a node you asked for and cannot have, which is worth a name
        # and a reason. A duplicate is the same node twice - nothing is lost,
        # so the count is the whole of the information.
        print(f"deduped {dupes} repeated node(s); {len(outbounds)} distinct",
              file=sys.stderr)
    if not outbounds and not empty_ok:
        sys.exit("no vless/vmess/trojan/ss/hysteria2/socks nodes found in input")
    return {"outbounds": outbounds}


def pick(outbounds, limit):
    """A random `limit` of them, renumbered. limit <= 0, or too big, keeps all.

    Random rather than the first N. A subscription's order is upstream's own,
    not a ranking, so the head is not the good part - and taking the head means
    the SAME head every refresh, with the tail never probed even once. A pool
    of 5000 behind --limit 150 would be a pool of 150 that merely looks like it
    is being refreshed. Sampling afresh each cycle makes --limit a window that
    moves, so a working node at line 4000 eventually gets its turn, and a node
    that stops working is not kept forever just for being near the top.

    Renumbered because a tag's number is positional: leaving the picks as
    -7, -412, -3901 would read in the journal like most of the pool went
    missing, which is the one thing every count in this file exists to
    distinguish from a subscription that actually shrank.
    """
    if not 0 < limit < len(outbounds):
        return outbounds
    kept = random.sample(outbounds, limit)
    for i, ob in enumerate(kept, 1):
        ob["tag"] = f"{ob['tag'].rsplit('-', 1)[0]}-{i}"
    return kept


def node_id(ob):
    """Identity that survives a subscription refetch: where it goes, and as whom.

    Tags cannot be used for this - they are positional, so one node appearing or
    disappearing upstream renumbers everything after it.
    """
    st = server_settings(ob)
    secret = (ob.get("streamSettings", {}).get("hysteriaSettings", {}).get("auth")
              or st.get("id") or st.get("password") or st.get("pass", ""))
    return f"{st.get('address')}:{st.get('port')}:{secret}"


def proxy_key(ob):
    """node_id for a web page: the same proxy keeps it, and it shows no credential."""
    return hashlib.sha256(node_id(ob).encode()).hexdigest()[:16]


def config_id(ob):
    """The whole outbound bar its tag: what dedupe keys on.

    NOT node_id, deliberately. Two entries can name the same server and the
    same credential and still be different configurations - one host offered
    over ws and over grpc, or under two SNIs - and only one of the two may
    actually work. Measured against a 1033-entry subscription: 56 entries were
    exact repeats of another, and a further 51 were the same server under a
    different configuration. Keying on node_id would have discarded those 51
    before the observatory ever got to find out which of them answered.
    """
    return json.dumps({k: v for k, v in unchained(ob).items() if k != "tag"}, sort_keys=True)


def row_key(origin, ob):
    """What the page removes a proxy by: your own by its tag, a subscription's by
    its whole configuration, because a refresh gives the tags to other proxies."""
    if not origin:
        return ob.get("tag")
    return f"{origin}/{hashlib.sha256(config_id(ob).encode()).hexdigest()[:16]}"


def inbounds_conf(tproxy_port, proxy_listen, proxy_port, vless, vless_id,
                  loglevel, access_log):
    """The tproxy door, plus an ordinary proxy port for things that ask for one.

    `all-in` is the transparent one: nftables tproxies every captured packet at
    it, so it sees the real destination address rather than a CONNECT request.
    `local_proxy` is for callers that cannot be captured - a container on a
    bridge the ruleset does not cover, or an app you would rather point at a
    proxy explicitly.

    ⚠ It listens on 0.0.0.0 by default and is `auth: noauth`, which is an open
    proxy to anything that can route to this host. That is a deliberate choice
    for a LAN gateway and a trust boundary you own: firewall the port, or pass
    --proxy-listen a narrower address. nftables also has to leave that port
    alone, or a connection to it arriving on a public interface is tproxy'd
    into the transparent door instead of reaching it - see KEEP_DIRECT_PORTS.

    Sniffing is on so routing rules can match domains; without it a rule sees
    only the IP, and every domain rule in 10-routing.json is dead weight.

    ⚠ Logging goes to stdout, NOT to /var/log/xray/*.log. Under systemd stdout
    is journald, which is where alive.sh reads the observatory's verdicts from.
    Point `log.error` at a file and journalctl gets no verdicts, so
    alive.sh reports a pool where nothing ever failed - the one state it warns
    about because it is indistinguishable from a broken grep.
    """
    sniff = {"destOverride": ["http", "tls"], "enabled": True, "routeOnly": False}
    inbounds = [
        {
            "tag": "all-in",
            "port": tproxy_port,
            "protocol": "dokodemo-door",
            "settings": {"followRedirect": True, "network": "tcp,udp"},
            "sniffing": sniff,
            "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
        },
        {
            "tag": "local_proxy",
            "listen": proxy_listen,
            "port": proxy_port,
            "protocol": "mixed",          # socks and http on one port
            "settings": {"allowTransparent": False, "auth": "noauth", "udp": True},
            "sniffing": sniff,
        },
    ]
    if vless:
        # Opt-in, and generated rather than shipped: a literal uuid in a config
        # template is a credential everybody who cloned the repo shares, on an
        # inbound reachable from the network by definition. Generated ONCE
        # though, see read_vless_id. Rolling it on every init would leave the
        # inbound up and listening while every client that already holds the old
        # one is quietly refused.
        listen, _, port = vless.rpartition(":")
        inbounds.append({
            "tag": "inbound-external",
            "listen": listen or "0.0.0.0",
            "port": int(port),
            "protocol": "vless",
            "settings": {
                "clients": [{"id": vless_id, "email": "peer", "flow": ""}],
                "decryption": "none",
            },
            "sniffing": sniff,
            "streamSettings": {"network": "tcp", "security": "none"},
        })
    # Two independent logs, and only one of them is what `loglevel` controls.
    #
    #   error   levelled by `loglevel`. Carries the observatory verdicts, which
    #           is the whole of what alive.sh reads.
    #   access  one line per connection, plus one per DNS cache hit. NOT
    #           levelled: `loglevel: error` does not quiet it by a single line.
    #           Unset it defaults to stdout, so under systemd the entire stream
    #           lands in journald. "none" is what turns it off, and off is the
    #           default here because nothing in this repo reads it.
    #
    # dnsLog is left unset, which is off. Turning it on adds a line per lookup
    # per server, and with a serial-query list that is four lines a name.
    return {"log": {"loglevel": loglevel, "access": access_log},
            "inbounds": inbounds}


def dns_conf(domains):
    """Split DNS: the proxied set resolves at the exit node, the rest resolves here.

    A DNS server's `tag` becomes the INBOUND tag of the queries that server
    emits, and that is the whole mechanism - it is how a routing rule gets to
    say where a lookup travels, as opposed to where it is sent:

      dns-proxied  → the balancer.
      dns-direct   → direct.

    The proxied server is scoped to the domain list, so one list decides what is
    proxied and where its names are resolved; the two cannot drift. In full mode
    the other server goes through the balancer too, so the scope stays, ready
    for a switch back.

    ⚠ The list alone does not keep other names away from that server. Xray asks
    the servers whose list has the name, and then every server without
    `skipFallback`, in order. So the proxied server has `skipFallback`, and the
    direct one must not: it is what a listed name falls through to.

    ⚠ The rules that read these tags need `"type": "field"`. Without it the rule
    is not a field rule and never matches, which is a silent no-op: the tag
    looks wired up and the queries go out the catch-all.

    Resolving at the exit is not only about poisoning. It is where the answer
    should come from: resolve a CDN name here and you get the IP that is optimal
    for *here*, then reach it down a tunnel that surfaces somewhere else.

    ⚠ DoH on BOTH, and that is what makes the fallback safe rather than a hole.
    If the proxied lookup cannot complete - the window after a restart, before
    the observatory has probed anyone and while fallbackTag is blackholing -
    xray falls through to the next server. Falling through to a plaintext
    resolver is how a censored name gets a forged answer that is then CACHED,
    and afterwards even a working node dials 10.10.34.36. Falling through to
    another DoH server costs a geographically wrong answer and nothing else, so
    the fallback is left ON: refusing to resolve at all would deadlock the pool
    it is waiting for.

    ⚠ Never udp:// or tcp://. On a network that injects answers a plain resolver
    is not a resolver, and "use a public one" is not the fix - 8.8.4.4 returned
    the block address too, because the injection happens in transit rather than
    at the server. Over HTTPS a forged answer fails the certificate check. tcp://
    has a second problem: the stream is framed by a 2-byte length prefix, so
    anything answering port 53 with something else corrupts it beyond recovery -
    an HTTP reply reads as an 18516-byte message ('H','T').

    queryStrategy UseIPv4 because every name was otherwise asked twice and the
    AAAA half came back empty, then got retried against every server in turn.
    """
    proxied = {"address": "https://1.1.1.1/dns-query", "tag": "dns-proxied"}
    if domains:
        proxied.update(domains=domains, skipFallback=True)
    return {
        "queryStrategy": "UseIPv4",
        "servers": [proxied, {"address": "https://8.8.8.8/dns-query",
                              "tag": "dns-direct"}],
    }


def strategy_conf(name):
    """How the balancer picks, given the same observatory data.

    leastPing ranks by average RTT and takes the single lowest, so every
    connection rides ONE outbound until the next probe round changes its mind.
    On a pool of free public nodes that is two problems at once: the node with
    the best latency is the one everybody else's leastPing also chose, and when
    it goes down everything stalls until a round has passed.

    leastLoad ranks by the DEVIATION across the sampling window - steadiness
    rather than speed - and then picks at random among the best `expected`. So
    a node that is fast but erratic loses to one that is slower and reliable,
    and the traffic is spread over several rather than piled onto one.

    ⚠ Both "must be used together with an observatory" (xtls.github.io,
    config/routing BalancerObject). random and roundRobin merely accept one.
    This config declares burstObservatory, which satisfies that and is also
    what supplies a window of samples rather than a single number.
    """
    if name == "leastLoad":
        # `expected` - "the number of optimal nodes selected by the load
        # balancer" - and nothing else. The other settings are all thresholds:
        # maxRTT caps the acceptable RTT, baselines cap the acceptable standard
        # deviation, tolerance caps the acceptable failure rate, costs weight
        # individual tags. Every one of them is a way to end up with a filter
        # that no node passes, which arrives looking like a dead pool rather
        # than like a threshold set too tight.
        return {"type": "leastLoad", "settings": {"expected": 3}}
    return {"type": name}


def routing_conf(probe_interval, mode, domains, strategy="leastPing"):
    """The one observatory. Xray allows exactly one, and it cannot be nested.

    burstObservatory, not the plain one. The plain observatory sleeps
    probeInterval *between each outbound*, so its interval is a per-node delay
    rather than a round period: measured at 4 of 50 nodes reached in 40s at
    10s, which at 3m over 200 nodes is a ~10 hour round. burst probes
    concurrently, so interval means what it looks like it means.

    Declare only one of the two. Both present and leastLoad silently degrades.

    mode="full"       everything exits through the pool; direct is the exception.
    mode="selective"  the domain list exits through the pool; direct otherwise.

    The two differ only in where the dns-direct rule and the last rule point,
    which is what the web page switches. A list that is empty, possible in full
    mode only, gets no rule: xray refuses a rule that matches on nothing.
    """
    proxy_rules = [
        {"type": "field", "ip": ["geoip:telegram"], "balancerTag": "lb"},
        *([{"type": "field", "domain": domains, "balancerTag": "lb"}] if domains else []),
        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
    ]
    conf = {
        "dns": dns_conf(domains),
        "outbounds": [
            # Every one of these carries the fwmark. `direct` without it is an
            # instant loop: the packet leaves, the OUTPUT chain marks it 1, and
            # the ip rule sends it back to the tproxy inbound that emitted it.
            #
            # The final rule keeps the LAN reachable for wireguard and vless
            # peers: without one, xray blocks private addresses for them here.
            # Newer xray deprecates finalRules and blackhole for `firewall`,
            # which older xray ignores and would then let blocked traffic out.
            {"tag": "direct", "protocol": "freedom",
             "settings": {"finalRules": [{"action": "allow"}]},
             "streamSettings": {"sockopt": {**SOCKOPT, "domainStrategy": "UseIPv4"}}},
            {"tag": "block", "protocol": "blackhole",
             "settings": {"response": {"type": "http"}}},
            # No `settings.address`: with one, this outbound answers A/AAAA out
            # of the DNS module and forwards the rest to that address. The
            # module's own upstream queries are what we are trying to keep away
            # from here, so it is left to hand every query back to the module
            # and let the dns-proxied/dns-direct rules decide how it travels.
            {"tag": "dns-out", "protocol": "dns",
             "streamSettings": {"sockopt": dict(SOCKOPT)}},
        ],
        "burstObservatory": {
            "subjectSelector": [TAG_PREFIX],
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "interval": probe_interval,
                # window, not rate: probe rate stays nodes/interval either way.
                # 3 samples ride out one unlucky timeout without going dead.
                # A window, not a rate - the probe rate stays nodes/interval
                # whatever this is, so a wider one costs nothing. leastPing
                # needs only the average and three is plenty; leastLoad reads
                # the deviation, where three samples cannot tell a steady node
                # from a lucky one.
                "sampling": 5 if strategy == "leastLoad" else 3,
                "timeout": "5s",
            },
        },
        "routing": {
            # fallbackTag fires when the strategy can pick nobody - notably the
            # window after a restart, before the first probe round lands. Without
            # it, balancerTag rules fall through and every connection piles onto
            # the FIRST outbound, whichever node that happens to be. Blackholing
            # instead fails fast and visibly rather than timing out against one
            # arbitrary node for a minute. It is also why dns-direct exists.
            "balancers": [{"tag": "lb", "selector": [TAG_PREFIX],
                           "fallbackTag": "block",
                           "strategy": strategy_conf(strategy)}],
            # AsIs, not IPIfNonMatch. Under tproxy the destination IP is already
            # on the packet, so ip/geoip rules match without help; IPIfNonMatch
            # only adds a forward lookup per connection whose answer then gets a
            # vote on where the connection goes.
            "domainStrategy": "AsIs",
            # Order matters and is why these live in one file: first match wins.
            "rules": [
                # FIRST, and they must stay first: traffic the DNS module itself
                # emits. Below the port-53 rule a resolver's own query matches
                # that rule and is handed back to dns-out - the module then
                # answers its own upstream lookups out of its own cache, which
                # reads in the log as an endless "cache HIT ... empty response".
                {"type": "field", "inboundTag": ["dns-proxied"], "balancerTag": "lb"},
                {"type": "field", "inboundTag": ["dns-direct"], "outboundTag": "direct"},
                # client DNS, intercepted and re-asked by the module. udp only:
                # matching tcp/53 here would loop for the same reason.
                {"type": "field", "network": "udp", "port": "53",
                 "outboundTag": "dns-out"},
                # The LAN, the host and the docker bridges. nftables returns on
                # these too, but a packet that arrives some other way (the mixed
                # inbound, a container pointed at it explicitly) never touches
                # that ruleset.
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
                # Torrents stay off the pool. They are free public nodes shared
                # by strangers; a swarm opens hundreds of connections a second
                # and would be both useless over them and abusive to them.
                # Needs the sniffer, which is why sniffing is on.
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:category-ads-all"],
                 "outboundTag": "block"},
                # QUIC has no way through these proxies; blocking it makes
                # browsers fall back to TCP TLS, which they can carry. It has to
                # sit above the proxy rules - below them, the proxied domains
                # are exactly the QUIC-heavy ones and their udp/443 would be
                # handed to a balancer that cannot carry it.
                {"type": "field", "network": "udp", "port": "443",
                 "outboundTag": "block"},
            ] + proxy_rules,
        },
    }
    if mode == "full":
        for rule in switched_rules(conf):
            point(conf, rule, True)
    return conf


# ---- fragmentation ----------------------------------------------------------
# MahsaNG sends 10-20 pieces of the TLS hello together and then waits. Stock
# xray waits after every piece, which costs seconds with the same numbers, so it
# takes two stacked masks: the first cuts the hello into pieces and sends them
# as one write, the second cuts that write and waits between the parts.
FRAGMENT = {"on": False, "length": "10-20", "pieces": "10-20", "wait": "10-20"}


def chain_path(outdir):
    return os.path.join(os.path.dirname(os.path.abspath(outdir)), CHAIN)


def span(text, lowest):
    found = re.fullmatch(r"(\d{1,4})-(\d{1,4})", str(text))
    low, high = (int(found[1]), int(found[2])) if found else (1, 0)
    if not lowest <= low <= high:
        raise Refusal("Write each number as a range, such as 10-20.")
    return low, high


def check_links(chain):
    if chain["before"] not in ("off", "warp") or chain["after"] not in ("off", "warp", "psiphon"):
        raise Refusal("Before the proxies can be off or warp, and after them off, warp or psiphon.")
    if all(chain[side] == "warp" for side in LINKS):
        raise Refusal("WARP works in one place: before the proxies or after them.")


def check_fragment(fragment):
    if set(fragment) != set(FRAGMENT) or type(fragment["on"]) is not bool:
        raise Refusal("The fragment setting needs on, length, pieces and wait.")
    span(fragment["length"], 1)
    span(fragment["pieces"], 1)
    span(fragment["wait"], 0)
    return fragment


def read_chain(path):
    try:
        with open(path) as f:
            chain = json.load(f)
        chain = {**LINKS, **chain, "fragment": check_fragment({**FRAGMENT, **chain.get("fragment", {})})}
        check_links(chain)
        return chain
    except FileNotFoundError:
        return {**LINKS, "fragment": dict(FRAGMENT)}
    except (ValueError, TypeError, AttributeError):
        # Not the path: the page's helper reads a copy that is gone by the time this is shown.
        raise Refusal(f"{CHAIN} could not be read. Correct it on the router.")


def fragment_masks(fragment):
    low, high = span(fragment["length"], 1)
    fewest, most = span(fragment["pieces"], 1)
    # MahsaNG's write holds one piece more than it counts, each with a 5-byte
    # TLS record header: this is the length of that write.
    together = [(count + 1) * (low + high + 10) // 2 for count in (fewest, most)]
    return [{"type": "fragment", "settings": {"packets": "tlshello", "length": fragment["length"],
                                              "delay": "0"}},
            {"type": "fragment", "settings": {"packets": "1-1", "length": "%d-%d" % tuple(together),
                                              "delay": fragment["wait"]}}]


def own_masks(masks):
    """Whether these have the shape of the two written here."""
    try:
        first, second = [(m["type"], m["settings"]["packets"], m["settings"]["delay"]) for m in masks]
    except (KeyError, TypeError, ValueError):
        return False
    return first == ("fragment", "tlshello", "0") and second[:2] == ("fragment", "1-1")


def unfragmented(ob):
    """The outbound as it was before fragment() touched it."""
    ss = ob.get("streamSettings", {})
    mask = ss.get("finalmask", {})
    if not own_masks(mask.get("tcp")):
        return ob
    mask = {k: v for k, v in mask.items() if k != "tcp"}
    ss = {k: v for k, v in ss.items() if k != "finalmask"}
    return {**ob, "streamSettings": {**ss, **({"finalmask": mask} if mask else {})}}


def fragment(ob, setting):
    """The outbound with the setting applied: TLS and REALITY over TCP only.

    Other masks, written by hand, win and stay.
    """
    ob = unfragmented(ob)
    ss = ob.get("streamSettings", {})
    if (not setting["on"] or not is_proxy(ob)
            or str(ss.get("security", "")).lower() not in ("tls", "reality")
            or str(ss.get("network", "tcp")).lower() in ("hysteria", "kcp", "mkcp", "quic")
            or ss.get("finalmask", {}).get("tcp")):
        return ob
    mask = {**ss.get("finalmask", {}), "tcp": fragment_masks(setting)}
    return {**ob, "streamSettings": {**ss, "finalmask": mask}}


# ---- what stands before and after the proxies -------------------------------
# Before: WARP, which every proxy dials through. After: WARP or Psiphon. What the
# rules sent to the balancer goes to the "after" outbound instead, and comes back
# to the balancer at after-in: WARP's through a loopback outbound, Psiphon's
# client through an inbound, while its "after" leaves through the tun device of
# xray-psiphon-net.service. One WARP identity cannot be in both places.

LINKS = {"before": "off", "after": "off"}
WARP_TAG, AFTER_TAG, VIA_POOL, AFTER_IN = "warp", "after", "via-pool", "after-in"
# The page's test inbounds: one through what stands before or after the proxies,
# one through the proxies alone.
TEST_IN, TEST_PORT = "link-test", 2083
POOL_TEST_IN, POOL_TEST_PORT = "pool-test", 2085
PSIPHON_DEVICE = "psiphon0"    # also in the xray-psiphon units and psiphon/run.py
PSIPHON_PORT = 2084            # also in psiphon/run.py

def private_host(host):
    """A proxy on your own network, which WARP cannot reach."""
    try:
        return ipaddress.ip_address(str(host).strip("[]")).is_private
    except ValueError:
        return str(host).lower().endswith((".lan", ".local", ".home.arpa"))


def behind_warp(stream, on):
    """Stream settings whose connections dial through WARP, or no longer do.
    XHTTP may download over a second one, with a sockopt of its own."""
    stream = dict(stream)
    sockopt = {k: v for k, v in stream.pop("sockopt", {}).items() if (k, v) != ("dialerProxy", WARP_TAG)}
    if on:
        sockopt.setdefault("dialerProxy", WARP_TAG)
    if sockopt:
        stream["sockopt"] = sockopt
    for name in ("xhttpSettings", "splithttpSettings"):
        if name in stream:
            stream[name] = download_behind_warp(stream[name], on)
    return stream


def download_behind_warp(xhttp, on):
    if "extra" in xhttp:        # xray reads these in place of the ones beside it
        return {**xhttp, "extra": download_behind_warp(xhttp["extra"], on)}
    if "downloadSettings" in xhttp:
        return {**xhttp, "downloadSettings": behind_warp(xhttp["downloadSettings"], on)}
    return xhttp


def unchained(ob):
    """The outbound as it was before chained() touched it."""
    ob = unfragmented(ob)
    if "streamSettings" not in ob:
        return ob
    return {**ob, "streamSettings": behind_warp(ob["streamSettings"], False)}


def chained(ob, chain):
    """A proxy as it is written: behind WARP, or fragmented. Behind WARP the
    hello that fragmentation cuts is not on the wire."""
    ob = unchained(ob)
    if chain["before"] != "warp" or not is_proxy(ob):
        return fragment(ob, chain["fragment"])
    ss = ob.get("streamSettings", {})
    if private_host(server_settings(ob).get("address", "")) or ss.get("sockopt", {}).get("dialerProxy"):
        return ob
    return {**ob, "streamSettings": behind_warp(ss, True)}


def warp_path(outdir):
    return os.path.join(os.path.dirname(os.path.abspath(outdir)), WARP)


def read_warp(outdir):
    """The identity, or None. The web page's helper makes it."""
    try:
        with open(warp_path(outdir)) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def warp_outbound(identity, before):
    """Xray's own WARP: WireGuard over UDP, or MASQUE over TCP. Before the
    proxies it leaves the router itself, with MahsaNG's values; after them it
    dials through the loopback back into the balancer."""
    tag = WARP_TAG if before else AFTER_TAG
    sockopt = {"mark": FWMARK} if before else {"dialerProxy": VIA_POOL}
    if identity["way"] == "tcp":
        return {"tag": tag, "protocol": "masque",
                "settings": {"address": identity["endpoint"], "port": identity["port"]},
                "streamSettings": {
                    "network": "masque", "security": "tls",
                    "tlsSettings": {"serverName": "consumer-masque.cloudflareclient.com", "alpn": ["h2"]},
                    "masqueSettings": {"warp": {"privateKey": identity["privateKey"],
                                                "publicKey": identity["peer"],
                                                "address": identity["address"]}},
                    "sockopt": sockopt}}
    stream = {"sockopt": sockopt}
    if before:
        # junk packets ahead of the handshake, so that it is not the first thing seen
        stream["finalmask"] = {"udp": [{"type": "noise", "settings": {
            "noise": [{"rand": "5-10", "delay": "1-2"} for _ in range(15)]}}]}
    return {"tag": tag, "protocol": "wireguard",
            "settings": {"secretKey": identity["privateKey"], "address": identity["address"],
                         "noKernelTun": True, "mtu": 1280, "reserved": identity["reserved"],
                         "peers": [{"publicKey": identity["peer"], "keepAlive": 5,
                                    "endpoint": "%s:%d" % (identity["endpoint"], identity["port"])}]},
            "streamSettings": stream}


def psiphon_outbound():
    # finalRules as on "direct": xray otherwise blocks private addresses for peers
    return {"tag": AFTER_TAG, "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]},
            "streamSettings": {"sockopt": {**SOCKOPT, "interface": PSIPHON_DEVICE, "domainStrategy": "UseIPv4"}}}


def chain_conf(chain, identity):
    """20-chain.json, or None while nothing stands before or after the proxies.
    The test inbounds are for the web page, which asks for a page through them."""
    if all(chain[side] == "off" for side in LINKS):
        return None
    if identity is None and "warp" in (chain["before"], chain["after"]):
        raise Refusal("Get a WARP identity first.")
    inbounds = [(TEST_IN, TEST_PORT)] + ([(POOL_TEST_IN, POOL_TEST_PORT)] if chain["after"] != "off" else [])
    outbounds = [warp_outbound(identity, True)] if chain["before"] == "warp" else []
    if chain["after"] == "warp":
        outbounds += [warp_outbound(identity, False),
                      {"tag": VIA_POOL, "protocol": "loopback", "settings": {"inboundTag": AFTER_IN}}]
    elif chain["after"] == "psiphon":
        outbounds.append(psiphon_outbound())
        inbounds.append((AFTER_IN, PSIPHON_PORT))
    return {"inbounds": [{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "noauth"}} for tag, port in inbounds],
            "outbounds": outbounds}


def after_on(conf):
    return any(r.get("inboundTag") == [AFTER_IN] for r in conf["routing"]["rules"])


def through(rule):
    """Whether this rule sends to the proxies."""
    return rule.get("balancerTag") == "lb" or rule.get("outboundTag") == AFTER_TAG


def route_chain(conf, chain):
    """Point the rules that send to the proxies at what stands after them, or
    back at the balancer."""
    rules = conf["routing"]["rules"]
    rules[:] = [r for r in rules if r.get("inboundTag") not in ([AFTER_IN], [TEST_IN], [POOL_TEST_IN])]
    for rule in rules:
        if rule.get("outboundTag") == AFTER_TAG:
            del rule["outboundTag"]
            rule["balancerTag"] = "lb"
    if chain["after"] != "off":
        for rule in rules:
            if rule.get("balancerTag") == "lb":
                del rule["balancerTag"]
                rule["outboundTag"] = AFTER_TAG
        rules.insert(0, {"type": "field", "inboundTag": [AFTER_IN], "balancerTag": "lb"})
        rules.insert(1, {"type": "field", "inboundTag": [POOL_TEST_IN], "balancerTag": "lb"})
    link = AFTER_TAG if chain["after"] != "off" else WARP_TAG if chain["before"] != "off" else None
    if link:
        rules.insert(0, {"type": "field", "inboundTag": [TEST_IN], "outboundTag": link})


def apply_chain(outdir, chain):
    """Make the confdir match the chain: its outbounds, the rules, the proxies."""
    conf = chain_conf(chain, read_warp(outdir))
    path = os.path.join(outdir, CHAIN_CONF)
    if conf:
        replace_file(path, json_text(conf), 0o640)
    elif os.path.exists(path):
        os.remove(path)
    routing = os.path.join(outdir, ROUTING)
    if os.path.exists(routing):
        try:
            with open(routing) as f:
                rules = json.load(f)
            before = json_text(rules)
            route_chain(rules, chain)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Refusal(f"{ROUTING} could not be read, so nothing was changed.")
        if json_text(rules) != before:
            replace_file(routing, json_text(rules))
    for _, file in proxy_files(outdir):
        write_outbounds(file, read_conf(file), chain)


def set_chain(outdir, fragment={}, links={}):
    """Keep the changed values, and rewrite the confdir to match."""
    path = chain_path(outdir)
    chain = read_chain(path)
    chain["fragment"] = check_fragment({**chain["fragment"], **fragment})
    chain.update(links)
    check_links(chain)
    replace_file(path, json_text(chain), 0o600)
    apply_chain(outdir, chain)


# ---- your own proxies, and the ones turned off ------------------------------

def disabled_path(outdir):
    return os.path.join(os.path.dirname(os.path.abspath(outdir)), DISABLED)


def read_disabled(path):
    """[{"from": pool name, "" for your own, "outbound": {...}}]"""
    try:
        with open(path) as f:
            return json.load(f)["proxies"]
    except FileNotFoundError:
        return []


def free_tags(prefix, taken):
    """<prefix>-1, -2, ... without the ones that are taken."""
    return (tag for tag in (f"{prefix}-{n}" for n in itertools.count(1)) if tag not in taken)


def leave_out(outbounds, disabled):
    """A fetched pool without the proxies that are turned off."""
    off = {node_id(entry["outbound"]) for entry in disabled}
    kept = [ob for ob in outbounds if node_id(ob) not in off]
    return kept, len(outbounds) - len(kept)


def retag(outbounds, pool, disabled):
    """Number a pool again, leaving each proxy that is off its tag to come back to."""
    tags = free_tags(f"{TAG_PREFIX}-{pool}", {e["outbound"].get("tag") for e in disabled})
    for ob, tag in zip(outbounds, tags):
        ob["tag"] = tag


def proxy_files(outdir):
    """(pool name, "" for your own, path) of each file whose proxies the page switches."""
    found = []
    for path in sorted(glob.glob(os.path.join(outdir, "*.json"))):
        name = os.path.basename(path)
        pool = re.fullmatch(r"50-pool-(.+)-\d+\.json", name)
        if pool or name == MANUAL:
            found.append((pool.group(1) if pool else "", path))
    return found


def pool_files(outdir, pool):
    """This pool's files only: a glob for "a" would take "a-b" with it."""
    return [path for name, path in proxy_files(outdir) if name == pool]


def read_conf(path):
    with open(path) as f:
        return json.load(f)


def is_proxy(ob):
    return ob.get("tag", "").startswith(TAG_PREFIX)


def proxy_entries(outdir, disabled):
    """(pool name, outbound, on) of every proxy, the ones turned off included."""
    entries = [(origin, ob, True) for origin, path in proxy_files(outdir)
               for ob in read_conf(path).get("outbounds", []) if is_proxy(ob)]
    return entries + [(e["from"], e["outbound"], False) for e in read_disabled(disabled)]


def own_name(tag):
    """What a proxy is called: its tag without the prefix."""
    prefix = MANUAL_PREFIX if tag.startswith(MANUAL_PREFIX) else TAG_PREFIX + "-"
    return tag[len(prefix):] if tag.startswith(prefix) else tag


PROTOCOLS = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
             "shadowsocks": "Shadowsocks", "hysteria": "Hysteria2", "socks": "SOCKS"}


def describe(ob):
    """What a proxy is and where it is, without its credential."""
    st, protocol = server_settings(ob), ob.get("protocol", "")
    address = st.get("address")
    return {"proto": PROTOCOLS.get(protocol, protocol),
            "addr": _hostport(address, st.get("port")) if address else ""}


def outbound_from_link(link):
    """One link as an outbound, and the name the link gives it."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    if not scheme or any(c.isspace() for c in link.split("#", 1)[0]):
        raise Refusal("This is not one link. "
                      "It should start with vless, vmess, trojan, ss, hysteria2 or socks.")
    try:
        ob = parse(link, "")
        name = unquote(link.partition("#")[2])
        if ob and scheme == "vmess":
            name = json.loads(b64d(link[len("vmess://"):].split("#", 1)[0])).get("ps") or name
    except Refusal as e:
        raise Refusal(f"The link is refused: {e}.")
    except Exception:       # its words may quote the link, credentials included
        raise Refusal("The link could not be read.")
    if not ob:
        raise Refusal(f"xray has no {scheme} proxy.")
    return ob, str(name)


def outbound_from_json(text):
    """One xray outbound as JSON, in the flat form, and its tag as its name."""
    try:
        ob = json.loads(text)
    except ValueError:
        raise Refusal("This is not valid JSON.")
    if not isinstance(ob, dict) or not isinstance(ob.get("protocol"), str):
        raise Refusal("The JSON has no protocol. Paste one outbound.")
    try:
        name = str(ob.pop("tag", ""))
        settings = ob["settings"]
        nested = settings.pop("vnext", None) or settings.pop("servers", None)
        if nested:          # the form current xray refuses
            users = nested[0].pop("users", [{}])
            if len(nested) != 1 or len(users) != 1:
                raise Refusal("The JSON has several servers or users. Add one proxy at a time.")
            settings.update(nested[0], **users[0])
        if not (isinstance(settings.get("address"), str) and settings["address"]
                and type(settings.get("port")) is int):
            raise Refusal("The JSON has no server address and port.")
        stream_settings = ob.setdefault("streamSettings", {})
        stream_settings.setdefault("sockopt", {}).update(SOCKOPT)
        xhttp = stream_settings.get("xhttpSettings") or stream_settings.get("splithttpSettings")
        if xhttp and xhttp.get("host"):
            url_host(xhttp["host"])
    except Refusal as e:
        raise e if str(e).startswith("The JSON") else Refusal(f"The JSON is refused: {e}.")
    except (KeyError, IndexError, TypeError, AttributeError, ValueError):
        raise Refusal("The JSON is not an outbound this page can read. It needs settings with "
                      "a server address and port.")
    return ob, name


def new_proxy(form, text, name, xray):
    """What a link or JSON adds, as (name, outbound tagged with it), if xray takes it."""
    ob, given = outbound_from_link(text) if form == "link" else outbound_from_json(text)
    address = str(server_settings(ob)["address"])
    host = address.split(".")[0] if re.search("[a-z]", address, re.I) else address
    for wanted in (name, given, host, "proxy"):
        clean = re.sub(r"[^A-Za-z0-9_-]+", "-", wanted).strip("-")[:24]
        if clean:
            break
    ob = {"tag": MANUAL_PREFIX + clean, **{k: v for k, v in ob.items() if k != "tag"}}
    if refused_by_xray(xray, [(None, ob)]):
        raise Refusal("xray does not accept this proxy. Check its ID or key, and its other values.")
    return clean, ob


def proxy_link(outdir, disabled, tag, key):
    """One proxy as the link `export` writes for it.

    Found by both: a refresh gives a tag to another proxy, and one server
    offered over two transports has one key.
    """
    for origin, ob, _ in proxy_entries(outdir, disabled):
        if ob["tag"] == tag and proxy_key(ob) == key:
            # your own may come from JSON, with settings a link would lose
            if origin or proxy_forms(ob)["link"]:
                return to_uri(ob)
            raise Refusal("No link can hold all of this proxy's settings. Edit shows them as JSON.")
    raise Refusal("That proxy is no longer there.")


def own_proxy(outdir, disabled, tag):
    for origin, ob, _ in proxy_entries(outdir, disabled):
        if not origin and ob["tag"] == tag:
            return ob
    raise Refusal("That proxy is no longer there.")


def proxy_forms(ob):
    """An outbound as the text to edit: JSON, and a link if one says all of it."""
    ob = {k: v for k, v in unchained(ob).items() if k != "tag"}
    try:
        link = to_uri(ob)
        if link and {k: v for k, v in parse(link, "").items() if k != "tag"} != ob:
            link = None
    except Exception:
        link = None
    return {"link": link or "", "json": json.dumps(ob, indent=2)}


def write_outbounds(path, conf, chain):
    """A proxy file with its outbounds changed, removed when nothing is left in it."""
    if "outbounds" in conf:
        conf = {**conf, "outbounds": [chained(ob, chain) for ob in conf["outbounds"]]}
    there = os.path.exists(path)
    if not conf.get("outbounds") and set(conf) <= {"outbounds"}:
        if there:
            os.remove(path)
        return
    if there and read_conf(path) == conf:     # keep the way you wrote it
        return
    with open(path, "w") as f:
        f.write(json_text(conf))


def change_proxies(outdir, disabled, put, drop, switch, xray):
    """Edit outdir and disabled in place; the page gives it copies.

    drop lists what row_key gives, switch lists {"id", "on"}, and put
    lists {"tag", "name", "form", "text"}, with an empty tag for a new one.
    """
    files = {path: [origin, read_conf(path)] for origin, path in proxy_files(outdir)}
    off = read_disabled(disabled)

    def outbounds(path):
        return files[path][1].setdefault("outbounds", [])

    def confdir_tags():
        tags = {ob.get("tag") for path in files for ob in outbounds(path)}
        for path in glob.glob(os.path.join(outdir, "*.json")):
            if path not in files:
                tags.update(ob.get("tag") for ob in read_conf(path).get("outbounds", []))
        return tags

    def add(origin, ob):
        """Into your own file, or into the first file of its subscription."""
        for path, (found, _) in sorted(files.items()):
            if found == origin:
                return outbounds(path).append(ob)
        path = os.path.join(outdir, MANUAL if not origin else f"50-pool-{origin}-01.json")
        files[path] = [origin, {"outbounds": [ob]}]

    for change in switch:
        key, on = change["id"], change["on"]
        here = [ob for path in files for ob in outbounds(path) if is_proxy(ob)]
        if key not in {proxy_key(ob) for ob in here + [e["outbound"] for e in off]}:
            raise Refusal("A proxy you switched is no longer there. A refresh may have replaced it.")
        if on:
            back = [e for e in off if proxy_key(e["outbound"]) == key]
            off = [e for e in off if e not in back]
            for entry in back:
                ob = entry["outbound"]
                taken = confdir_tags()
                if ob["tag"] in taken:      # its number went to another proxy meanwhile
                    ob["tag"] = next(free_tags(ob["tag"].rsplit("-", 1)[0],
                                               taken | {e["outbound"]["tag"] for e in off}))
                add(entry["from"], ob)
        else:
            for path, (origin, _) in files.items():
                moved = [ob for ob in outbounds(path) if is_proxy(ob) and proxy_key(ob) == key]
                outbounds(path)[:] = [ob for ob in outbounds(path) if ob not in moved]
                off += [{"from": origin, "outbound": ob} for ob in moved]

    # After the switches: one of them may name a proxy that is also removed.
    for path, (origin, _) in files.items():
        outbounds(path)[:] = [ob for ob in outbounds(path) if row_key(origin, ob) not in drop]
    off = [e for e in off if row_key(e["from"], e["outbound"]) not in drop]

    for item in put:
        name, ob = new_proxy(item["form"], item["text"], item["name"], xray)
        if not item["tag"]:
            if ob["tag"] in confdir_tags() | {e["outbound"]["tag"] for e in off}:
                raise Refusal(f"You already have a proxy named {name}.")
            add("", ob)
            continue
        own = [o for path, (origin, _) in files.items() if not origin for o in outbounds(path)]
        own += [e["outbound"] for e in off if not e["from"]]
        old = next((o for o in own if o.get("tag") == item["tag"]), None)
        if old is None:
            raise Refusal("The proxy you edited is no longer there.")
        old.clear()
        old.update(ob, tag=item["tag"])

    chain = read_chain(chain_path(outdir))
    for path, (_, conf) in files.items():
        write_outbounds(path, conf, chain)
    if off or os.path.exists(disabled):
        with open(disabled, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(json_text({"proxies": off}))


# ---- the routing switch and the listed sites --------------------------------
# Shared by init, pool and the web page's helper. The last two edit
# 10-routing.json value by value, so that hand edits stay.

def only(found, what):
    if len(found) != 1:
        raise Refusal(f"{ROUTING} has {'no' if not found else 'more than one'} "
                      f"{what}, so nothing was changed.")
    return found[0]


def switched_rules(conf):
    """The dns-direct rule and the tcp,udp rule, which change together."""
    rules = conf["routing"]["rules"]
    return (only([r for r in rules if r.get("inboundTag") in (["dns-direct"], "dns-direct")],
                 "rule for dns-direct"),
            only([r for r in rules if r.get("network") == "tcp,udp"
                  and set(r) <= {"type", "network", "outboundTag", "balancerTag", "ruleTag"}],
                 "rule for the tcp,udp network"))


def point(conf, rule, through_proxies):
    rule.pop("outboundTag", None)
    rule.pop("balancerTag", None)
    proxies = {"outboundTag": AFTER_TAG} if after_on(conf) else {"balancerTag": "lb"}
    rule.update(proxies if through_proxies else {"outboundTag": "direct"})


def dns_server(conf, tag):
    return only([s for s in conf["dns"]["servers"]
                 if isinstance(s, dict) and s.get("tag") == tag], f"DNS server {tag}")


def sites_rule(conf):
    return only([r for r in conf["routing"]["rules"]
                 if through(r) and "domain" in r
                 and set(r) <= {"type", "domain", "balancerTag", "outboundTag", "ruleTag"}],
                "rule for the listed sites (sub2xray.py init --force writes it)")


def set_sites(conf, sites):
    """The listed sites' rule, and the DNS server scoped to the same list."""
    sites_rule(conf)["domain"] = sites
    proxied = dns_server(conf, "dns-proxied")
    if "domains" in proxied:
        proxied["domains"] = sites


def set_node_names(conf, names):
    """dns-nodes and its rule: there while everything uses the proxies, and
    looked at first, so that no other server is asked for these names."""
    servers, rules = conf["dns"]["servers"], conf["routing"]["rules"]
    direct_rule, rest = switched_rules(conf)
    servers[:] = [s for s in servers if not (isinstance(s, dict) and s.get("tag") == NODES)]
    rules[:] = [r for r in rules if r.get("inboundTag") != [NODES]]
    if through(rest) and names:
        servers.insert(0, {"address": dns_server(conf, "dns-direct")["address"], "tag": NODES,
                           "domains": names, "skipFallback": True, "finalQuery": True})
        rules.insert(rules.index(direct_rule) + 1,
                     {"type": "field", "inboundTag": [NODES], "outboundTag": "direct"})


def node_names(outdir, subs):
    """A matcher for each host name that a proxy or a subscription lives at."""
    hosts = set()
    for path in glob.glob(os.path.join(outdir, "*.json")):
        try:
            with open(path) as f:
                for ob in json.load(f).get("outbounds", []):
                    if ob.get("tag", "").startswith(TAG_PREFIX):
                        hosts.add(server_settings(ob).get("address"))
        except (OSError, ValueError, AttributeError, TypeError, IndexError):
            continue
    try:
        with open(subs) as f:
            for line in f:
                words = line.split()
                if len(words) > 1 and not words[0].startswith("#"):
                    try:
                        hosts.add(urlsplit(words[1]).hostname)
                    except ValueError:
                        pass
    except OSError:
        pass
    names = set()
    for host in hosts:
        host = str(host or "").rstrip(".").lower()
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if host and host != "localhost":
                names.add("full:" + host)
    return sorted(names)


def subscriptions_path(outdir):
    return os.environ.get("REFRESH_SUBS") or os.path.join(
        os.path.dirname(os.path.abspath(outdir)), "subscriptions.txt")


def replace_file(path, text, mode=None):
    """Swap a file's content in one step, keeping its owner and mode. With a
    mode, a file that is not there is made, owned as its folder is."""
    try:
        old = os.stat(path)
        mode = old.st_mode & 0o7777
    except FileNotFoundError:
        if mode is None:
            raise
        old = os.stat(os.path.dirname(path) or ".")
    # Root writes in a folder xray owns: the name must be unguessable, or a
    # planted symlink is followed. Not *.json, so -confdir never reads it.
    fd, new = tempfile.mkstemp(".new", os.path.basename(path) + ".", os.path.dirname(path) or ".")
    try:
        with open(fd, "w") as f:
            os.fchmod(fd, mode)
            if (old.st_uid, old.st_gid) != (os.geteuid(), os.getegid()):
                os.fchown(fd, old.st_uid, old.st_gid)
            f.write(text)
        os.replace(new, path)
    except BaseException:
        os.unlink(new)
        raise


def json_text(obj):
    return json.dumps(obj, indent=2) + "\n"


def sync_node_names(outdir, subs):
    """Keep dns-nodes on the names that are in the pool and subscriptions now."""
    path = os.path.join(outdir, ROUTING)
    try:
        with open(path) as f:
            conf = json.load(f)
        before = json_text(conf)
        set_node_names(conf, node_names(outdir, subs))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        why = e if isinstance(e, Refusal) else f"{path} is not in the expected shape."
        print(f"{NODES} not updated: {why}", file=sys.stderr)
        return
    if json_text(conf) != before:
        replace_file(path, json_text(conf))
        print(f"wrote {path} ({NODES})", file=sys.stderr)


def routing_change(outdir, subs, mode, add, remove):
    """The files a change from the web page would write, as {path: new text}.

    mode is "listed", "all" or "" to leave the switch alone.
    """
    path, listing = os.path.join(outdir, ROUTING), os.path.join(outdir, DOMAINS)
    files = {}
    try:
        with open(path) as f:
            conf = json.load(f)
        before = json_text(conf)
        direct_rule, rest = switched_rules(conf)
        if add or remove:
            if not os.path.exists(listing):
                raise Refusal(f"There is no {DOMAINS} in the confdir, so nothing was "
                              "changed. sub2xray.py init writes it.")
            with open(listing) as f:
                text = f.read()
            lines = [line for line in text.splitlines(keepends=True)
                     if matcher(line) not in remove]
            sites = list(dict.fromkeys(filter(None, map(matcher, lines))))
            new = [site for site in dict.fromkeys(add) if site not in sites]
            kept = "".join(lines)
            if new and kept and not kept.endswith("\n"):
                kept += "\n"
            kept += "".join(site + "\n" for site in new)
            sites += new
            if not sites:
                everything = mode == "all" or (not mode and through(rest))
                raise Refusal("Keep at least one site. The list is used again when you switch back."
                              if everything else
                              "The domain list is empty, so nothing would use the proxies.")
            set_sites(conf, sites)
            if kept != text:
                files[listing] = kept
        if mode == "listed":
            sites_rule(conf)    # without it only Telegram would use the proxies
        if mode:
            for rule in (direct_rule, rest):
                point(conf, rule, mode == "all")
        set_node_names(conf, node_names(outdir, subs))
    except Refusal:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Refusal(f"{ROUTING} or {DOMAINS} could not be read, so nothing was changed.")
    if json_text(conf) != before:
        files[path] = json_text(conf)
    return files


def check_outbounds(outdir):
    """What `xray -test` lets through: a repeated tag silently replaces a proxy,
    and a configuration with no proxy at all passes."""
    tags = []
    for path in sorted(glob.glob(os.path.join(outdir, "*.json"))):
        with open(path) as f:
            tags += [o["tag"] for o in json.load(f).get("outbounds", []) if o.get("tag")]
    for tag in tags:
        if tags.count(tag) > 1:
            raise Refusal(f"Two outbounds share the tag {tag}, so one would silently replace the other.")
    if not any(tag.startswith(TAG_PREFIX) for tag in tags):
        raise Refusal("No proxy would be left on, so every site that uses the proxies would stop loading.")


# Above this many nodes the observatory's load is worth saying out loud. Not a
# limit: a pool grows one subscription at a time and the cost of it is invisible
# until the balancer stops converging, which looks like bad nodes rather than
# too many of them.
PROBE_BUDGET = 200


def interval_seconds(text):
    """'3m' -> 180. Only needed to do arithmetic on what xray was given."""
    try:
        return int(text[:-1]) * {"s": 1, "m": 60, "h": 3600}[text[-1]]
    except (ValueError, KeyError, IndexError):
        return None


def probe_load_note(outdir):
    """Say what the observatory has just been signed up for.

    burstObservatory probes every subject CONCURRENTLY each round and has no
    backoff, so a node that has been dead for a week is still dialled every
    interval. Nothing in xray reports the resulting rate, and the failure mode
    is indirect: probes start timing out under their own weight, leastPing
    never gets a clean round, and the balancer looks like it is full of bad
    nodes rather than too many of them.
    """
    tags = set()
    for f in glob.glob(os.path.join(outdir, "50-pool-*.json")):
        try:
            with open(f) as fh:
                tags.update(o.get("tag", "")
                            for o in json.load(fh).get("outbounds", []))
        except (OSError, ValueError):
            continue          # a half-written pool is not this function's problem
    n = sum(1 for t in tags if t.startswith(TAG_PREFIX))
    if n <= PROBE_BUDGET:
        return
    interval = None
    try:
        with open(os.path.join(outdir, ROUTING)) as fh:
            interval = json.load(fh)["burstObservatory"]["pingConfig"]["interval"]
    except (OSError, ValueError, KeyError):
        pass
    secs = interval_seconds(interval or "")
    say = lambda m: print(m, file=sys.stderr)
    say(f"\nwarning: {n} outbounds now match the observatory selector "
        f"{TAG_PREFIX!r}.")
    if secs:
        say(f"  At interval {interval} that is {n / secs:.1f} probes/sec sustained, "
            f"and {n} concurrent dials every time xray restarts.")
    say("  burst probes every subject at once and never backs off, so a node that "
        "has been\n  dead for a week is dialled again every round. Cut it with any of:")
    say("      ./alive.sh --prune")
    say(f"      sub2xray.py pool --limit {PROBE_BUDGET} ...")
    if secs:
        say(f"      sub2xray.py init --force --probe-interval {max(3, n // 60)}m")


def write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    print(f"wrote {path}", file=sys.stderr)


def write_pool(outdir, pool, outbounds, size):
    """One file per chunk of `size` nodes; 0 means a single file.

    Existing files for this pool are removed first: a subscription that shrank
    would otherwise leave stale chunks behind, and -confdir would merge those
    dead nodes back in with no warning.
    """
    # Read first: a setting that cannot be read must not cost the old files.
    chain = read_chain(chain_path(outdir))
    outbounds = [chained(ob, chain) for ob in outbounds]
    for stale in pool_files(outdir, pool):
        os.remove(stale)
    step = size if size > 0 else max(1, len(outbounds))
    chunks = [outbounds[i:i + step] for i in range(0, len(outbounds), step)]
    for n, chunk in enumerate(chunks, 1):
        # zero-padded: -confdir reads in name order, where "10" sorts before "2"
        write_json(os.path.join(outdir, f"50-pool-{pool}-{n:02d}.json"),
                   {"outbounds": chunk})
    return len(chunks)


# ---- free lists -------------------------------------------------------------

def list_lines(text):
    """(line number, name, url, on, free) of each list in subscriptions.txt. One
    turned off on the page is a "#off name url" line, which everything else
    reads as a comment. A third word "free" marks a free list."""
    found = []
    for i, line in enumerate((text or "").splitlines()):
        words = line.split()
        on = words[:1] != ["#off"]
        words = words if on else words[1:]
        if len(words) > 1 and not words[0].startswith("#"):
            found.append((i, words[0], words[1], on, words[2:3] == ["free"]))
    return found


def free_lists(lines):
    """{name: [url, ...]} of the free lines, and those of the names that a
    subscription has already. Several free lines may share a name."""
    taken = {name for _, name, _, _, free in lines if not free} | {"manual"}
    found = {}
    for _, name, url, _, free in lines:
        if free:
            found.setdefault(name, []).append(url)
    return found, taken & set(found)


def from_mahsa(url):
    """Donors gave these to MahsaNG's users, so they are never published."""
    return "mahsanet/" in url.lower()


def free_path(outdir):
    return os.path.join(os.path.dirname(os.path.abspath(outdir)), FREE)


def read_free(outdir):
    try:
        with open(free_path(outdir)) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_free(outdir, state):
    replace_file(free_path(outdir), json_text(state), 0o600)


def offered_by(files):
    """The proxies in one list's fetched files. A file that is not a list adds
    nothing."""
    texts = []
    for path in files:
        try:
            with open(path, errors="replace") as f:
                text = f.read()
            texts.append(text if "://" in text else b64d(text))
        except (OSError, ValueError):
            print(f"{os.path.basename(path)}: not a list of links", file=sys.stderr)
    text = "\n".join(texts)
    return build(text, "free", empty_ok=True)["outbounds"] if "://" in text else []


def fill(survivors, fresh, limit):
    """Up to limit proxies in all: the survivors first, then from fresh, each
    time for the list that has the fewest. Both are {name: [outbound]}, taken
    from the end."""
    chosen = {name: [] for name in fresh}
    total = 0
    for source in (survivors, fresh):
        left = {name: list(obs) for name, obs in source.items()}
        while total < limit and any(left.values()):
            name = min((n for n in left if left[n]), key=lambda n: len(chosen[n]))
            chosen[name].append(left[name].pop())
            total += 1
    return chosen


def unseen(outbounds, seen, off):
    """Those that are on and whose configuration is not in seen, which grows."""
    found = []
    for ob in leave_out(outbounds, off)[0]:
        if config_id(ob) not in seen:
            seen.add(config_id(ob))
            found.append(ob)
    return found


def free_pools(outdir, subs, prev, got, limit, size, disabled, xray=None):
    """Write the free pools of one refresh and say what it did. prev holds the
    pool files from before the refresh, got is [(name, fetched file)] of every
    list that answered, and a limit of 0 turns the free lists off."""
    with open(subs) as f:
        lines = list_lines(f.read())
    urls, clash = free_lists(lines)
    for name in sorted(clash):
        print(f"free list {name} skipped: a subscription has that name", file=sys.stderr)
    on = {name for _, name, _, used, free in lines if free and used} - clash
    names = [name for name in urls if name in on and limit > 0]
    # Mahsa's first, so that what it shares with another list counts as its own.
    names.sort(key=lambda name: not any(map(from_mahsa, urls[name])))
    files = {}
    for name, path in got:
        files.setdefault(name, []).append(path)
    private = {name for _, name, url, _, _ in lines if from_mahsa(url)}
    offered = {name: offered_by(files.get(name, [])) for name in set(names) | private}
    before = {name: [ob for path in pool_files(prev, name)
                     for ob in read_conf(path).get("outbounds", [])]
              for name in set(names) | private} if prev else {}

    # Saved before any pool is written: none may hold one that is not withheld yet.
    # Never forgotten: another list can still offer what Mahsa's has moved on from.
    withheld = set(read_free(outdir).get("withheld", []))
    withheld |= {proxy_key(ob) for name in private
                 for ob in offered[name] + before.get(name, [])}
    state = {"withheld": sorted(withheld), "offered": {n: len(offered[n]) for n in names}}
    save_free(outdir, state)

    for name in set(urls) - clash:
        for path in pool_files(outdir, name):
            os.remove(path)
    off = read_disabled(disabled)
    # What a subscription or your own proxies have is not taken a second time.
    seen = {config_id(ob) for _, ob, _ in proxy_entries(outdir, disabled)}
    survivors = {name: unseen(before.get(name, []), seen, off) for name in names}
    fresh = {name: unseen(offered[name], seen, off) for name in names}
    for obs in [*survivors.values(), *fresh.values()]:
        random.shuffle(obs)
    while True:
        chosen = fill(survivors, fresh, limit)
        picked = [(name, ob) for name, obs in chosen.items() for ob in obs]
        for n, (_, ob) in enumerate(picked):
            ob["tag"] = f"{TAG_PREFIX}-free-{n}"
        refused = {config_id(ob) for _, ob in
                   (refused_by_xray(xray, picked) if xray and picked else [])}
        if not refused:
            break
        print(f"skipped {len(refused)} free node(s) the installed xray refuses",
              file=sys.stderr)
        for pool in (survivors, fresh):
            for name in pool:
                pool[name] = [ob for ob in pool[name] if config_id(ob) not in refused]

    old = {config_id(ob) for obs in survivors.values() for ob in obs}
    kept = total = 0
    for name, obs in chosen.items():
        if obs:
            retag(obs, name, off)
            write_pool(outdir, name, obs, size)
        kept += sum(config_id(ob) in old for ob in obs)
        total += len(obs)
    save_free(outdir, dict(state, tried=total))
    return f"free: kept {kept} that answered, added {total - kept} new, {total} in total" if names else ""


def free_settled(outdir):
    """Note how many of the free proxies were left when the refresh settled."""
    state = read_free(outdir)
    if not state.get("tried"):
        return
    names = set(state.get("offered", {}))
    left = sum(len(read_conf(path).get("outbounds", []))
               for name, path in proxy_files(outdir) if name in names)
    save_free(outdir, dict(state, answered=left, at=int(time.time())))


def export_uris(outdir, name=None):
    """The pool files, back as a URI list. Order follows the tags.

    What is in the pool files is what xray is dialling, so after a prune this
    is the set of nodes that survived it - alive.sh deletes the dead ones from
    exactly these files. No aliveness is judged here; the confdir is.

    Deduped by config_id, which is what `pool` deduped on: the same node
    reached from two subscriptions parses into two tags and two
    different-looking URIs, and whoever imports this list would then probe it
    twice. Keyed on the configuration rather than the server, so one host
    offered over two transports stays two entries - the observatory has just
    confirmed that both of them answer.
    """
    uris, seen, unconvertible, duplicates = [], {}, [], []
    # A state that cannot be read stops the export rather than publish everything.
    withheld, held = set(read_free(outdir).get("withheld", [])), 0
    for path in (pool_files(outdir, name) if name else
                 sorted(glob.glob(os.path.join(outdir, "50-pool-*.json")))):
        try:
            with open(path) as f:
                outbounds = json.load(f).get("outbounds", [])
        except (OSError, ValueError) as e:
            print(f"{path}: {e}", file=sys.stderr)
            continue
        for ob in outbounds:
            try:
                if withheld and proxy_key(ob) in withheld:
                    held += 1
                    continue
                uri = to_uri(ob)
            except (KeyError, IndexError, TypeError) as e:
                unconvertible.append(f"{ob.get('tag', '?')} - {e}")
                continue
            if uri is None:
                unconvertible.append(
                    f"{ob.get('tag', '?')} - no URI form for protocol "
                    f"{ob.get('protocol', '?')!r}")
                continue
            ident = config_id(ob)
            if ident in seen:
                duplicates.append(f"{ob.get('tag', '?')} is {seen[ident]}")
                continue
            seen[ident] = ob.get("tag", "?")
            uris.append(uri)
    # Named, like every other skip in this file. A list that quietly comes back
    # short is the failure mode the whole tool is written against - and the
    # dedupe is the one that surprises, because the count can collapse without
    # anything being wrong. Duplicates SHARE FATE through a prune: six tags for
    # one server all answer or all fail together, so the survivors of a prune
    # are far more duplicated than the subscription they came from.
    for why in unconvertible:
        print(f"not exported: {why}", file=sys.stderr)
    if held:
        print(f"not exported: {held} node(s) from Mahsa's lists", file=sys.stderr)
    if duplicates:
        print(f"deduped {len(duplicates)} node(s) - identical configuration "
              f"to one already exported:", file=sys.stderr)
        for why in duplicates:
            print(f"  {why}", file=sys.stderr)
    return uris


def read_vless_id(path):
    """The uuid already in 00-inbounds.json, so that a rerun does not roll it.

    It is a credential, and changing it does not break the inbound in any
    visible way: the port stays open, the listener stays up, and every device
    holding the old one is simply refused. So it is minted exactly once, on the
    init that first turns the inbound on, and read back by every init after
    that - including `--force`, which regenerates the file around it.

    Returns None when there is nothing to reuse, and the caller mints one.
    """
    try:
        with open(path) as f:
            for i in json.load(f).get("inbounds", []):
                if i.get("tag") == "inbound-external":
                    return i["settings"]["clients"][0]["id"]
    except (OSError, ValueError, KeyError, IndexError):
        pass          # absent, not json, or not that shape: nothing to reuse
    return None


def write_scaffold(outdir, probe_interval, mode, domains, inbound, force,
                   strategy="leastPing"):
    """Create the hand-editable files, but never clobber edits by default."""
    inbound = dict(inbound)
    if inbound["vless"] and not inbound.get("vless_id"):
        inbound["vless_id"] = (read_vless_id(os.path.join(outdir, INBOUNDS))
                               or str(uuid.uuid4()))
    inbound.setdefault("vless_id", "")
    for name, conf in ((INBOUNDS, inbounds_conf(**inbound)),
                       (ROUTING, routing_conf(probe_interval, mode, domains,
                                              strategy))):
        path = os.path.join(outdir, name)
        if os.path.exists(path) and not force:
            print(f"kept   {path} (--force to rewrite)", file=sys.stderr)
        else:
            write_json(path, conf)
            if name == ROUTING:
                chain = read_chain(chain_path(outdir))
                if any(chain[side] != "off" for side in LINKS):
                    apply_chain(outdir, chain)      # the new rules, as the chain has them
                sync_node_names(outdir, subscriptions_path(outdir))


def _selftest():
    v = parse("vless://uid@ex.com:443?type=ws&security=tls&sni=h.com&host=h.com&path=%2Fp&fp=chrome#n", "prox-1")
    assert v["settings"]["address"] == "ex.com"
    assert v["settings"]["id"] == "uid"
    assert v["streamSettings"]["wsSettings"]["path"] == "/p"
    assert v["streamSettings"]["wsSettings"]["host"] == "h.com"
    assert "headers" not in v["streamSettings"]["wsSettings"], \
        "headers.Host is deprecated and warns once per outbound"
    # ...but a pool file written before the migration still exports its host
    old = {"tag": "t", "protocol": "vless",
           "settings": {"vnext": [{"address": "a.com", "port": 443,
                                   "users": [{"id": "u"}]}]},
           "streamSettings": {"network": "ws", "security": "none",
                              "wsSettings": {"path": "/p",
                                             "headers": {"Host": "old.example"}}}}
    assert "host=old.example" in to_uri(old), to_uri(old)
    assert v["streamSettings"]["tlsSettings"]["serverName"] == "h.com"
    raw = "eyJhZGQiOiJleC5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiJ1aWQiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJob3N0IjoiaC5jb20iLCJwYXRoIjoiLyIsInRscyI6InRscyJ9"
    m = parse("vmess://" + raw, "prox-2")
    assert m["settings"]["address"] == "ex.com"
    assert m["streamSettings"]["security"] == "tls"
    # a #fragment is not part of the base64 payload; it used to break the decode
    assert parse("vmess://" + raw + "#Frankfurt", "prox-2") == m
    t = parse("trojan://p%40ss@ex.com:443?type=ws&security=tls&sni=h.com&path=%2Fp#n", "prox-3")
    assert t["protocol"] == "trojan"
    assert t["settings"]["password"] == "p@ss"
    assert t["settings"]["address"] == "ex.com"
    assert t["streamSettings"]["wsSettings"]["path"] == "/p"
    # Trojan with + and / in password (confuses urlparse's / handling)
    t2 = parse("trojan://ZcV1AKzS1KPuLXOvW3RXr+HFldso5hZoaMpZ/qbeEW4=@130.185.122.106:2053?security=tls&fp=chrome#DE",
               "prox-t2")
    assert t2["protocol"] == "trojan"
    assert t2["settings"]["password"] == "ZcV1AKzS1KPuLXOvW3RXr+HFldso5hZoaMpZ/qbeEW4="
    assert t2["settings"]["address"] == "130.185.122.106"
    assert t2["settings"]["port"] == 2053
    # @ in password (userinfo before last @)
    t3 = parse("trojan://!str18844@zxcvbn@os-tr-2.cats22.net:443#JP", "prox-t3")
    assert t3["settings"]["password"] == "!str18844@zxcvbn"
    assert t3["settings"]["address"] == "os-tr-2.cats22.net"
    # Legacy XTLS removed in Xray 5.x: security=xtls -> security=tls
    t4 = parse("trojan://pw@host.com:443?flow=xtls-rprx-direct&security=xtls#test", "prox-t4")
    assert t4["streamSettings"]["security"] == "tls"
    # vless with legacy XTLS
    v2 = parse("vless://uid@host.com:443?security=xtls#v", "prox-v2")
    assert v2["streamSettings"]["security"] == "tls"
    # reality without pbk is refused (Xray will fail with empty password)
    try:
        parse("trojan://pw@host.com:443?security=reality&sni=s.com#broken", "prox-rb")
        assert False, "should have been refused"
    except ValueError as e:
        assert "reality without public key" in str(e)
    try:
        parse("vless://uid@host.com:443?security=reality&sni=s.com#broken", "prox-vb")
        assert False, "should have been refused"
    except ValueError as e:
        assert "reality without public key" in str(e)
    # reality WITH pbk is fine
    vr = parse("vless://uid@host.com:443?security=reality&pbk=abc123&sni=s.com#ok", "prox-vr")
    assert vr["streamSettings"]["security"] == "reality"
    assert vr["streamSettings"]["realitySettings"]["publicKey"] == "abc123"

    # ss:// in all three shapes. SIP002 base64 userinfo, SIP002 plain (what the
    # 2022 ciphers use), and the legacy all-in-one-blob form.
    sip = "ss://" + base64.b64encode(b"aes-256-gcm:sspw").decode() + "@s.com:8388#n"
    for u in (sip,
              "ss://2022-blake3-aes-256-gcm:sspw@s.com:8388#n",
              "ss://" + base64.b64encode(b"aes-256-gcm:sspw@s.com:8388").decode() + "#n"):
        o = parse(u, "prox-s")
        assert o["protocol"] == "shadowsocks", u
        srv = o["settings"]
        assert (srv["address"], srv["port"], srv["password"]) == ("s.com", 8388, "sspw"), u
        # sockopt and NOTHING else. Naming a security here would make xray
        # negotiate TLS and every ss node would fail - but omitting the block
        # altogether is what left ss dials unmarked and looping through tproxy.
        assert o["streamSettings"] == {"sockopt": {"mark": FWMARK}}, u
        assert "security" not in o["streamSettings"], u
    assert parse(sip, "t")["settings"]["method"] == "aes-256-gcm"
    # Mahsa's open lists percent-encode the padding.
    for link, password in (("ss://YWVzLTI1Ni1nY206c3Nwdzg%3D@s.com:8388#n", "sspw8"),
                           ("ss://YWVzLTI1Ni1nY206c3Nwdw%3D%3D@s.com:8388#n", "sspw"),
                           ("ss://YWVzLTI1Ni1nY206c3Nwdzc4QHMuY29tOjgzODg%3D#n", "sspw78")):
        assert parse(link, "t")["settings"] == {
            "address": "s.com", "port": 8388, "method": "aes-256-gcm", "password": password}, link
    # 2022 ciphers with 4 base64 keys - colons separate the keys in both the
    # URI and the JSON; Xray's client splits on ':' to get the per-user keys.
    k1 = base64.b64encode(b"\x00" * 32).decode()   # 44 chars
    k2 = base64.b64encode(b"\x01" * 32).decode()
    k3 = base64.b64encode(b"\x02" * 32).decode()
    k4 = base64.b64encode(b"\x03" * 32).decode()
    uri_2022 = f"ss://2022-blake3-aes-256-gcm:{k1}:{k2}:{k3}:{k4}@x.com:443#four"
    o2 = parse(uri_2022, "prox-2k")
    assert o2["protocol"] == "shadowsocks"
    assert o2["settings"]["password"] == f"{k1}:{k2}:{k3}:{k4}"
    # URL-encoded 2022 key: %3D -> =, %2F -> /, %2B -> +
    ek1 = base64.b64encode(b"\x00\xff\x00\xff" * 8).decode()  # contains + and /
    u1 = ek1.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    uri_2022e = f"ss://2022-blake3-chacha20-poly1305:{u1}@x.com:443#enc"
    o3 = parse(uri_2022e, "prox-enc")
    assert o3["protocol"] == "shadowsocks"
    pwd = o3["settings"]["password"]
    assert pwd == ek1, f"expected {ek1!r}, got {pwd!r}"
    # node_id must key on ss the same way it keys on vless, or nothing downstream
    # can identify one
    assert node_id(parse(sip, "t")) == "s.com:8388:sspw"
    # ...and on hysteria, whose password sits in the transport
    assert node_id(parse("hysteria2://hpw@h.example:8443", "t")) == "h.example:8443:hpw"

    # refused, loudly, rather than handed to xray to fail on later
    for bad, why in (("ss://" + base64.b64encode(b"aes-256-cfb:p").decode() + "@s.com:8388", "method"),
                     ("ss://" + base64.b64encode(b"aes-256-gcm:p").decode() + "@s.com:8388?plugin=v2ray-plugin", "plugin")):
        try:
            parse(bad, "t"); assert False, f"{why} should have been refused"
        except ValueError:
            pass

    # hysteria2, which xray registers as protocol "hysteria" with version 2 -
    # there is no "hysteria2" config id. The password belongs to the transport:
    # in `settings` xray ignores it and every node fails authentication.
    h = parse("hysteria2://p%40ss@h.example:8443?sni=a.b&insecure=1#Oslo", "prox-h")
    assert h["protocol"] == "hysteria"
    assert h["settings"] == {"version": 2, "address": "h.example", "port": 8443}
    assert h["streamSettings"] == {
        "network": "hysteria", "security": "tls",
        "hysteriaSettings": {"version": 2, "auth": "p@ss"},
        "tlsSettings": {"serverName": "a.b"},
        "sockopt": {"mark": FWMARK}}, h["streamSettings"]
    # a server that authenticates by user name expects "user:password"
    hu = parse("hysteria2://user:pw@h.example:443", "t")["streamSettings"]
    assert hu["hysteriaSettings"]["auth"] == "user:pw"
    assert hu["tlsSettings"]["serverName"] == "h.example"
    ho = parse("hysteria2://pw@h.example:443?obfs=salamander&obfs-password=ob", "t")
    assert ho["streamSettings"]["finalmask"] == {
        "udp": [{"type": "salamander", "settings": {"password": "ob"}}]}
    try:
        parse("hysteria2://pw@h.example:443?obfs=gecko&obfs-password=ob", "t")
        assert False, "an obfuscation this cannot configure should be refused"
    except ValueError as e:
        assert "obfs" in str(e), e
    # Current xray refuses the nested "vnext" and "servers", so a node is written
    # flat. A pool file from before that still exports the same node.
    tls_tcp = {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.com"}}
    for proto, ss, nested, flat in (
        ("vless", tls_tcp,
         {"vnext": [{"address": "a.com", "port": 443,
                     "users": [{"id": "u", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
         {"address": "a.com", "port": 443, "id": "u", "encryption": "none",
          "flow": "xtls-rprx-vision"}),
        ("vmess", tls_tcp,
         {"vnext": [{"address": "a.com", "port": 443,
                     "users": [{"id": "u", "alterId": 0, "security": "auto"}]}]},
         {"address": "a.com", "port": 443, "id": "u", "alterId": 0, "security": "auto"}),
        ("trojan", tls_tcp,
         {"servers": [{"address": "a.com", "port": 443, "password": "p"}]},
         {"address": "a.com", "port": 443, "password": "p"}),
        ("shadowsocks", {},
         {"servers": [{"address": "a.com", "port": 443, "method": "aes-256-gcm", "password": "p"}]},
         {"address": "a.com", "port": 443, "method": "aes-256-gcm", "password": "p"}),
    ):
        old = {"tag": "t", "protocol": proto, "settings": nested, "streamSettings": ss}
        assert parse(to_uri(old), "t")["settings"] == flat, (proto, to_uri(old))
        assert to_uri({**old, "settings": flat}) == to_uri(old), proto
    # ...and so does one from before the hysteria2 password moved
    assert "hysteria2://old%40pw@h.example:443" in to_uri(
        {"tag": "t", "protocol": "hysteria", "streamSettings": {"network": "hysteria"},
         "settings": {"version": 2, "address": "h.example", "port": 443, "password": "old@pw"}})
    assert "hy2://" and parse("hy2://pw@h.example:443", "t")["protocol"] == "hysteria"
    # ⚠ A hysteria outbound with no address PANICS xray on load rather than
    # failing -test, so one malformed entry would take the service down. Refuse
    # it here or nothing downstream gets the chance.
    for bad in ("hysteria2://pw@:443", "hysteria://pw@h.example:443"):
        try:
            parse(bad, "t"); assert False, f"{bad} should have been refused"
        except ValueError:
            pass

    # asked for: a phone's SOCKS proxy, added by the link its app gives, where
    # "Og" is base64 for an empty user and password
    phone = parse("socks://Og@192.168.1.20:20808#phone", "prox-s5")
    assert phone == {"tag": "prox-s5", "protocol": "socks",
                     "settings": {"address": "192.168.1.20", "port": 20808},
                     "streamSettings": {"sockopt": {"mark": FWMARK}}}, phone
    assert to_uri(phone) == "socks://Og@192.168.1.20:20808#prox-s5", to_uri(phone)
    for userinfo in ("Og==@", "Og%3D%3D@", ":@", "@", ""):
        assert parse(f"socks://{userinfo}192.168.1.20:20808", "prox-s5") == phone, userinfo
    # the base64 of "me:p>?:w~~", in both alphabets, and the same in the clear
    for userinfo in ("bWU6cD4/Ond+fg==", "bWU6cD4_Ond-fg", "me:p%3E%3F%3Aw~~"):
        st = parse(f"socks://{userinfo}@s.example:1080", "t")["settings"]
        assert st == {"address": "s.example", "port": 1080, "user": "me", "pass": "p>?:w~~"}, st

    # ---- links current xray refuses never reach the confdir --------------
    # One of them stops xray from loading every pool, not just its own node.
    tls = "vless://u@a.com:443?security=tls"
    for bad, why in (
        ("vless://u@a.com:443", "without TLS"),
        ("vless://u@8.8.8.8:443?type=ws&path=%2Fp", "without TLS"),
        ("vless://u@100.64.0.1:443", "without TLS"),      # shared, not private, to xray
        ("trojan://p@a.com:443?security=none", "without TLS"),
        ("ss://" + base64.b64encode(b"none:p").decode() + "@s.com:8388", "method"),
        ("ss://" + base64.b64encode(b"plain:p").decode() + "@s.com:8388", "method"),
        (tls + "&type=quic", "unknown transport"),
        ("vless://u@a.com:443?security=reality&pbk=k&type=ws", "REALITY"),
        ("trojan://p@a.com:443?security=reality&pbk=k&type=kcp", "REALITY"),
    ):
        try:
            parse(bad, "t"); assert False, f"{bad} should have been refused"
        except ValueError as e:
            assert why in str(e), f"{bad}: {e}"
    # ...while plain text stays allowed to a private address, or under VLESS encryption
    for ok in ("vless://u@192.168.1.5:80", "vless://u@[fd00::1]:80", "vless://u@127.0.0.1:80",
               "vless://u@a.com:443?encryption=mlkem768x25519plus.native.0rtt.key",
               "trojan://p@10.1.2.3:443?security=none"):
        assert parse(ok, "t")["streamSettings"]["security"] == "none", ok
    # h2 is the same removed transport as http, and becomes xhttp the same way
    assert parse(tls + "&type=h2&path=%2Fp", "t")["streamSettings"]["network"] == "xhttp"
    hup = parse(tls + "&type=httpupgrade&path=%2Fu&host=h.com", "t")["streamSettings"]
    assert hup["httpupgradeSettings"] == {"path": "/u", "host": "h.com"}, hup

    # ---- a path xray cannot put in a URL is refused, not emitted --------
    # A path that cannot go in a URL is a node that can never connect, and
    # nothing downstream reports it, so it is refused here and named.
    assert url_path("/api/v1") == "/api/v1"
    assert url_path("/a%2Fb") == "/a%2Fb"          # a VALID escape is fine
    for bad in ("/a%zz", "/a%2", "/a%"):           # url.Parse: invalid escape
        try:
            url_path(bad); assert False, f"{bad} should have been refused"
        except ValueError as e:
            assert "percent-escape" in str(e), e
    try:
        url_path("/a\tb"); assert False, "a control character should be refused"
    except ValueError as e:
        assert "control character" in str(e), e
    # A missing leading slash is repaired, not refused: every client does this
    # and refusing it threw away otherwise-valid nodes by the hundred.
    assert url_path("noslash") == "/noslash"
    assert url_path("?ed=2048") == "/?ed=2048"
    assert url_path("/keep") == "/keep"

    # ---- an XHTTP host that is no ASCII host name is refused -------------
    # Xray passes such a node in its test, and can then die at the first probe.
    def xhttp_host(server, query):
        return parse(f"vless://u@{server}:443?security=tls&type=xhttp&{urlencode(query)}",
                     "t")["streamSettings"]["xhttpSettings"]["host"]
    # A server known only by its address is a good node.
    assert xhttp_host("192.0.2.1", {}) == "192.0.2.1"
    assert xhttp_host("[2001:db8::1]", {}) == "[2001:db8::1]"
    assert xhttp_host("[fe80::1%25eth0]", {}) == "[fe80::1]"
    for ok in ("cdn.example", "cdn.example:8443", "a_b.example.", "a.example,b.example",
               "xn--bcher-kva.example", "[2001:db8::1]:8443"):
        assert xhttp_host("192.0.2.1", {"host": ok}) == ok
    for bad in ("@channel", "cdn.example ", "https://cdn.example/", "cdn.example:443:443",
                "cdn.example:https", "[cdn.example]", "a[2001:db8::1]",
                "[2001:db8::1]:https", "[2001:db8::1]a",
                *(f"cdn{c}example" for c in "\0\t\x7f#/?\\^`{|}é\ufffd\U0001f600")):
        for field in ("host", "sni"):
            try:
                xhttp_host("192.0.2.1", {field: bad}); assert False, f"{field} {bad!r}"
            except Refusal as e:
                assert "host" in str(e), e

    # ⚠ security is whitelisted, because an unknown value there is not one bad
    # node - xray refuses the entire confdir over it, so every pool goes down
    # together. `security=false` is the one that actually turned up in a
    # subscription and took the whole config with it.
    assert security_type("false", "vless") == "none"
    assert security_type("", "vless") == "none"
    assert security_type("none", "vless") == "none"
    assert security_type("xtls", "vless") == "tls"      # removed in Xray 5.x
    assert security_type("TLS", "vless") == "tls"
    assert security_type("reality", "vless") == "reality"
    for bad in ("wireguard", "tls13", "yes"):
        try:
            security_type(bad, "vless"); assert False, f"{bad} should be refused"
        except ValueError as e:
            assert "unknown security" in str(e), e
    # ...and it is refused at the parser, so the node is skipped and named
    # rather than reaching a config file that will not load.
    try:
        parse("vless://u@10.0.0.1:443?security=false&type=tcp", "t")
    except ValueError as e:
        assert False, f"security=false must normalise, not raise: {e}"
    assert parse("vless://u@10.0.0.1:443?security=false", "t") \
        ["streamSettings"]["security"] == "none"
    try:
        parse("vless://u@a.com:443?security=wireguard", "t")
        assert False, "an unknown security should be refused"
    except ValueError as e:
        assert "unknown security" in str(e), e
    # ...and the refusal reaches build(), which names it rather than emitting it
    buf, old = io.StringIO(), sys.stderr
    sys.stderr = buf
    try:
        kept = build("vless://u@a.com:443?security=tls&type=ws&path=%2Fa%25zz#bad\n"
                     "vless://u@b.com:443?security=tls&type=ws&path=%2Fok#good", "p")["outbounds"]
    finally:
        sys.stderr = old
    assert [o["settings"]["address"] for o in kept] == ["b.com"], kept
    assert "percent-escape" in buf.getvalue(), buf.getvalue()

    # ⚠ parse_qs ALREADY decodes. A second unquote decoded again, turning
    # %2520 into a literal space and %25zz into an invalid escape - the parser
    # was corrupting paths that had arrived perfectly well formed.
    once = parse("vless://u@a.com:443?security=tls&type=ws&path=%2Fa%2520b", "t")
    assert once["streamSettings"]["wsSettings"]["path"] == "/a%20b", \
        "the path was decoded twice; %2520 became a literal space"
    # ...and one that decodes to something without a leading slash gets the
    # slash put back, with its escape left exactly as it arrived - repairing
    # the shape must not turn into decoding it a second time.
    twice = parse("vless://u@a.com:443?security=tls&type=ws&path=%252Fa", "t")
    assert twice["streamSettings"]["wsSettings"]["path"] == "/%2Fa", twice

    # splithttp is xhttp's old name. Left alone it matched no branch in
    # stream() and the node went out with no transport settings at all.
    # splithttp is xhttp's old name, and must reach the same settings block
    sp = parse("vless://u@a.com:443?security=tls&type=splithttp&path=%2Fp&host=h.com", "t")
    assert sp["streamSettings"]["network"] == "xhttp", sp["streamSettings"]
    assert sp["streamSettings"]["xhttpSettings"]["path"] == "/p"

    # ---- dedupe keys on the CONFIGURATION, not the server ---------------
    # Same host, same credential, different transport. node_id cannot tell
    # these apart and config_id must, because only one of them may work and
    # nothing has probed either of them yet.
    same_server = parse("vless://u@a.com:443?security=tls", "t")
    other_transport = parse("vless://u@a.com:443?type=ws&security=tls", "t")
    assert node_id(same_server) == node_id(other_transport)
    assert config_id(same_server) != config_id(other_transport)
    # the tag is excluded, or nothing would ever dedupe: tags are positional
    a1, a2 = (parse("vless://u@a.com:443?security=tls", t) for t in ("prox-x-1", "prox-x-9"))
    assert config_id(a1) == config_id(a2)

    buf, old = io.StringIO(), sys.stderr
    sys.stderr = buf
    try:
        deduped = build("\n".join([
            "vless://u@a.com:443?security=tls#one",
            "vless://u@a.com:443?security=tls#two",          # identical, dropped
            "vless://u@a.com:443?type=ws&security=tls#three",  # NOT a duplicate
        ]), "d")["outbounds"]
    finally:
        sys.stderr = old
    assert [o["tag"] for o in deduped] == ["prox-d-1", "prox-d-2"], deduped
    assert deduped[1]["streamSettings"]["network"] == "ws", "a distinct config was dropped"
    assert "deduped 1 repeated node(s); 2 distinct" in buf.getvalue(), buf.getvalue()
    # tags stay contiguous: a gap would not break xray, but the pool file would
    # stop matching what the count says it holds
    assert [o["tag"] for o in build("trojan://p@a.com:443\ntrojan://p@a.com:443\n"
                                    "trojan://p@b.com:443", "d")["outbounds"]] \
        == ["prox-d-1", "prox-d-2"]

    # ---- to_uri is the inverse of parse ---------------------------------
    # The pool files are the only record of a node, so a field lost on the way
    # back out is a node that silently stops working wherever it is imported.
    # Compare the OUTBOUND rather than the string: what matters is that xray,
    # and whatever reads the export, are handed the same node.
    for u in (
        "vless://uid@ex.com:443?type=ws&security=tls&sni=h.com&host=h.com&path=%2Fp&fp=chrome#n",
        "vless://uid@ex.com:443?security=reality&pbk=k&sid=ab&fp=firefox&flow=xtls-rprx-vision#n",
        "vless://uid@ex.com:8443?type=grpc&security=tls&serviceName=svc&sni=h.com#n",
        "vless://uid@10.0.0.1:80#no-tls-at-all",
        "vless://uid@ex.com:443?type=httpupgrade&security=tls&sni=h.com&host=h.com&path=%2Fu#n",
        "vless://uid@[2001:db8::1]:443?security=tls&sni=h.com#v6",
        "trojan://p%40ss@ex.com:443?type=ws&security=tls&sni=h.com&path=%2Fp#n",
        "trojan://ZcV1AKzS1KPuLXOvW3RXr+HFldso5hZoaMpZ/qbeEW4=@1.2.3.4:2053?security=tls&fp=chrome#DE",
        "trojan://p@[2001:db8::1]:443#v6",
        "vmess://" + raw,
        sip,
        f"ss://2022-blake3-aes-256-gcm:{k1}:{k2}@s.com:8388#keys",
        "hysteria2://p%40ss@h.example:8443?sni=a.b#Oslo",
        "hysteria2://user:p%40ss@h.example:8443?obfs=salamander&obfs-password=o%2Bb#Oslo",
        "socks://Og@192.168.1.20:20808#phone",
        "socks://bWU6cD4_Ond-fg@[2001:db8::1]:1080#v6",
    ):
        ob = parse(u, "prox-rt-1")
        back = to_uri(ob)
        assert parse(back, "prox-rt-1") == ob, f"{u}\n  -> {back}\n  {parse(back, 'prox-rt-1')}\n  {ob}"
    # An outbound with no URI form is named, never dropped in silence
    assert to_uri({"tag": "direct", "protocol": "freedom", "settings": {}}) is None

    uris = "\n".join([
        "vless://u1@a.com:443?security=reality&pbk=k&sid=1#Berlin",
        "vless://u2@b.com:443?security=reality&pbk=k&sid=2#Munich",
        "trojan://p@c.com:443?security=tls#Amsterdam",
        "ss://" + base64.b64encode(b"aes-256-gcm:sspw").decode() + "@d.com:8388#Oslo",
        "hysteria2://hpw@e.com:443#Reykjavik",
        "hysteria://old@f.com:443#v1-unsupported",
    ])
    # curl returns base64, often line-wrapped; the padding math must survive newlines
    blob = base64.b64encode(uris.encode()).decode()
    assert b64d("\n".join(blob[i:i + 70] for i in range(0, len(blob), 70))) == uris
    assert build(blob, "de")["outbounds"] == build(uris, "de")["outbounds"]

    # The skip must be VISIBLE. A subscription that quietly halves is
    # indistinguishable from one full of dead nodes, and the alive-count would
    # then be measured against a pool that lost members without saying so.
    buf, old = io.StringIO(), sys.stderr
    sys.stderr = buf
    try:
        build(uris, "de")
    finally:
        sys.stderr = old
    noise = buf.getvalue()
    assert "skipped 1 hysteria node(s)" in noise, noise
    # ...and a scheme with more failures than SKIP_NAMES is counted in full
    # but named only up to the cap, or one aggregator's ~900 mislabelled lines
    # bury everything the cycle actually did.
    many = "\n".join(f"ss://{'z' * 20}@h{i}.example:443" for i in range(40))
    buf2, old2 = io.StringIO(), sys.stderr
    sys.stderr = buf2
    try:
        try:
            build(many, "de")
        except SystemExit:
            pass
    finally:
        sys.stderr = old2
    n2 = buf2.getvalue()
    assert "skipped 40 ss node(s)" in n2, n2          # the count is exact
    assert n2.count("h0.example") == 1, n2            # ...the first few named
    assert "...and 35 more, not listed" in n2, n2     # ...and the rest are not
    assert n2.count("example:443") == SKIP_NAMES, n2
    assert "f.com:443" in noise, noise          # named, not just counted
    assert "only speaks version 2" in noise, noise
    # The journal gets the address and the reason, and no other part of a link,
    # encoded or not: the rest is a credential.
    def b64(text): return base64.b64encode(text.encode()).decode()
    hidden = {
        "vmess://" + b64('{"add": "v.com", "port": 443, "id": "uid", "net": "quic"}'):
            "v.com:443 - vmess unknown transport: 'quic'",
        "ss://" + b64("none:pw/@s.com:8388") + "#old":
            "s.com:8388 - ss method 'none' is not in xray-core",
        "ss://" + b64("pw") + "@s.com:8388": "s.com:8388 - ss link without method:password",
        "ss://" + b64("\x01p:w") + "@s.com:8388": "s.com:8388 - ss link without method:password",
        "ss://" + b64("aes-256-gcm:12345"): "address unreadable - ss link without method:password",
        "vless://uid@h.com:99999?security=tls": "h.com:99999 - malformed link",
        "vless://uid\uff1ax@h.com:443?security=tls": "h.com:443 - malformed link",
        "vless://uid:443?security=none":
            "address unreadable - vless without TLS: xray allows it only to a private IP",
        "vless://uid@p.com:443?security=tls&type=ws&path=/pw%25zz":
            "p.com:443 - path has an invalid percent-escape",
        "vless://uid@p.com:443?security=tls&type=ws&path=/pw%07":
            "p.com:443 - path has a control character",
        "hysteria2://user:pw/x@h.com:443": "h.com:443 - malformed link",
        "hysteria2://user:pw": "address unreadable - malformed link",
        "hysteria://h.com:443?auth=pw":
            "h.com:443 - hysteria v1: xray's hysteria outbound only speaks version 2",
        "trojan://pw@[2001:db8::1]:80?security=none&path=/@x":
            "[2001:db8::1]:80 - trojan without TLS: xray allows it only to a private IP",
        "socks://Og@:1080": ":1080 - socks address is not host:port",
        "socks://me:pw": "address unreadable - socks address is not host:port",
        "socks://" + b64("me") + "@s.com:1080": "s.com:1080 - socks sign-in is not user:password",
        "ssr://" + b64("r.com:1:pw"): "address unreadable - no ssr outbound exists in xray-core",
    }
    buf3, old3 = io.StringIO(), sys.stderr
    sys.stderr = buf3
    try:
        build("\n".join([*hidden, "hy2://hpw@e.com:443"]), "de")
    finally:
        sys.stderr = old3
    named = [w[2:] for w in buf3.getvalue().splitlines() if w.startswith("  ")]
    assert sorted(named) == sorted(hidden.values()), named

    a, b = build(uris, "de"), build(uris, "nl")
    # pool file carries outbounds and nothing else
    assert list(a) == ["outbounds"]
    assert [o["tag"] for o in a["outbounds"]] == ["prox-de-1", "prox-de-2", "prox-de-3",
                                                  "prox-de-4", "prox-de-5"]
    # every tag is reachable by the single selector in 10-routing.json
    assert all(o["tag"].startswith(TAG_PREFIX) for o in a["outbounds"])
    # two pools must never collide: -confdir silently overwrites a duplicate tag
    assert not ({o["tag"] for o in a["outbounds"]} & {o["tag"] for o in b["outbounds"]})

    # --limit samples, it does not truncate. Seeded, so this is deterministic:
    # the point being pinned is that repeated calls DIFFER, because a --limit
    # that always returned the head would silently reduce a 5000-node
    # subscription to the same 150 nodes forever.
    random.seed(4)
    full = [{"tag": f"prox-p-{i}", "n": i} for i in range(1, 21)]
    seen = {tuple(o["n"] for o in pick([dict(o) for o in full], 5))
            for _ in range(50)}
    assert len(seen) > 1, "pick() returned the same nodes every time"
    assert all(len(p_) == 5 and set(p_) <= set(range(1, 21)) for p_ in seen), seen
    # ...and the tags it hands back are 1..N with no gaps, whatever it picked
    assert [o["tag"] for o in pick([dict(o) for o in full], 5)] == \
        [f"prox-p-{i}" for i in range(1, 6)]
    # a limit of 0, or one bigger than the pool, is "keep all" and must not
    # reorder or renumber anything
    assert pick([dict(o) for o in full], 0) == full
    assert pick([dict(o) for o in full], 999) == full

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        nodes = [{"tag": f"prox-x-{i}"} for i in range(1, 8)]
        assert write_pool(d, "x", nodes, 3) == 3          # 7 nodes, size 3 -> 3 files
        names = sorted(os.path.basename(p) for p in glob.glob(f"{d}/50-pool-x-*.json"))
        assert names == ["50-pool-x-01.json", "50-pool-x-02.json", "50-pool-x-03.json"]
        assert len(json.load(open(f"{d}/50-pool-x-03.json"))["outbounds"]) == 1
        assert write_pool(d, "x", nodes, 0) == 1          # 0 means one file
        # the shrink must not leave 02/03 behind for -confdir to merge back in
        assert glob.glob(f"{d}/50-pool-x-*.json") == [f"{d}/50-pool-x-01.json"]

        inb = {"tproxy_port": 12345, "proxy_listen": "127.0.0.1",
               "proxy_port": 2080, "vless": "", "vless_id": "",
               "loglevel": "warning", "access_log": "none"}
        dl = ["domain:a.example", "geosite:netflix"]
        write_scaffold(d, "3m", "selective", dl, inb, False)
        edited = json.load(open(f"{d}/10-routing.json"))
        edited["routing"]["rules"].insert(0, {"type": "field", "domain": ["mine"]})
        write_json(f"{d}/10-routing.json", edited)
        write_scaffold(d, "3m", "selective", dl, inb, False)  # must not clobber
        assert json.load(open(f"{d}/10-routing.json")) == edited
        write_scaffold(d, "3m", "selective", dl, inb, True)   # --force must
        assert json.load(open(f"{d}/10-routing.json")) == routing_conf("3m", "selective", dl)

        # The confdir must carry no identity from whoever generated it. A LAN
        # address and a literal uuid were baked in here once; the uuid is a
        # credential every clone would then share, on an inbound that is
        # reachable from the network by definition.
        inb_json = json.load(open(f"{d}/00-inbounds.json"))
        assert "inbound-external" not in [i["tag"] for i in inb_json["inbounds"]]
        blob = json.dumps(inb_json)
        assert "192.168.1." not in blob and "fb78e7cd" not in blob, blob
        # The error log stays on stdout: journald is what alive.sh reads.
        assert "error" not in inb_json["log"]
        # The access log is off by default. Unset it is not off, it is stdout,
        # and --loglevel cannot quiet it - it is a separate stream.
        assert inb_json["log"]["access"] == "none", inb_json["log"]
        assert "dnsLog" not in inb_json["log"]
        vl = inbounds_conf(12345, "127.0.0.1", 2080, "10.0.0.1:8585", "u-1",
                           "warning", "none")
        ext = [i for i in vl["inbounds"] if i["tag"] == "inbound-external"][0]
        assert ext["listen"] == "10.0.0.1" and ext["port"] == 8585
        assert ext["settings"]["clients"][0]["id"] == "u-1"

        # ---- the vless uuid must not move under a rerun ------------------
        # Rolling it leaves the inbound up and listening while every client
        # that already holds the old one is quietly refused, so this is a
        # silent break rather than a visible one.
        vinb = dict(inb, vless="10.0.0.1:8585")
        write_scaffold(d, "3m", "selective", dl, vinb, True)
        first = read_vless_id(f"{d}/00-inbounds.json")
        assert first, "no uuid was minted"
        write_scaffold(d, "3m", "selective", dl, vinb, True)   # --force, again
        assert read_vless_id(f"{d}/00-inbounds.json") == first, "uuid rolled on rerun"
        # explicit beats reuse
        write_scaffold(d, "3m", "selective", dl, dict(vinb, vless_id="fixed-1"), True)
        assert read_vless_id(f"{d}/00-inbounds.json") == "fixed-1"
        # ...but a confdir with nothing to reuse still mints a RANDOM one; a
        # uuid derived from anything stable would be a guessable credential.
        with tempfile.TemporaryDirectory() as d2:
            write_scaffold(d2, "3m", "selective", dl, vinb, False)
            assert read_vless_id(f"{d2}/00-inbounds.json") not in (None, first)
        assert read_vless_id(f"{d}/nonexistent.json") is None

    # One node xray refuses stops every other one from loading, so it is left out
    # and named, and the good nodes around it stay.
    with tempfile.TemporaryDirectory() as d:
        stub = os.path.join(d, "xray")
        with open(stub, "w") as f:
            f.write("#!/bin/sh\n! grep -q refuse-me\n")
        os.chmod(stub, 0o755)
        mixed = "\n".join(f"trojan://{'refuse-me' if i in (0, 3, 4, 8) else 'pw'}@h{i}.com:443"
                          for i in range(9))
        buf, old = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            kept = build(mixed, "x", stub)["outbounds"]
        finally:
            sys.stderr = old
    assert [(o["tag"], o["settings"]["address"]) for o in kept] == [
        ("prox-x-1", "h1.com"), ("prox-x-2", "h2.com"), ("prox-x-3", "h5.com"),
        ("prox-x-4", "h6.com"), ("prox-x-5", "h7.com")], kept
    assert buf.getvalue().splitlines() == ["skipped 4 trojan node(s):"] + [
        f"  h{i}.com:443 - the installed xray refuses a value in this link"
        for i in (0, 3, 4, 8)], buf.getvalue()

    # node_id outlives retirement: alive.sh keys its archive on identity, and the
    # promote step must dedup on it - a tag in two files is silently overwritten
    nodes = build(uris, "de")["outbounds"]
    ids = [node_id(o) for o in nodes]
    assert len(set(ids)) == len(ids)
    # identity is stable when the node's position moves
    shifted = build("\n".join(uris.splitlines()[::-1]), "de")["outbounds"]
    assert {node_id(o) for o in shifted} == set(ids)

    r = routing_conf("3m", "selective", DEFAULT_DOMAINS)
    # burst only: the plain observatory's interval is a per-node sleep, and
    # declaring both silently degrades the balancer
    assert "observatory" not in r and "burstObservatory" in r
    assert r["burstObservatory"]["pingConfig"]["interval"] == "3m"
    # the selector must reach the tags build() emits, or nothing is ever probed
    assert r["burstObservatory"]["subjectSelector"] == [TAG_PREFIX]
    assert r["routing"]["balancers"][0]["selector"] == [TAG_PREFIX]
    assert build(uris, "de")["outbounds"][0]["tag"].startswith(TAG_PREFIX)

    # ---- the loop guards -------------------------------------------------
    # EVERY outbound that dials out carries the fwmark. One that does not is
    # caught by the nftables OUTPUT chain, marked 1 and handed back to the
    # tproxy inbound that emitted it. This is the single assertion that would
    # have caught the shadowsocks case, so it is written over the whole pool
    # rather than per protocol.
    for ob in build(uris, "de")["outbounds"]:
        got = ob.get("streamSettings", {}).get("sockopt", {}).get("mark")
        assert got == FWMARK, f"{ob['tag']} ({ob['protocol']}) has no fwmark: {got}"
    for ob in r["outbounds"]:
        if ob["protocol"] == "blackhole":
            continue                      # answers locally, never opens a socket
        got = ob.get("streamSettings", {}).get("sockopt", {}).get("mark")
        assert got == FWMARK, f"{ob['tag']} has no fwmark: {got}"

    # Since 26.4.15 xray's direct outbound blocks private addresses for wireguard
    # and vless peers unless a final rule allows them, which cuts them off the LAN.
    direct = next(o for o in r["outbounds"] if o["tag"] == "direct")
    assert direct["settings"] == {"finalRules": [{"action": "allow"}]}, direct
    assert direct["streamSettings"]["sockopt"]["domainStrategy"] == "UseIPv4", direct

    rules = r["routing"]["rules"]
    # A rule without type:field silently never matches. That is how the
    # dnsproxy rule read as wired up while the queries went out the catch-all.
    for rule in rules:
        assert rule.get("type") == "field", rule
    # Every tag a rule points at has to exist, in one direction or the other.
    tags = {o["tag"] for o in r["outbounds"]} | {"lb"}
    dns_tags = {srv["tag"] for srv in r["dns"]["servers"]}
    for rule in rules:
        assert rule.get("outboundTag", rule.get("balancerTag")) in tags, rule
        for t in rule.get("inboundTag", []):
            assert t in dns_tags, f"rule points at inbound tag {t!r} that no DNS server emits"
    # The DNS module's own queries must be routed BEFORE the port-53 rule.
    # Below it, a resolver's own lookup matches that rule and is handed back to
    # dns-out, and the module starts answering its own upstream queries out of
    # its own cache - the "cache HIT ... empty response" storm.
    idx = {t: i for i, rule in enumerate(rules) for t in rule.get("inboundTag", [])}
    port53 = next(i for i, rule in enumerate(rules) if rule.get("port") == "53")
    assert idx["dns-proxied"] < port53 and idx["dns-direct"] < port53, rules
    # ...and they must go different ways, or the split is not a split.
    assert rules[idx["dns-proxied"]]["balancerTag"] == "lb"
    assert rules[idx["dns-direct"]]["outboundTag"] == "direct"

    # Split DNS mirrors the routing split: the proxied server takes the list.
    sel = routing_conf("3m", "selective", DEFAULT_DOMAINS)
    full = routing_conf("3m", "full", DEFAULT_DOMAINS)
    assert sel["dns"]["servers"][0]["domains"] == DEFAULT_DOMAINS
    assert [rr for rr in sel["routing"]["rules"]
            if rr.get("domain") == DEFAULT_DOMAINS][0]["balancerTag"] == "lb"
    # Plaintext DNS cannot appear at all: an injected answer is believed and
    # then cached, and afterwards even a working node dials the block address.
    for conf in (sel, full):
        for srv in conf["dns"]["servers"]:
            assert srv["address"].startswith("https://"), srv
        assert conf["dns"]["queryStrategy"] == "UseIPv4"
    # "init --mode full writes the same rules as the switch": the two modes
    # differ only in where the dns-direct rule and the tcp,udp rule point.
    want = json.loads(json.dumps(sel))
    for rule in want["routing"]["rules"]:
        if rule.get("inboundTag") == ["dns-direct"] or rule.get("network") == "tcp,udp":
            del rule["outboundTag"]
            rule["balancerTag"] = "lb"
    assert full == want
    assert sum(r.get("balancerTag") == "lb" for r in full["routing"]["rules"]) == 5
    # bug: a name that is not listed was looked up through the proxies first.
    # Xray asks the servers whose list has the name, then each without
    # skipFallback, and none after one with finalQuery.
    def asked(conf, listed):
        servers = conf["dns"]["servers"]
        first = [s for s in servers if listed and "domains" in s]
        tags = []
        for s in first + [s for s in servers if s not in first and not s.get("skipFallback")]:
            tags.append(s["tag"])
            if s.get("finalQuery"):
                break
        return tags
    for conf in (sel, full):
        assert asked(conf, listed=False) == ["dns-direct"], conf["dns"]
        assert asked(conf, listed=True) == ["dns-proxied", "dns-direct"], conf["dns"]
    # an empty list leaves no rule that matches on nothing
    bare = routing_conf("3m", "full", [])
    assert not any("domain" in r and r.get("balancerTag") for r in bare["routing"]["rules"])
    assert "domains" not in bare["dns"]["servers"][0]
    # ---- the balancer strategy ------------------------------------------
    lp = routing_conf("3m", "full", ["x"])
    ll = routing_conf("3m", "full", ["x"], "leastLoad")
    assert lp["routing"]["balancers"][0]["strategy"] == {"type": "leastPing"}
    assert ll["routing"]["balancers"][0]["strategy"]["type"] == "leastLoad"
    assert ll["routing"]["balancers"][0]["strategy"]["settings"]["expected"] == 3
    # ⚠ leastLoad reads the DEVIATION across the window, so three samples
    # cannot tell a steady node from a lucky one. The window is not a rate -
    # probes stay nodes/interval - so widening it for leastLoad costs nothing.
    assert lp["burstObservatory"]["pingConfig"]["sampling"] == 3
    assert ll["burstObservatory"]["pingConfig"]["sampling"] == 5
    # ...and whichever it is, the fallback must stay: a strategy that can pick
    # nobody has to blackhole rather than fall through to the first outbound.
    for conf in (lp, ll):
        assert conf["routing"]["balancers"][0]["fallbackTag"] == "block"
    assert strategy_conf("random") == {"type": "random"}

    # ---- the observatory's cost is reported, and boundable ---------------
    assert interval_seconds("3m") == 180 and interval_seconds("90s") == 90
    assert interval_seconds("1h") == 3600
    assert interval_seconds("") is None and interval_seconds("3x") is None
    with tempfile.TemporaryDirectory() as d:
        write_json(os.path.join(d, ROUTING), routing_conf("3m", "full", ["x"]))
        big = [{"tag": f"prox-p-{i}"} for i in range(1, PROBE_BUDGET + 51)]
        write_pool(d, "p", big, 0)
        buf, old_err = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            probe_load_note(d)
        finally:
            sys.stderr = old_err
        note = buf.getvalue()
        # the count, the rate and the restart burst all have to be in it: the
        # number alone does not tell anyone it is a problem
        assert f"{PROBE_BUDGET + 50} outbounds" in note, note
        assert "probes/sec" in note and "concurrent dials" in note, note
        assert "alive.sh --prune" in note and "--limit" in note, note
        # a pool inside the budget says nothing at all
        write_pool(d, "p", big[:10], 0)
        buf, old_err = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            probe_load_note(d)
        finally:
            sys.stderr = old_err
        assert buf.getvalue() == "", buf.getvalue()

    # ---- domains.txt is config, and is never written over ---------------
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "domains.txt")
        assert ensure_domains(f) == DEFAULT_DOMAINS       # seeded from the literal
        assert os.path.exists(f)
        open(f, "w").write(
            "# a comment\n"
            "\n"
            "  domain:a.example   \n"                      # trimmed
            "domain:a.example\n"                          # deduped
            "geosite:netflix  # trailing note\n"           # comment after content
            "regexp:^x#y$\n")                             # '#' inside a matcher survives
        assert ensure_domains(f) == ["domain:a.example", "geosite:netflix",
                                     "regexp:^x#y$"]
        # seeding is once: a second call must not put the defaults back
        assert ensure_domains(f) != DEFAULT_DOMAINS
        # a typo'd matcher is a rule that silently never fires, so it is named
        buf, old = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            open(f, "w").write("geosit:netflix\ndomain:ok.example\n")
            got = read_domains(f)
        finally:
            sys.stderr = old
        assert got == ["geosit:netflix", "domain:ok.example"]   # passed through
        assert "'geosit'" in buf.getvalue(), buf.getvalue()     # but called out
        # an empty list is legal to read; main is what refuses it in selective
        open(f, "w").write("# nothing but comments\n")
        assert read_domains(f) == []
        # ⚠ --force regenerates the two json files FROM this one and must never
        # rewrite it, or edit-then-apply would reset the list it is applying.
        open(f, "w").write("domain:kept.example\n")
        inb = {"tproxy_port": 12345, "proxy_listen": "127.0.0.1", "proxy_port": 2080,
               "vless": "", "vless_id": "", "loglevel": "warning",
               "access_log": "none"}
        write_scaffold(d, "3m", "selective", read_domains(f), inb, True)
        assert read_domains(f) == ["domain:kept.example"], "--force rewrote domains.txt"
        assert json.load(open(f"{d}/10-routing.json"))["dns"]["servers"][0]["domains"] \
            == ["domain:kept.example"]

    _selftest_switch()
    _selftest_off()
    _selftest_fragment()
    _selftest_chain()
    _selftest_psiphon()
    _selftest_warp_download()
    _selftest_free()

    # ---- export reads the confdir, which is what a prune leaves behind ---
    with tempfile.TemporaryDirectory() as d:
        write_pool(d, "de", [parse("vless://u1@a.com:443?security=tls&sni=a.com", "prox-de-1"),
                             parse("ss://2022-blake3-aes-256-gcm:k@s.com:8388", "prox-de-2"),
                             # the same node as prox-de-1, as a second
                             # subscription would have delivered it
                             parse("vless://u1@a.com:443?security=tls&sni=a.com", "prox-de-3"),
                             {"tag": "prox-de-4", "protocol": "freedom", "settings": {}}], 0)
        write_pool(d, "nl", [parse("trojan://pw@c.com:443", "prox-nl-1")], 0)
        buf, old = io.StringIO(), sys.stderr
        sys.stderr = buf
        try:
            got = export_uris(d)
        finally:
            sys.stderr = old
        # deduped by node_id: the repeat carries a different tag and a
        # different-looking URI, and is the same server either way
        assert len(got) == 3, got
        # ...and said out loud, naming BOTH tags: a count that collapses from
        # 13 to 5 is alarming until you can see it was one server six times.
        assert "deduped 1 node(s)" in buf.getvalue(), buf.getvalue()
        assert "prox-de-3 is prox-de-1" in buf.getvalue(), buf.getvalue()
        assert [u.split("://")[0] for u in got] == ["vless", "ss", "trojan"], got
        assert all("prox-de-3" not in u for u in got), got
        # ...and what could not be exported is named rather than dropped
        assert "prox-de-4" in buf.getvalue(), buf.getvalue()
        # --name is the pool, and the tag carries it into the export
        assert export_uris(d, "nl") == [u for u in got if u.startswith("trojan")]
        assert "prox-nl-1" in export_uris(d, "nl")[0]
        # every exported URI must parse back into the outbound it came from
        for uri in got:
            assert parse(uri, "t") is not None, uri
        assert export_uris(d, "no-such-pool") == []

    print("selftest ok")


def _selftest_switch():
    """The web page's routing switch and listed sites, as asked for: both rules
    together, sites added and removed, both surviving a refresh."""
    links = ("vless://u1@de1.node.example:443?security=tls&sni=de1.node.example#a\n"
             "trojan://pw@203.0.113.7:443#b\n"
             "ss://2022-blake3-aes-256-gcm:k@NL.node.example.:8388#c\n")

    def read(d, name=ROUTING):
        with open(os.path.join(d, name)) as f:
            return f.read()

    def tags(conf):
        return [r.get("outboundTag", r.get("balancerTag")) for r in switched_rules(conf)]

    def apply(d, subs, mode="", add=(), remove=()):
        files = routing_change(d, subs, mode, list(add), list(remove))
        for path, text in files.items():
            replace_file(path, text)
        return sorted(os.path.basename(p) for p in files)

    def refused(why, call):
        try:
            call()
        except Refusal as e:
            assert why in str(e), str(e)
        else:
            raise AssertionError("not refused: " + why)

    with tempfile.TemporaryDirectory() as box:
        d, subs = box + "/conf", box + "/subscriptions.txt"
        os.mkdir(d)
        with open(subs, "w") as f:
            f.write("# name url\nmain https://sub.example/list?token=t\n"
                    "local http://192.168.1.5/list\n")
        env = dict(os.environ, REFRESH_SUBS=subs, PATH="/nonexistent")

        def cli(*args, stdin=None):
            subprocess.run([sys.executable, os.path.abspath(__file__), "--outdir", d, *args],
                           input=stdin, env=env, capture_output=True, text=True, check=True)

        cli("init")
        conf = json.loads(read(d))
        assert not any(s["tag"] == NODES for s in conf["dns"]["servers"])
        # a hand edit, which every change has to keep
        conf["routing"]["rules"].insert(0, {"type": "field", "ip": ["198.51.100.0/24"],
                                            "outboundTag": "direct"})
        conf["dns"]["servers"][1]["address"] = "https://9.9.9.9/dns-query"
        replace_file(os.path.join(d, ROUTING), json_text(conf))
        os.chmod(os.path.join(d, ROUTING), 0o640)
        cli("pool", "--name", "main", stdin=links)
        assert read(d) == json_text(conf), "pool rewrote a routing file that needed nothing"
        listed = read(d)

        # bug: root's write followed a symlink planted at the temporary name
        victim, trap = box + "/victim", os.path.join(d, ROUTING + ".new")
        with open(victim, "w") as f:
            f.write("untouched")
        os.symlink(victim, trap)
        assert apply(d, subs, "all") == [ROUTING]
        with open(victim) as f:
            assert f.read() == "untouched", "a planted symlink was written through"
        assert not os.path.islink(os.path.join(d, ROUTING))
        os.remove(trap)
        conf = json.loads(read(d))
        assert tags(conf) == ["lb", "lb"], tags(conf)
        assert conf["dns"]["servers"][0] == {
            "address": "https://9.9.9.9/dns-query", "tag": "dns-nodes",
            "domains": ["full:de1.node.example", "full:nl.node.example", "full:sub.example"],
            "skipFallback": True, "finalQuery": True}
        assert {"type": "field", "inboundTag": ["dns-nodes"], "outboundTag": "direct"} \
            in conf["routing"]["rules"]
        assert conf["routing"]["rules"][0]["ip"] == ["198.51.100.0/24"]
        assert os.stat(os.path.join(d, ROUTING)).st_mode & 0o777 == 0o640
        assert not glob.glob(d + "/*.new")

        cli("pool", "--name", "main",
            stdin="vless://u2@fr.node.example:443?security=tls&sni=x.example#d\n")
        after = json.loads(read(d))
        assert after["dns"]["servers"][0]["domains"] == ["full:fr.node.example", "full:sub.example"]
        assert tags(after) == ["lb", "lb"]

        cli("pool", "--name", "main", stdin=links)
        assert apply(d, subs, "listed") == [ROUTING]
        assert read(d) == listed, "switching back did not restore the file"

        listing = os.path.join(d, DOMAINS)
        with open(listing, "w") as f:
            f.write("# mine\ngeosite:netflix  # films\ndomain:old.example\n")
        assert apply(d, subs, add=["domain:new.example"],
                     remove=["domain:old.example"]) == [ROUTING, DOMAINS]
        assert read(d, DOMAINS) == "# mine\ngeosite:netflix  # films\ndomain:new.example\n"
        conf = json.loads(read(d))
        sites = ["geosite:netflix", "domain:new.example"]
        assert sites_rule(conf)["domain"] == sites
        proxied = dns_server(conf, "dns-proxied")
        assert proxied["domains"] == sites and proxied["skipFallback"], proxied

        gone = ["geosite:netflix", "domain:new.example"]
        before = read(d), read(d, DOMAINS)
        refused("The domain list is empty", lambda: apply(d, subs, remove=gone))
        refused("Keep at least one site", lambda: apply(d, subs, "all", remove=gone))
        conf = json.loads(read(d))
        conf["routing"]["rules"] = [r for r in conf["routing"]["rules"]
                                    if r.get("network") != "tcp,udp"]
        replace_file(os.path.join(d, ROUTING), json_text(conf))
        refused("has no rule for the tcp,udp network", lambda: apply(d, subs, "all"))
        assert (read(d, DOMAINS), read(d)) == (before[1], json_text(conf))

        # without a refresh, a router with its own DNS service needs the names at once
        cli("init", "--force", "--mode", "full")
        conf = json.loads(read(d))
        assert conf["dns"]["servers"][0]["tag"] == NODES, "init --mode full wrote no dns-nodes"
        conf["routing"]["rules"] = [r for r in conf["routing"]["rules"]
                                    if not ("domain" in r and r.get("balancerTag"))]
        replace_file(os.path.join(d, ROUTING), json_text(conf))
        refused("rule for the listed sites", lambda: apply(d, subs, "listed"))

        check_outbounds(d)
        write_pool(d, "twin", [parse("trojan://pw@c.example:443", "prox-main-1")], 0)
        refused("share the tag prox-main-1", lambda: check_outbounds(d))
        for path in glob.glob(d + "/50-pool-*.json"):
            os.remove(path)
        refused("No proxy would be left on", lambda: check_outbounds(d))


def _selftest_off():
    """The web page's proxies: one turned off stays off after a
    refresh, and a link or JSON gives a proxy and a name."""
    link = "vmess://" + base64.b64encode(json.dumps(
        {"add": "vm.example", "port": "443", "id": "u", "ps": "Oslo 1", "tls": "tls"}).encode()).decode()
    ob, given = outbound_from_link(link)
    assert (ob["protocol"], given) == ("vmess", "Oslo 1"), (ob, given)
    assert outbound_from_link("trojan://pw@t.example:443#My%20home")[1] == "My home"
    ob, given = outbound_from_link("socks://Og@192.168.1.20:20808#phone")
    assert (given, describe(ob)) == ("phone", {"proto": "SOCKS", "addr": "192.168.1.20:20808"}), ob
    for bad in ("trojan://pw@a.example:443 trojan://pw@b.example:443", "ss://broken"):
        try:
            outbound_from_link(bad)
        except Refusal as e:
            assert "pw" not in str(e) and "broken" not in str(e), str(e)
        else:
            raise AssertionError("taken: " + bad)

    links = "".join(f"trojan://pw{n}@n{n}.example:443\n" for n in range(1, 5))
    with tempfile.TemporaryDirectory() as box:
        d = box + "/conf"
        os.mkdir(d)
        with open(box + "/disabled.json", "w") as f:
            json.dump({"proxies": [{"from": "main", "outbound": parse(
                "trojan://pw2@n2.example:443", "prox-main-2")}]}, f)
        env = dict(os.environ, PATH="/nonexistent", REFRESH_SUBS=box + "/none")
        for args in (["init"], ["pool", "--name", "main", "--limit", "3"]):
            subprocess.run([sys.executable, os.path.abspath(__file__), "--outdir", d, *args],
                           input=links, env=env, capture_output=True, text=True, check=True)
        with open(d + "/50-pool-main-01.json") as f:
            kept = json.load(f)["outbounds"]
    # three places for the three that are on, and the number of the one that is off stays free
    assert sorted(o["settings"]["address"] for o in kept) == ["n1.example", "n3.example", "n4.example"], kept
    assert [o["tag"] for o in kept] == ["prox-main-1", "prox-main-3", "prox-main-4"], kept


def _selftest_fragment():
    """Fragmentation as MahsaNG's (10-20 bytes, 10-20 pieces, 10-20 ms): every
    TLS and REALITY proxy over TCP that `pool` writes carries it, no other does,
    and the published links stay as they were."""
    masks = [{"type": "fragment", "settings": {"packets": "tlshello", "length": "10-20", "delay": "0"}},
             {"type": "fragment", "settings": {"packets": "1-1", "length": "220-420", "delay": "10-20"}}]
    key = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
    cut = {"raw.example": "vless://u@raw.example:443?security=tls",
           "ws.example": "vless://u@ws.example:443?security=tls&type=ws",
           "grpc.example": "trojan://pw@grpc.example:443?type=grpc",
           "up.example": "vless://u@up.example:443?security=tls&type=httpupgrade",
           "x.example": "vless://u@x.example:443?security=tls&type=xhttp",
           "reality.example": f"vless://u@reality.example:443?security=reality&pbk={key}"}
    whole = {"kcp.example": "vless://u@kcp.example:443?security=tls&type=kcp",
             "hy.example": "hysteria2://pw@hy.example:443",
             "ss.example": "ss://aes-256-gcm:pw@ss.example:443",
             "10.0.0.1": "vless://u@10.0.0.1:443"}
    with tempfile.TemporaryDirectory() as box:
        d = box + "/conf"
        os.mkdir(d)
        env = dict(os.environ, PATH="/nonexistent", REFRESH_SUBS=box + "/none")

        def run(*args):
            return subprocess.run([sys.executable, os.path.abspath(__file__), "--outdir", d, *args],
                                  input="\n".join([*cut.values(), *whole.values()]), env=env,
                                  capture_output=True, text=True, check=True).stdout

        def written():
            run("pool", "--name", "main")
            with open(d + "/50-pool-main-01.json") as f:
                return {o["settings"]["address"]: o["streamSettings"].get("finalmask")
                        for o in json.load(f)["outbounds"]}

        run("init")
        plain, links = written(), run("export")
        assert plain == dict.fromkeys([*cut, *whole]), plain
        with open(box + "/chain.json", "w") as f:
            json.dump({"fragment": {"on": True, "length": "10-20", "pieces": "10-20",
                                    "wait": "10-20"}}, f)
        assert written() == {**dict.fromkeys(whole), **dict.fromkeys(cut, {"tcp": masks})}, written()
        assert run("export") == links

    # the page offers the link of a proxy that carries it, and a mask written by hand stays
    ob = parse(cut["raw.example"], "prox-manual-a")
    on = {"on": True, "length": "10-20", "pieces": "10-20", "wait": "10-20"}
    assert proxy_forms(fragment(ob, on))["link"].startswith("vless://u@raw.example:443?")
    ob["streamSettings"]["finalmask"] = {"tcp": [{"type": "fragment", "settings": {
        "packets": "tlshello", "length": "5-6", "delay": "1"}}]}
    for setting in (on, dict(on, on=False)):
        assert fragment(ob, setting) == ob, fragment(ob, setting)


def _selftest_chain():
    """WARP before the proxies or after them, as asked for: never both, because one
    identity works in one place; before it, fragmentation is off and a proxy on the
    home network is still reached; turned off again, nothing of it is left; the
    published links never change."""
    # the shape of an identity the page's helper saves, with made-up values
    identity = {"way": "udp", "privateKey": base64.b64encode(bytes(32)).decode(),
                "peer": base64.b64encode(bytes([1]) * 32).decode(), "endpoint": "162.159.192.5", "port": 2408,
                "address": ["172.16.0.2/32", "2606:4700:110:8a36::2/128"], "reserved": [1, 2, 3]}
    links = ["vless://u@raw.example:443?security=tls", "hysteria2://pw@hy.example:443",
             "ss://aes-256-gcm:pw@192.168.1.20:8388"]
    with tempfile.TemporaryDirectory() as box:
        d = box + "/conf"
        os.mkdir(d)
        env = dict(os.environ, PATH="/nonexistent", REFRESH_SUBS=box + "/none")

        def run(*args):
            return subprocess.run([sys.executable, os.path.abspath(__file__), "--outdir", d, *args],
                                  input="\n".join(links), env=env, capture_output=True, text=True,
                                  check=True).stdout

        def read(name):
            with open(os.path.join(d, name)) as f:
                return f.read()

        def dialers():
            return {o["settings"]["address"]: o["streamSettings"].get("sockopt", {}).get("dialerProxy")
                    for o in json.loads(read("50-pool-main-01.json"))["outbounds"]}

        def sent_to():
            return [r.get("outboundTag") or r["balancerTag"]
                    for r in json.loads(read(ROUTING))["routing"]["rules"]]

        run("init")
        run("pool", "--name", "main")
        plain = read(ROUTING), read("50-pool-main-01.json"), run("export")
        try:
            set_chain(d, links={"before": "warp"})
            assert False, "WARP went on without an identity"
        except Refusal:
            pass
        with open(box + "/warp.json", "w") as f:
            json.dump(identity, f)
        with contextlib.redirect_stderr(io.StringIO()):
            set_chain(d, {"on": True}, {"before": "warp"})
        run("pool", "--name", "main")         # a refresh writes the pool anew
        assert dialers() == {"raw.example": "warp", "hy.example": "warp", "192.168.1.20": None}, dialers()
        assert "finalmask" not in read("50-pool-main-01.json"), "fragmented behind WARP"
        warp = json.loads(read(CHAIN_CONF))["outbounds"]
        assert [(o["tag"], o["protocol"]) for o in warp] == [("warp", "wireguard")], warp
        assert warp[0]["settings"]["noKernelTun"] and warp[0]["settings"]["mtu"] == 1280, warp
        assert run("export") == plain[2], "the published links changed"

        set_chain(d, {"on": False}, {"before": "off", "after": "warp"})
        assert set(dialers().values()) == {None}, dialers()
        assert "lb" not in sent_to()[3:] and sent_to()[:3] == ["after", "lb", "lb"], sent_to()
        chain = json.loads(read(CHAIN_CONF))["outbounds"]
        assert [(o["tag"], o["protocol"]) for o in chain] == [("after", "wireguard"), ("via-pool", "loopback")]
        # the switch between listed sites and everything keeps sending through WARP
        for mode in ("all", "listed"):
            with contextlib.redirect_stderr(io.StringIO()):
                for path, text in routing_change(d, box + "/none", mode, [], []).items():
                    replace_file(path, text)
            assert ("direct" == json.loads(read(ROUTING))["routing"]["rules"][-1]["outboundTag"]) == (mode == "listed")
        run("init", "--force")
        assert sent_to()[:3] == ["after", "lb", "lb"] and sent_to()[-2] == "after", sent_to()

        with open(box + "/warp.json", "w") as f:
            json.dump(dict(identity, way="tcp"), f)
        set_chain(d)
        assert json.loads(read(CHAIN_CONF))["outbounds"][0]["protocol"] == "masque"
        try:
            set_chain(d, links={"before": "warp"})
            assert False, "one identity in two places"
        except Refusal:
            pass

        set_chain(d, links={"after": "off"})
        assert not os.path.exists(os.path.join(d, CHAIN_CONF))
        assert (read(ROUTING), read("50-pool-main-01.json"), run("export")) == plain


def _selftest_warp_download():
    """"Every proxy dials through WARP" (the approved plan), the second
    connection XHTTP downloads over included, wherever its settings are."""
    down = {"address": "down.example", "port": 443, "network": "xhttp", "security": "tls"}
    for xhttp in ({"downloadSettings": down}, {"extra": {"downloadSettings": down}},
                  {"downloadSettings": dict(down, sockopt={"mark": 2})}):
        ob = parse("vless://u@up.example:443?security=tls&type=xhttp", "prox-manual-split")
        ob["streamSettings"]["xhttpSettings"] = xhttp
        on = chained(ob, {"before": "warp", "after": "off", "fragment": FRAGMENT})
        got = on["streamSettings"]["xhttpSettings"]
        got = got.get("extra", got)["downloadSettings"]
        assert got["sockopt"]["dialerProxy"] == "warp", on
        assert unchained(on) == ob, unchained(on)


def _selftest_psiphon():
    """Psiphon after the proxies, as asked: what used the proxies goes through it,
    in both positions of the routing switch, its own connection takes a proxy by a
    rule above every rule for sites, WARP can stand before the proxies beside it,
    init --force keeps it, and turning it off leaves nothing behind."""
    with tempfile.TemporaryDirectory() as box:
        d = box + "/conf"
        os.mkdir(d)
        inbound = {"tproxy_port": 12345, "proxy_listen": "127.0.0.1", "proxy_port": 2080,
                   "vless": "", "loglevel": "warning", "access_log": "none"}

        def routing():
            return read_conf(os.path.join(d, ROUTING))

        def sent_to():
            return [r.get("outboundTag") or r["balancerTag"] for r in routing()["routing"]["rules"]]

        write_scaffold(d, "3m", "selective", DEFAULT_DOMAINS, inbound, False)
        plain = routing()
        set_chain(d, links={"after": "psiphon"})
        on = routing()
        assert on["routing"]["balancers"] == plain["routing"]["balancers"]
        # the page's two tests, and between them Psiphon's own connection
        assert sent_to()[:3] == ["after", "lb", "lb"] and "lb" not in sent_to()[3:], sent_to()
        assert {"type": "field", "inboundTag": [AFTER_IN], "balancerTag": "lb"} in on["routing"]["rules"][:3]
        extra = read_conf(os.path.join(d, CHAIN_CONF))
        assert [o["tag"] for o in extra["outbounds"]] == [AFTER_TAG]
        # written out: psiphon/run.py and the units name the device and the port too
        assert extra["outbounds"][0]["streamSettings"]["sockopt"]["interface"] == "psiphon0"
        assert [i["port"] for i in extra["inbounds"] if i["tag"] == "after-in"] == [2084]
        assert {i["listen"] for i in extra["inbounds"]} == {"127.0.0.1"}
        for mode in ("all", "listed"):
            with contextlib.redirect_stderr(io.StringIO()):
                for path, text in routing_change(d, box + "/none", mode, [], []).items():
                    replace_file(path, text)
            assert ("direct" == sent_to()[-1]) == (mode == "listed") and "lb" not in sent_to()[3:], sent_to()
        with contextlib.redirect_stderr(io.StringIO()):
            write_scaffold(d, "3m", "selective", DEFAULT_DOMAINS, inbound, True)
        assert routing() == on, "init --force lost Psiphon"
        with open(box + "/warp.json", "w") as f:
            json.dump({"way": "udp", "privateKey": base64.b64encode(bytes(32)).decode(), "address": ["172.16.0.2/32"],
                       "peer": base64.b64encode(bytes([1]) * 32).decode(), "endpoint": "162.159.192.5",
                       "port": 2408, "reserved": [1, 2, 3]}, f)
        set_chain(d, links={"before": "warp"})
        extra = read_conf(os.path.join(d, CHAIN_CONF))
        assert [(o["tag"], o["protocol"]) for o in extra["outbounds"]] == [("warp", "wireguard"), ("after", "freedom")]
        assert routing() == on
        # the plan asks for Psiphon after the proxies only
        try:
            set_chain(d, links={"before": "psiphon"})
            assert False, "Psiphon went before the proxies"
        except Refusal:
            pass
        assert routing() == on
        set_chain(d, links={"before": "off", "after": "off"})
        assert routing() == plain and not os.path.exists(os.path.join(d, CHAIN_CONF))


def _selftest_free():
    """Free lists, as asked for: one limit for all of them together, the proxies
    that stayed in the pool are kept and the room left is filled with new ones,
    nothing twice, and a config from a Mahsa list is never published."""
    def link(host):
        return f"vless://u@{host}:443?security=tls"

    with tempfile.TemporaryDirectory() as box:
        d = box + "/conf"
        os.mkdir(d)
        env = dict(os.environ, PATH="/nonexistent", REFRESH_SUBS=box + "/subscriptions.txt")

        def write(name, text):
            with open(os.path.join(box, name), "w") as f:
                f.write(text)
            return os.path.join(box, name)

        def run(*args, source=""):
            return subprocess.run([sys.executable, os.path.abspath(__file__), "--outdir", d, *args],
                                  input=source, env=env, capture_output=True, text=True, check=True).stdout

        def exported():
            return {urlsplit(line).hostname for line in run("export").split()}

        def pools():
            found = {}
            for origin, ob, _ in proxy_entries(d, box + "/disabled.json"):
                found.setdefault(origin, set()).add(server_settings(ob)["address"])
            return found

        def refresh(limit, **lists):
            prev = tempfile.mkdtemp(dir=box)
            for path in glob.glob(d + "/50-pool-*.json"):
                shutil.copy(path, prev)
            got = [word for name, text in lists.items()
                   for word in ("--got", name, write("got-" + name, text))]
            return run("free", "--prev", prev, "--limit", str(limit), *got)

        write("subscriptions.txt", "mine https://mine.example/sub\n"
              "mahsa https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt free\n"
              "wide https://wide.example/list free\n"
              "#off idle https://idle.example/list free\n")
        run("init")
        run("pool", "--name", "mine", source=link("paid.example"))
        # a pool whose name starts the same must not go with the free one
        run("pool", "--name", "wide-open", source=link("other.example"))
        mahsa = [f"m{i}.example" for i in range(3)] + ["shared.example"]
        wide = [f"w{i}.example" for i in range(9)] + ["shared.example", "paid.example"]
        texts = {"mahsa": base64.b64encode("\n".join(map(link, mahsa)).encode()).decode(),
                 "wide": "\n".join(map(link, wide + wide))}

        said = refresh(6, **texts, idle=link("idle.example"))
        assert said == "free: kept 0 that answered, added 6 new, 6 in total\n", said
        first = pools()
        assert len(first["mahsa"]) == len(first["wide"]) == 3, first
        assert "paid.example" not in first["wide"] and "idle" not in first, first
        assert first["mine"] == {"paid.example"} and first["wide-open"] == {"other.example"}, first

        # one of them is pruned; the rest stay, and one new one fills its place
        path = d + "/50-pool-wide-01.json"
        conf = read_conf(path)
        gone = server_settings(conf["outbounds"].pop(0))["address"]
        write("conf/50-pool-wide-01.json", json.dumps(conf))
        said = refresh(6, **texts)
        assert said == "free: kept 5 that answered, added 1 new, 6 in total\n", said
        second = pools()
        assert second["mahsa"] == first["mahsa"] and first["wide"] - {gone} <= second["wide"], second
        assert len(second["wide"]) == 3, second

        # every list dead or answering with something else: the pool stays as it was
        for broken in ({}, {"mahsa": "<html>502 Bad Gateway</html>", "wide": "!!not base64"}):
            said = refresh(6, **broken)
            assert said == "free: kept 6 that answered, added 0 new, 6 in total\n", said
            assert pools() == second, pools()

        # all of Mahsa's, and what another list shares with them, stays on the router
        refresh(100, **texts)
        assert sum(map(len, (pools()["mahsa"], pools()["wide"]))) == len(set(mahsa + wide) - {"paid.example"})
        free_of_mahsa = {"paid.example", "other.example", *(w for w in wide if w.startswith("w"))}
        assert exported() == free_of_mahsa, exported()

        # a lower limit drops some of those that are there, off drops them all
        refresh(4, **texts)
        assert len(pools()["mahsa"]) == len(pools()["wide"]) == 2, pools()
        assert refresh(0, **texts) == "" and set(pools()) == {"mine", "wide-open"}, pools()

        # Mahsa's list fails, and the other one still offers what it had shared
        refresh(100, wide=texts["wide"])
        assert "shared.example" in pools()["wide"] and exported() == free_of_mahsa, exported()

        # one proxy that xray refuses is replaced, and the others picked stay
        refresh(0)
        os.mkdir(box + "/bin")
        write("bin/xray", f"#!{sys.executable}\nimport sys\nconf = sys.stdin.read()\n"
              f"open({box + '/tested'!r}, 'a').write(conf + '\\n')\n"
              "sys.exit('bad.example' in conf)\n")
        os.chmod(box + "/bin/xray", 0o755)
        env["PATH"] = box + "/bin"
        said = refresh(4, mahsa=link("bad.example"),
                       wide="\n".join(link(f"g{i}.example") for i in range(30)))
        assert said == "free: kept 0 that answered, added 4 new, 4 in total\n", said
        with open(box + "/tested") as f:
            tried = [{server_settings(ob)["address"] for ob in json.loads(line)["outbounds"]} for line in f]
        first, again = [hosts for hosts in tried if len(hosts) == 4]
        assert "bad.example" in first and first - {"bad.example"} < again, (first, again)


def _selftest_xray_warp(xray, d):
    """The same confdir with WARP before and after, as WireGuard and, where this
    xray has MASQUE, over TCP, and with Psiphon after, alone and behind WARP."""
    def openssl(*args, stdin=None):
        return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout

    private = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    public = openssl("pkey", "-pubout", "-outform", "DER", stdin=private)
    key = base64.b64encode(bytes(range(32))).decode()
    base = {"endpoint": "162.159.192.5", "port": 2408, "reserved": [1, 2, 3],
            "address": ["172.16.0.2/32", "2606:4700:110:8a36::2/128"]}
    identities = (dict(base, way="udp", privateKey=key, peer=key),
                  dict(base, way="tcp", privateKey=private.decode(), peer=base64.b64encode(public).decode()))
    for identity in identities:
        with open(warp_path(d), "w") as f:
            json.dump(identity, f)
        for before, after in (("warp", "off"), ("off", "warp"), ("off", "psiphon"), ("warp", "psiphon")):
            with contextlib.redirect_stderr(io.StringIO()):
                set_chain(d, links={"before": before, "after": after})
            r = subprocess.run([xray, "-test", "-confdir", d], text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if identity["way"] == "tcp" and "unknown transport protocol: masque" in r.stdout:
                print("note: this xray has no MASQUE, so WARP over TCP was not loaded", file=sys.stderr)
                return
            assert r.returncode == 0, (identity["way"], before, after, r.stdout[-2000:])


def _selftest_xray(xray):
    """Hand a real xray one confdir with every link type this file writes."""
    uid, key = str(uuid.UUID(int=1)), base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
    links = []
    for scheme in (f"vless://{uid}", "trojan://pw"):
        for security, nets in (("tls", ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp")),
                               ("reality&sid=ab", ("tcp", "grpc", "xhttp"))):
            links += [f"{scheme}@a.com:443?security={security}&pbk={key}&type={net}&path=%2Fp"
                      for net in nets]
        links.append(f"{scheme}@10.0.0.1:443?security=none")
    links.append(f"vless://{uid}@a.com:443?encryption=mlkem768x25519plus.native.0rtt.{key}")
    for net in ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp"):
        links += ["vmess://" + base64.b64encode(json.dumps(
            {"add": "a.com", "port": 443, "id": uid, "net": net, "tls": tls}).encode()).decode()
            for tls in ("", "tls")]
    for method in sorted(SS_METHODS):
        psk = base64.b64encode(bytes(16 if "aes-128" in method else 32)).decode()
        links.append(f"ss://{method}:{quote(psk, safe='')}@a.com:443")
    links += ["hysteria2://pw@a.com:443?sni=b.com",
              "hysteria2://pw@a.com:443?obfs=salamander&obfs-password=ob",
              "socks://Og@10.0.0.1:1080", "socks://bWU6cHc@a.com:1080"]
    refused = [f"vless://{uid}@a.com:443", "trojan://pw@a.com:443?security=none",
               f"vless://{uid}@a.com:443?security=tls&type=quic",
               f"vless://{uid}@a.com:443?security=reality&pbk={key}&type=ws",
               "ss://none:pw@a.com:443",
               # refused by xray itself, for one bad value each
               f"vless://{uid[:31]}@a.com:443?security=tls",
               f"vless://{uid[:-1]}z@a.com:443?security=tls",
               "vmess://" + base64.b64encode(json.dumps(
                   {"add": "a.com", "port": 443, "id": 12345}).encode()).decode(),
               f"vless://{uid}@a.com:443?security=tls&flow=xtls-rprx-direct",
               f"vless://{uid}@a.com:443?security=tls&encryption=auto",
               f"vless://{uid}@a.com:443?security=tls&fp=chrome_120",
               f"vless://{uid}@a.com:443?security=reality&pbk={key[:20]}",
               f"vless://{uid}@a.com:443?security=reality&pbk={key}&sid=xyz",
               "ss://2022-blake3-aes-256-gcm:c2hvcnQ%3D@a.com:443",
               "trojan://@a.com:443", "trojan://pw@a.com:70000", "socks://Og@a.com:70000"]
    outbounds = build("\n".join(links + refused), "real", xray)["outbounds"]
    assert len(outbounds) == len(links), (len(outbounds), len(links))
    import tempfile
    for mode, strategy in (("selective", "leastPing"), ("full", "leastLoad")):
        with tempfile.TemporaryDirectory() as box:
            d = box + "/conf"
            os.mkdir(d)
            write_scaffold(d, "3m", mode, DEFAULT_DOMAINS,
                           {"tproxy_port": 12345, "proxy_listen": "127.0.0.1", "proxy_port": 2080,
                            "vless": "127.0.0.1:8585", "vless_id": "", "loglevel": "warning",
                            "access_log": "none"}, False, strategy)
            with open(chain_path(d), "w") as f:
                json.dump({"fragment": {**FRAGMENT, "on": True}}, f)
            write_pool(d, "real", outbounds, 0)
            r = subprocess.run([xray, "-test", "-confdir", d], text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            assert r.returncode == 0, r.stdout[-2000:]
            _selftest_xray_warp(xray, d)
        # Kept on purpose: older xray ignores the "firewall" that replaces both.
        kept = ("This feature finalRules is deprecated",
                'This feature "blackhole" outbound is deprecated')
        dropped = [line for line in r.stdout.splitlines()
                   if "will be removed" in line and not any(k in line for k in kept)]
        assert not dropped, dropped
    print(f"selftest ok: {len(outbounds)} outbounds loaded by {r.stdout.splitlines()[0]}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--outdir", default=CONFDIR,
                    help=f"confdir to write (default: {CONFDIR}, or $XRAY_CONFDIR)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="write inbounds + routing (once)")
    p_init.add_argument("--mode", choices=("selective", "full"), default="selective",
                        help="selective: only DOMAIN_LIST exits via the pool "
                             "(default). full: everything does; the same switch "
                             "as on the web page.")
    p_init.add_argument("--domains", default=None, metavar="PATH",
                        help=f"matcher list, one per line (default: "
                             f"<confdir>/{DOMAINS}, seeded from the built-in "
                             f"list if absent). Never rewritten, including by "
                             f"--force: it is the input --force reads.")
    p_init.add_argument("--vless-id", default="", metavar="UUID",
                        help="uuid for --vless-listen. Default: reuse the one "
                             "already in %s, or mint one on first use." % INBOUNDS)
    p_init.add_argument("--strategy", default="leastPing",
                        choices=("leastPing", "leastLoad", "random", "roundRobin"),
                        help="how the balancer picks. leastPing (default) sends "
                             "everything to the single lowest-latency node; "
                             "leastLoad spreads it over the three steadiest, "
                             "which suits a pool of free public nodes better.")
    p_init.add_argument("--probe-interval", default="3m",
                        help="observatory interval; probe rate is nodes/interval")
    p_init.add_argument("--tproxy-port", type=int, default=12345,
                        help="dokodemo-door port nftables tproxies at (default: 12345)")
    p_init.add_argument("--proxy-listen", default="0.0.0.0",
                        help="listen address for the plain socks/http port. "
                             "Default 0.0.0.0 serves every interface, including "
                             "any public one. That port is auth:noauth, so it is "
                             "an open proxy to whoever can route to it: firewall "
                             "it, or narrow this to a LAN or docker-bridge "
                             "address (172.17.0.1 for containers).")
    p_init.add_argument("--proxy-port", type=int, default=2080)
    p_init.add_argument("--vless-listen", default="", metavar="ADDR:PORT",
                        help="also serve an inbound vless listener, e.g. "
                             "192.168.1.10:8585. Off by default; the uuid is "
                             "generated and printed, never shipped in the repo.")
    p_init.add_argument("--loglevel", default="warning",
                        choices=("debug", "info", "warning", "error", "none"),
                        help="error log only. warning (default) keeps the "
                             "observatory failures alive.sh prunes on; debug "
                             "adds who answered; error and none leave alive.sh "
                             "with nothing to read.")
    p_init.add_argument("--access-log", default="none", metavar="PATH",
                        help="the per-connection log, which is the bulk of the "
                             "volume and is not affected by --loglevel. 'none' "
                             "(default) turns it off. A path writes it there; "
                             "unset entirely, xray sends it to stdout and "
                             "journald keeps all of it.")
    p_init.add_argument("--force", action="store_true",
                        help="rewrite the files, discarding your edits")

    p_pool = sub.add_parser("pool", help="write node files for one subscription")
    p_pool.add_argument("source", nargs="?", help="subscription file; omit for stdin")
    p_pool.add_argument("--name", default="main", help="pool name, namespaces the tags")
    p_pool.add_argument("--disabled", default=None, metavar="PATH",
                        help=f"proxies turned off on the web page, left out "
                             f"(default: {DISABLED} beside the confdir)")
    p_pool.add_argument("--size", type=int, default=0, metavar="N",
                        help="nodes per file; 0 (default) puts them all in one")
    p_pool.add_argument("--limit", type=int, default=0, metavar="N",
                        help="keep at most N nodes from this subscription "
                             "(0 = all), chosen at RANDOM, so re-running walks "
                             "a different slice each time rather than pinning "
                             "the same head forever. The observatory probes "
                             "every node it is given, concurrently, every "
                             "interval, so this is the lever that bounds that "
                             "cost at the source.")

    sub.add_parser("names", help="update the dns-nodes server from the pool and "
                                 "subscriptions")
    p_exp = sub.add_parser("export",
                           help="print the pool's nodes back as URIs, on stdout")
    p_exp.add_argument("--name", default=None, metavar="POOL",
                       help="only this pool (default: every pool file)")
    p_exp.add_argument("--base64", action="store_true",
                       help="emit one base64 blob instead of a URI per line, "
                            "which is the shape a client's 'add subscription' "
                            "box expects")

    p_free = sub.add_parser("free", help="write the pools of the free lists, "
                                         "for refresh.sh")
    p_free.add_argument("--subs", metavar="PATH", help="subscriptions.txt")
    p_free.add_argument("--prev", metavar="DIR", help="the pool files before this refresh")
    p_free.add_argument("--got", nargs=2, action="append", default=[],
                        metavar=("NAME", "FILE"), help="what a list answered")
    p_free.add_argument("--limit", type=int, default=0, metavar="N",
                        help="free proxies in all; 0 turns the free lists off")
    p_free.add_argument("--size", type=int, default=0, metavar="N")
    p_free.add_argument("--settled", action="store_true",
                        help="note how many were left when the refresh settled")

    p_test = sub.add_parser("selftest", help="run the internal checks")
    p_test.add_argument("--xray", metavar="PATH",
                        help="also load every link type into this xray binary")
    args = ap.parse_args()

    if args.cmd == "selftest":
        _selftest()
        if args.xray:
            _selftest_xray(args.xray)
    elif args.cmd == "free" and args.settled:
        free_settled(args.outdir)
    elif args.cmd == "free":
        subs = args.subs or subscriptions_path(args.outdir)
        try:
            said = free_pools(args.outdir, subs, args.prev, args.got, args.limit, args.size,
                              disabled_path(args.outdir), shutil.which("xray"))
        except Refusal as e:
            sys.exit(str(e))
        if said:
            print(said)
            probe_load_note(args.outdir)
        sync_node_names(args.outdir, subs)
    elif args.cmd == "names":
        sync_node_names(args.outdir, subscriptions_path(args.outdir))
    elif args.cmd == "export":
        # stdout is the list and stderr is the commentary, so a redirect to a
        # file gets URIs and nothing else.
        uris = export_uris(args.outdir, args.name)
        # Everything withheld is an empty list, which has to replace the old one.
        if not uris and not read_free(args.outdir).get("withheld"):
            sys.exit(f"no nodes to export from {args.outdir}/50-pool-*.json")
        blob = "\n".join(uris)
        if uris:
            print(base64.b64encode(blob.encode()).decode() if args.base64 else blob)
        print(f"exported {len(uris)} node(s) from {args.outdir}", file=sys.stderr)
    elif args.cmd == "init":
        os.makedirs(args.outdir, exist_ok=True)
        domains = ensure_domains(args.domains
                                 or os.path.join(args.outdir, DOMAINS))
        if args.mode == "selective" and not domains:
            sys.exit("the domain list is empty, so selective mode would proxy "
                     "nothing but geoip:telegram. Add entries, or use --mode full.")
        write_scaffold(args.outdir, args.probe_interval, args.mode, domains,
                       {"tproxy_port": args.tproxy_port,
                        "proxy_listen": args.proxy_listen,
                        "proxy_port": args.proxy_port,
                        "vless": args.vless_listen,
                        "vless_id": args.vless_id,
                        "loglevel": args.loglevel,
                        "access_log": args.access_log}, args.force,
                       args.strategy)
        # Said out loud at the moment the config is written, not only in --help.
        # An open relay is found by scanners in days and the first symptom is
        # somebody else's traffic, which is a long way from this file. Narrowing
        # --proxy-listen silences it, so it stays a signal rather than a nag.
        if args.proxy_listen in ("0.0.0.0", "::"):
            print(f"note: socks/http on {args.proxy_listen}:{args.proxy_port} is "
                  f"auth:noauth, so it is an open proxy to anything that can "
                  f"route here.\n      Firewall that port, or narrow it: "
                  f"--proxy-listen <lan-or-bridge-addr>", file=sys.stderr)
        if args.vless_listen:
            print(f"vless inbound uuid: "
                  f"{read_vless_id(os.path.join(args.outdir, INBOUNDS))}",
                  file=sys.stderr)
        print(f"confdir ready at {args.outdir}/ - add nodes with: "
              f"sub2xray.py pool --name <name> <sub>", file=sys.stderr)
        print(f"wireguard peers go in {args.outdir}/{WIREGUARD} via wg-peer.sh",
              file=sys.stderr)
    else:
        # Refuse rather than scaffold: silently creating routing here is exactly
        # the conflation the two commands exist to prevent.
        if not os.path.exists(os.path.join(args.outdir, ROUTING)):
            sys.exit(f"{args.outdir}/{ROUTING} missing - run: sub2xray.py "
                     f"--outdir {args.outdir} init")
        try:
            read_chain(chain_path(args.outdir))
        except Refusal as e:
            sys.exit(str(e))
        src = open(args.source).read() if args.source else sys.stdin.read()
        xray = shutil.which("xray")
        if not xray:
            print("note: no xray in PATH, so links it would refuse are not "
                  "skipped", file=sys.stderr)
        outbounds = build(src, args.name, xray)["outbounds"]
        # Before --limit, so a proxy that is off takes none of its places.
        disabled = read_disabled(args.disabled or disabled_path(args.outdir))
        outbounds, left = leave_out(outbounds, disabled)
        if left:
            print(f"left out {left} node(s) that are turned off", file=sys.stderr)
        # Named, not silent. Dropping most of a subscription without a word is
        # the same failure as a subscription that silently halves.
        if 0 < args.limit < len(outbounds):
            print(f"--limit: keeping {args.limit} of {len(outbounds)} nodes in "
                  f"pool '{args.name}', picked at random; the rest are not "
                  f"written this cycle", file=sys.stderr)
        outbounds = pick(outbounds, args.limit)
        retag(outbounds, args.name, disabled)
        n = write_pool(args.outdir, args.name, outbounds, args.size)
        print(f"{len(outbounds)} nodes in pool '{args.name}' across {n} file(s)",
              file=sys.stderr)
        sync_node_names(args.outdir, subscriptions_path(args.outdir))
        probe_load_note(args.outdir)


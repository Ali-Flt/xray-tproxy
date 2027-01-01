"""Gets the router a WARP identity from Cloudflare, as the open clients wgcf and
usque do. helper.py calls it, only when the button on the page is pressed.
"""
import base64
import json
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from settings import Refusal, run, sub2xray

API = "https://api.cloudflareclient.com/v0a4471/reg"
HEADERS = {"User-Agent": "WARP for Android", "CF-Client-Version": "a-6.35-4471",
           "Content-Type": "application/json; charset=UTF-8"}
MASQUE_ENDPOINT = "162.159.198.2"   # the API gives no address for MASQUE over TCP


def call(method, url, body, token=""):
    # Cloudflare refuses this API to a TLS 1.3 hello.
    tls = ssl.create_default_context()
    tls.maximum_version = ssl.TLSVersion.TLSv1_2
    headers = dict(HEADERS, **({"Authorization": "Bearer " + token} if token else {}))
    request = urllib.request.Request(url, json.dumps(body).encode(), headers, method=method)
    with urllib.request.urlopen(request, context=tls, timeout=20) as reply:
        return json.load(reply)


def wireguard_keys():
    """(private, public) from `xray wg`."""
    found = re.findall(r":[ \t]*(\S+)", run("xray", "wg").stdout)
    if len(found) < 2:
        raise Refusal("xray could not make a key.")
    return found[0], found[1]


def masque_keys():
    """(private as PEM, public as base64 DER) of a new P-256 key."""
    def openssl(*args, stdin=None):
        try:
            done = subprocess.run(["openssl", *args], input=stdin, capture_output=True)
        except FileNotFoundError:
            raise Refusal("openssl is not installed, and WARP over TCP needs it.")
        if done.returncode:
            raise Refusal("openssl could not make a key.")
        return done.stdout

    private = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    public = openssl("pkey", "-pubout", "-outform", "DER", stdin=private)
    return private.decode(), base64.b64encode(public).decode()


def check_masque(own):
    """Before an identity is made for it: an older xray has no MASQUE."""
    probe = sub2xray.warp_outbound({"way": "tcp", "endpoint": MASQUE_ENDPOINT, "port": 443,
                                    "privateKey": own[0], "peer": own[1], "address": ["172.16.0.2/32"]}, True)
    with tempfile.TemporaryDirectory() as box:
        with open(box + "/probe.json", "w") as f:
            json.dump({"outbounds": [probe]}, f)
        if run("xray", "-test", "-confdir", box).returncode:
            raise Refusal("This xray cannot connect WARP over TCP. Xray 26.11.9 or newer can.")


def register(way):
    """A new identity: "udp" for WireGuard, "tcp" for MASQUE."""
    private, public = wireguard_keys()
    own = masque_keys() if way == "tcp" else None
    if own:
        check_masque(own)
    now = time.time()
    try:
        account = call("POST", API, {
            "key": public, "install_id": "", "fcm_token": "",
            "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000+00:00", time.gmtime(now)),
            "model": "PC", "serial_number": "", "os_version": "",
            "key_type": "curve25519", "tunnel_type": "wireguard", "locale": "en_US"})
        identity = {"way": way, "made": int(now), "id": account["id"], "token": account["token"]}
        if own:
            config = call("PATCH", "%s/%s" % (API, account["id"]),
                          {"key": own[1], "key_type": "secp256r1", "tunnel_type": "masque"},
                          account["token"])["config"]
            identity.update(privateKey=own[0], endpoint=MASQUE_ENDPOINT, port=443)
        else:
            config = account["config"]
            identity.update(privateKey=private,
                            endpoint=config["peers"][0]["endpoint"]["v4"].rsplit(":", 1)[0],
                            port=int(config["peers"][0]["endpoint"]["host"].rsplit(":", 1)[1]),
                            reserved=list(base64.b64decode(config["client_id"])))
        addresses = config["interface"]["addresses"]
        identity.update(peer=config["peers"][0]["public_key"],
                        address=[addresses["v4"] + "/32", addresses["v6"] + "/128"])
    except urllib.error.HTTPError as e:
        raise Refusal("Cloudflare refused the request with code %d. Too many requests get that. "
                      "Try again later." % e.code)
    except (OSError, ValueError):
        raise Refusal("Cloudflare could not be reached. If it is blocked where you are, turn WARP "
                      "off, add cloudflareclient.com to the listed sites, apply, then turn WARP on "
                      "and press again.")
    except (KeyError, IndexError, TypeError):
        raise Refusal("Cloudflare's answer was not understood, so no identity was made.")
    return identity

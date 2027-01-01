#!/usr/bin/env python3
"""Run Psiphon's console client for xray-psiphon.service.

It runs the client on the packet tunnel with the settings file you provide,
forced to dial through the proxies, and logs only what is safe to keep: the
file, and the client's own notices, carry Psiphon's IDs and server addresses.

  run.py             run (the service does this)
  run.py selftest    a stand-in client; no network
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.environ.get("XRAY_PSIPHON_ROOT", "")
CONF = ROOT + "/etc/xray/psiphon"
CLIENT = ROOT + "/usr/local/lib/xray-psiphon/client"
RUN = ROOT + "/run/xray-psiphon"        # RuntimeDirectory=
DATA = ROOT + "/var/lib/xray-psiphon"   # StateDirectory=
PROXIES = "socks5://127.0.0.1:2084"     # PSIPHON_PORT in sub2xray.py
DEVICE = "psiphon0"
# Notices that say why there is no tunnel. Only their names are logged.
TROUBLE = ("UpstreamProxyError", "EstablishTunnelTimeout", "UntunneledBytesWarning",
           "ClientUpgradeRequired", "SocksProxyPortInUse", "HttpProxyPortInUse")


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def effective(text, region):
    """The user's settings with ours on top."""
    try:
        config = json.loads(text)
        config = {**config}
    except (ValueError, TypeError):
        sys.exit("The Psiphon settings file is not a JSON object.")
    # A notices file would keep what is filtered out here.
    config.pop("UseNoticeFiles", None)
    return {**config, "UpstreamProxyURL": PROXIES, "EgressRegion": region,
            "DisableLocalSocksProxy": True, "DisableLocalHTTPProxy": True,
            "EmitDiagnosticNotices": False, "EmitDiagnosticNetworkParameters": False,
            "EstablishTunnelTimeoutSeconds": 0, "DataRootDirectory": DATA,
            # Psiphon's default caps a distant server at a few MB/s.
            "SSHPacketTunnelChannelWindowSize": 128}


def report(connected):
    """For the web page: whether there is a tunnel, and since when."""
    with open(RUN + "/state.new", "w") as f:
        json.dump({"connected": connected, "since": int(time.time())}, f)
    os.chmod(RUN + "/state.new", 0o644)
    os.replace(RUN + "/state.new", RUN + "/state")


def notice(line, connected):
    """Log what a notice line says, if it is one of ours. Returns the state."""
    try:
        entry = json.loads(line)
        kind, data = entry["noticeType"], entry.get("data") or {}
    except (ValueError, TypeError, KeyError, AttributeError):
        return connected
    if kind == "Tunnels":
        now = bool(data.get("count"))
        if now != connected:
            print("connected" if now else "no tunnel, connecting", flush=True)
            report(now)
        return now
    if kind == "ConnectedServerRegion":
        region = str(data.get("serverRegion", ""))
        if region.isalpha() and len(region) == 2:
            print("server country: " + region, flush=True)
    elif kind in TROUBLE:
        print("Psiphon reports: " + kind, flush=True)
    return connected


def main():
    text = read(CONF + "/psiphon.config")
    if text is None:
        sys.exit("There is no Psiphon settings file. Add it on the web page.")
    if not os.access(CLIENT, os.X_OK):
        sys.exit("Psiphon's client is not built. Run sudo ./psiphon/build.sh on the router.")
    config = effective(text, (read(CONF + "/region") or "").strip())
    path = RUN + "/config"
    with open(path, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(config, f)
    command = [CLIENT, "-config", path, "-tunDevice", DEVICE, "-tunBindInterface", "lo"]
    if os.path.exists(CONF + "/server_entries.txt"):
        command += ["-serverList", CONF + "/server_entries.txt"]
    report(False)
    print("no tunnel, connecting", flush=True)
    client = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace")
    signal.signal(signal.SIGTERM, lambda *_: client.terminate())
    connected, refused = False, False
    for line in client.stdout:
        refused = refused or "configuration file" in line
        connected = notice(line, connected)
    code = client.wait()
    report(False)
    if refused:
        print("Psiphon's client refuses the settings file.", flush=True)
    sys.exit(1 if code < 0 else code)


def selftest():
    """The settings file can neither send Psiphon around the proxies nor reach the log."""
    here = os.path.abspath(__file__)
    with tempfile.TemporaryDirectory() as box:
        for d in ("/etc/xray/psiphon", "/usr/local/lib/xray-psiphon", "/run/xray-psiphon"):
            os.makedirs(box + d)
        # The notices as psiphon-tunnel-core writes them, with its data.
        notices = [
            '{"noticeType":"Tunnels","data":{"count":0},"timestamp":"2027-01-01T17:13:34.000Z"}',
            '{"noticeType":"BindToDevice","data":{"deviceInfo":"lo"},"timestamp":"2027-01-01T17:13:34.386Z"}',
            '{"noticeType":"UpstreamProxyError","data":{"message":"dial 45.9.9.50:4001 MARKER-ADDRESS"},"timestamp":"2027-01-01T17:13:34.400Z"}',
            '{"noticeType":"Tunnels","data":{"count":1},"timestamp":"2027-01-01T17:13:34.418Z"}',
            '{"noticeType":"ConnectedServerRegion","data":{"serverRegion":"DE"},"timestamp":"2027-01-01T17:13:34.420Z"}',
            '{"noticeType":"Info","data":{"message":"MARKER-CONFIG"},"timestamp":"2027-01-01T17:13:35.000Z"}',
        ]
        with open(box + "/usr/local/lib/xray-psiphon/client", "w") as f:
            f.write("#!/bin/sh\ncp \"$2\" %s/seen\necho \"$*\" > %s/args\ncat <<'N'\n%s\nN\n" % (box, box, "\n".join(notices)))
        os.chmod(box + "/usr/local/lib/xray-psiphon/client", 0o755)
        # What a community settings file may hold that would bypass the proxies.
        with open(box + "/etc/xray/psiphon/psiphon.config", "w") as f:
            json.dump({"SponsorId": "MARKER-CONFIG", "UpstreamProxyURL": "", "LocalSocksProxyPort": 1080,
                       "EmitDiagnosticNotices": True, "UseNoticeFiles": {}}, f)
        with open(box + "/etc/xray/psiphon/region", "w") as f:
            f.write("DE\n")
        done = subprocess.run([sys.executable, here], env=dict(os.environ, XRAY_PSIPHON_ROOT=box),
                              capture_output=True, text=True)
        assert done.returncode == 0, done
        seen = json.loads(read(box + "/seen"))
        # written out: sub2xray.py and the units name the port and the device too
        assert seen["UpstreamProxyURL"] == "socks5://127.0.0.1:2084" and seen["EgressRegion"] == "DE", seen
        assert "-tunDevice psiphon0 " in read(box + "/args"), read(box + "/args")
        assert seen["DisableLocalSocksProxy"] and seen["DisableLocalHTTPProxy"], seen
        assert seen["EmitDiagnosticNotices"] is False and "UseNoticeFiles" not in seen, seen
        assert os.stat(box + "/run/xray-psiphon/config").st_mode & 0o777 == 0o600
        print("  ok - the client always dials through the proxies and opens no local proxy")
        assert "MARKER" not in done.stdout + done.stderr, done
        assert done.stdout.split("\n")[:4] == [
            "no tunnel, connecting", "Psiphon reports: UpstreamProxyError", "connected",
            "server country: DE"], done.stdout
        assert json.loads(read(box + "/run/xray-psiphon/state"))["connected"] is False
        print("  ok - the log holds no word of the settings file or of the client's data")
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        selftest()
    elif sys.argv[1:] in (["-h"], ["--help"]):
        print(__doc__, end="")
    elif sys.argv[1:]:
        sys.exit("usage: %s [selftest]" % sys.argv[0])
    else:
        main()

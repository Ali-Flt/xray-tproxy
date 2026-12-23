#!/usr/bin/env python3
"""The web page of xray-tproxy, on every address of the router, over HTTPS.

It runs as xray-ui, with no rights of its own: whatever needs root it asks of
helper.py through a socket.

  server.py                        serve (xray-ui.service does this)
  server.py password               set a new password (run with sudo)
  server.py password --generate    ...or have one made and printed
  server.py selftest               a local server over plain HTTP, stubbed helper

Settings are in /etc/xray/ui/ui.json: port, days (how long a sign-in lasts),
cert and key. Forgotten password: run "password" again. Locked out after wrong
tries: systemctl restart xray-ui.
"""
import getpass
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import secrets
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

DIR = os.environ.get("XRAY_UI_DIR", "/etc/xray/ui")
STATE = os.environ.get("XRAY_UI_STATE", "/var/lib/xray-ui")
HELPER = os.environ.get("XRAY_UI_HELPER", "/run/xray-ui/helper.sock")
PAGE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "index.html")
COOKIE = "__Host-session"
UNITS = ("xray", "xray-nftables", "xray-refresh.timer", "xray-refresh")
# What the page may send on; "apply", "proxy", "check" and "list" carry credentials.
OPS = ("on", "off", "refresh", "schedule", "apply", "check", "proxy", "list")
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
FREE_TRIES, FIRST_WAIT = 5, 60
TIMEOUT = 30        # seconds a client gets for its handshake and each read
CLIENTS = 24        # requests served at once
HEADERS = (
    ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
     "script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; "
     "img-src data:; base-uri 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def settings():
    return {"port": 2081, "days": 30, "cert": DIR + "/cert.crt", "key": DIR + "/cert.key",
            **load(DIR + "/ui.json", {})}


def write(path, value, mode, group=None):
    with tempfile.NamedTemporaryFile("w", dir=os.path.dirname(path), delete=False) as f:
        json.dump(value, f)
    os.chmod(f.name, mode)
    if group:
        shutil.chown(f.name, group=group)
    os.replace(f.name, path)


def scrypt(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex()


def set_password(password, group=None):
    salt = secrets.token_hex(16)
    write(DIR + "/password", {"salt": salt, "hash": scrypt(password, salt)}, 0o640, group)


class Throttle:
    """After FREE_TRIES wrong passwords the wait is a minute, then doubles,
    counted for each address and for all of them together."""

    def __init__(self, now=time.monotonic):
        self.now, self.tries = now, {}

    def wait(self, address):
        return max(0, *(self.tries.get(k, (0, 0))[1] - self.now() for k in (address, "*")))

    def wrong(self, address):
        for k in (address, "*"):
            count = self.tries.get(k, (0, 0))[0] + 1
            wait = FIRST_WAIT * 2 ** min(count - FREE_TRIES, 20) if count >= FREE_TRIES else 0
            self.tries[k] = (count, self.now() + wait)

    def right(self, address):
        self.tries.pop(address, None)
        self.tries.pop("*", None)


class Sessions:
    """One per signed-in device. Kept on disk, so a restart signs nobody out.
    A new password has a new salt, which ends every session made before it."""

    def __init__(self):
        self.path, self.lock = STATE + "/sessions.json", threading.Lock()

    @staticmethod
    def key(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def live(self):
        salt = load(DIR + "/password", {}).get("salt")
        return {k: v for k, v in load(self.path, {}).items()
                if v["until"] > time.time() and v["salt"] == salt}

    def start(self, salt, seconds):
        token = secrets.token_urlsafe(32)
        with self.lock:
            write(self.path, {**self.live(), self.key(token): {
                "until": time.time() + seconds, "salt": salt}}, 0o600)
        return token

    def valid(self, token):
        return bool(token) and self.key(token) in self.live()

    def end(self, token):
        with self.lock:
            left = self.live()
            left.pop(self.key(token), None)
            write(self.path, left, 0o600)


def ask_helper(request):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(120)
            s.connect(HELPER)
            s.sendall(json.dumps(request).encode() + b"\n")
            with s.makefile() as reply:
                return json.loads(reply.readline())
    except (OSError, ValueError):
        return {"ok": False, "lost": True, "error": "The helper did not answer. "
                                      "On the router: journalctl -u 'xray-ui-helper@*'"}


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    tls = None

    def __init__(self, port, host=None):
        self.throttle, self.sessions = Throttle(), Sessions()
        self.signing_in = threading.Lock()
        self.free = threading.BoundedSemaphore(CLIENTS)
        if host:                        # the selftest
            super().__init__((host, port), Handler)
            return
        try:
            self.address_family = socket.AF_INET6
            super().__init__(("::", port), Handler)
        except OSError:                 # a kernel without IPv6
            self.address_family = socket.AF_INET
            super().__init__(("0.0.0.0", port), Handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def process_request(self, request, address):
        if not self.free.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.free.release()

    def finish_request(self, request, address):
        # The handshake happens here, in the request's own thread, so a client
        # that stalls it takes one place, not the whole server.
        request.settimeout(TIMEOUT)
        if not self.tls:
            return super().finish_request(request, address)
        with self.tls.wrap_socket(request, server_side=True) as secured:
            super().finish_request(secured, address)

    def handle_error(self, request, address):
        # Browsers drop handshakes until the certificate is accepted.
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, address)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "xray-ui", ""

    def log_message(self, *args):
        pass                            # the page polls; the journal would fill

    def reply(self, code, body, kind="application/json", extra=()):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))),
                            *HEADERS, *extra):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, error, **more):
        self.reply(code, {"ok": False, "error": error, **more})

    def token(self):
        try:
            morsel = http.cookies.SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        except http.cookies.CookieError:
            return ""
        return morsel.value if morsel else ""

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            with open(PAGE, "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        if not self.server.sessions.valid(self.token()):
            return self.fail(401, "Sign in first.")
        if url.path in ("/api/status", "/api/proxies"):
            return self.reply(200, ask_helper({"op": url.path.rsplit("/", 1)[1]}))
        unit = parse_qs(url.query).get("unit", [""])[0]
        if url.path == "/api/log" and unit in UNITS:
            return self.reply(200, ask_helper({"op": "log", "unit": unit}))
        self.fail(404, "Not found.")

    def do_POST(self):
        # A browser names the page a request comes from; only this one may change things.
        if self.headers.get("Origin") != "https://%s" % self.headers.get("Host"):
            return self.fail(403, "Refused: the request did not come from this page.")
        try:
            length = int(self.headers.get("Content-Length", ""))
            # room for many proxies switched or pasted at once
            body = json.loads(self.rfile.read(length)) if 0 <= length <= 262144 else None
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self.fail(400, "Unreadable request.")
        if self.path == "/api/login":
            return self.login(body.get("password"))
        if not self.server.sessions.valid(self.token()):
            return self.fail(401, "Sign in first.")
        if self.path == "/api/logout":
            self.server.sessions.end(self.token())
            return self.reply(200, {"ok": True}, extra=[("Set-Cookie", self.cookie("", 0))])
        if self.path == "/api/do" and body.get("op") in OPS:
            return self.reply(200, ask_helper(body))
        self.fail(404, "Not found.")

    @staticmethod
    def cookie(token, seconds):
        return "%s=%s; Max-Age=%d; Path=/; Secure; HttpOnly; SameSite=Strict" % (COOKIE, token, seconds)

    def login(self, password):
        server, address = self.server, self.client_address[0]
        # One try at a time, so guesses sent together cannot all beat the count.
        with server.signing_in:
            wait = server.throttle.wait(address)
            if wait:
                return self.fail(429, "Too many wrong tries.", wait=int(wait) + 1)
            stored = load(DIR + "/password", None)
            if not stored:
                return self.fail(500, "No password is set. On the router: "
                                      "sudo ./webui/server.py password")
            if not (isinstance(password, str) and hmac.compare_digest(
                    scrypt(password, stored["salt"]), stored["hash"])):
                server.throttle.wrong(address)
                print("wrong password from %s" % address, file=sys.stderr, flush=True)
                return self.fail(401, "Wrong password.", wait=int(server.throttle.wait(address)))
            server.throttle.right(address)
        seconds = settings()["days"] * 86400
        token = server.sessions.start(stored["salt"], seconds)
        self.reply(200, {"ok": True}, extra=[("Set-Cookie", self.cookie(token, seconds))])


def password_command(generate):
    if os.geteuid() and DIR == "/etc/xray/ui":
        sys.exit("run as root: sudo %s password" % sys.argv[0])
    if generate:
        alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
        new = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))
    else:
        new = getpass.getpass("New password: ")
        if len(new) < 8:
            sys.exit("Use at least 8 characters. Nothing changed.")
        if getpass.getpass("Once more: ") != new:
            sys.exit("The two differ. Nothing changed.")
    set_password(new, "xray-ui" if DIR == "/etc/xray/ui" else None)
    print("password: " + new if generate else "Password changed. Every device signs in again.")


def selftest():
    """The web page's sign-in as asked for: one password, once per device every
    30 days; a change only from this page, and only as a fixed request."""
    global DIR, STATE, HELPER
    import http.client
    import socketserver

    def ok(what):
        print("  ok - " + what)

    asked = []

    class Stub(socketserver.StreamRequestHandler):
        def handle(self):
            request = json.loads(self.rfile.readline())
            asked.append(request)
            self.wfile.write(b'{"ok": true}\n')

    with tempfile.TemporaryDirectory() as box:
        DIR = STATE = box
        HELPER = box + "/helper.sock"
        stub = socketserver.ThreadingUnixStreamServer(HELPER, Stub)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        set_password("correct horse battery")
        clock = [1000.0]

        def serve():
            server = Server(0, "127.0.0.1")
            server.throttle = Throttle(lambda: clock[0])
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        def call(method, path, body=None, cookie="", origin=None):
            port = server.server_address[1]
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            headers = {"Cookie": cookie, "Origin": origin or "https://127.0.0.1:%d" % port}
            c.request(method, path, None if body is None else json.dumps(body), headers)
            r = c.getresponse()
            data = r.read()
            c.close()
            return r.status, dict(r.getheaders()), data

        def login(password):
            status, headers, data = call("POST", "/api/login", {"password": password})
            return status, headers.get("Set-Cookie", ""), json.loads(data)

        server = serve()
        status, headers, page = call("GET", "/")
        assert status == 200 and b"xray-tproxy" in page, status
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"], headers
        for method, path, body in (("GET", "/api/status", None), ("GET", "/api/log?unit=xray", None),
                                   ("GET", "/api/proxies", None), ("POST", "/api/do", {"op": "off"}),
                                   ("POST", "/api/do", {"op": "list", "block": False})):
            assert call(method, path, body)[0] == 401, path
        assert not asked, asked
        ok("without a sign-in there is the page and nothing else")

        status, cookie, _ = login("correct horse battery")
        flags = cookie.split("; ")
        assert status == 200 and flags[0].startswith("__Host-session="), cookie
        assert {"Max-Age=2592000", "Path=/", "Secure", "HttpOnly", "SameSite=Strict"} <= set(flags), cookie
        session = flags[0]
        ok("the password signs a device in for 30 days with a locked-down cookie")

        assert call("POST", "/api/do", {"op": "off"}, session)[0] == 200 and asked == [{"op": "off"}]
        assert call("POST", "/api/do", {"op": "off"}, session, "https://evil.example")[0] == 403
        assert call("POST", "/api/do", {"op": "status; reboot"}, session)[0] == 404
        assert call("GET", "/api/log?unit=sshd", cookie=session)[0] == 404
        assert asked == [{"op": "off"}], asked
        ok("changes need this page's origin, and only known requests reach the helper")

        del asked[:]
        assert call("GET", "/api/proxies", cookie=session)[0] == 200
        for op in ("apply", "check", "proxy", "list"):
            assert call("POST", "/api/do", {"op": op}, session)[0] == 200, op
        assert [a["op"] for a in asked] == ["proxies", "apply", "check", "proxy", "list"], asked
        ok("signed in, the proxy requests reach the helper")

        server.shutdown()
        server.server_close()
        server = serve()
        assert call("GET", "/api/status", cookie=session)[0] == 200
        ok("a restart of the page signs nobody out")

        for _ in range(5):
            assert login("wrong")[0] == 401
        status, _, answer = login("correct horse battery")
        assert (status, answer["wait"]) == (429, 61), (status, answer)
        clock[0] += 61
        status, _, answer = login("wrong")
        assert (status, answer["wait"]) == (401, 120), (status, answer)
        other = Throttle(lambda: clock[0])
        for n in range(5):
            other.wrong("192.0.2.%d" % n)
        assert other.wait("192.0.2.99") == 60, other.tries
        clock[0] += 121
        assert login("correct horse battery")[0] == 200 and login("wrong")[2]["wait"] == 0
        ok("five wrong tries make everyone wait a minute, doubling, until one is right")

        assert call("POST", "/api/logout", {}, session)[0] == 200
        assert call("GET", "/api/status", cookie=session)[0] == 401
        ok("signing out ends that device's session")

        session = login("correct horse battery")[1].split("; ")[0]
        set_password("another password")
        assert call("GET", "/api/status", cookie=session)[0] == 401
        ok("a new password signs every device out")

        with open(box + "/ui.json", "w") as f:
            json.dump({"days": 0}, f)
        status, cookie, _ = login("another password")
        assert status == 200 and call("GET", "/api/status", cookie=cookie.split("; ")[0])[0] == 401
        ok("a sign-in past its days is refused, though the cookie is still sent")

        # bug: a change whose answer was lost was reported as refused
        stub.shutdown()
        stub.server_close()
        os.remove(box + "/ui.json")
        session = login("another password")[1].split("; ")[0]
        _, _, data = call("POST", "/api/do", {"op": "apply"}, session)
        assert json.loads(data)["lost"] is True, data
        ok("an answer the helper never gave is marked as lost, not as a refusal")

        server.shutdown()
        server.server_close()
    print("selftest ok")


def main():
    args = sys.argv[1:]
    if args == ["selftest"]:
        selftest()
    elif args in (["password"], ["password", "--generate"]):
        password_command(args[1:] == ["--generate"])
    elif args in (["-h"], ["--help"]):
        print(__doc__, end="")
    elif args:
        sys.exit("usage: %s [password [--generate]|selftest]   (--help for the rest)" % sys.argv[0])
    else:
        config = settings()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(config["cert"], config["key"])
        server = Server(config["port"])
        server.tls = tls
        print("serving https on port %d" % config["port"], flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()

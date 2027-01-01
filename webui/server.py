#!/usr/bin/env python3
"""The web page of xray-tproxy, on every address of the router, over HTTPS.
Plain HTTP answers on the same port when it is turned on, private addresses only.

It runs as xray-ui, with no rights of its own: whatever needs root it asks of
helper.py through a socket.

  server.py                        serve (xray-ui.service does this)
  server.py password               set a new password (run with sudo)
  server.py password --generate    ...or have one made and printed
  server.py selftest               a local server, stubbed helper; needs openssl

Settings are in /etc/xray/ui/ui.json, which the page's Settings change: port,
days (how long a sign-in lasts), http (true for plain HTTP too), cert and key.
old_port is there while a new port waits to be opened. Forgotten password: run
"password" again. Locked out after wrong tries: systemctl restart xray-ui.
"""
import getpass
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

DIR = os.environ.get("XRAY_UI_DIR", "/etc/xray/ui")
STATE = os.environ.get("XRAY_UI_STATE", "/var/lib/xray-ui")
HELPER = os.environ.get("XRAY_UI_HELPER", "/run/xray-ui/helper.sock")
PAGE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "index.html")
UNITS = ("xray", "xray-nftables", "xray-refresh.timer", "xray-refresh", "xray-psiphon")
# What the page may send on; "apply", "proxy", "check", "link", "list", "qr" and
# "certificate" carry credentials.
OPS = ("on", "off", "refresh", "schedule", "apply", "check", "proxy", "link", "list", "wg", "qr",
       "certificate", "warp", "unwarp")
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
FREE_TRIES, FIRST_WAIT = 5, 60
# Not is_private: that also covers tunnels which hosts on the internet use.
HOME = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                          "::1/128", "fc00::/7", "fe80::/10")]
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
    return {"port": 2081, "days": 30, "http": False, "cert": DIR + "/cert.crt", "key": DIR + "/cert.key",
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
        return {"ok": False, "lost": True, "error": "The helper did not answer. To see why, "
                                      "run journalctl -u 'xray-ui-helper@*' on the router."}


def tls_context():
    """A new one each time: a context holds a certificate for each key type, so
    an RSA one loaded beside the router's EC one is never served."""
    config = settings()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(config["cert"], config["key"])
    return tls


def private(address):
    """Whether it is an address of a home network, which the internet cannot use."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in network for network in HOME)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    tls = None

    def __init__(self, port, host=None, like=None):
        """like: the page's other listener, whose sign-ins and limits this one shares."""
        if like:
            self.throttle, self.sessions, self.signing_in = like.throttle, like.sessions, like.signing_in
            self.free, self.listeners, self.host = like.free, like.listeners, like.host
            host = like.host
        else:
            self.throttle, self.sessions = Throttle(), Sessions()
            self.signing_in = threading.Lock()
            self.free = threading.BoundedSemaphore(CLIENTS)
            self.listeners, self.host = {}, host
        if host:                        # the selftest
            super().__init__((host, port), Handler)
        else:
            self.listen(port)
        self.listeners[self.server_address[1]] = self

    def listen(self, port):
        try:
            self.address_family = socket.AF_INET6
            super().__init__(("::", port), Handler)
        except OSError:                 # a kernel without IPv6
            self.address_family = socket.AF_INET
            super().__init__(("0.0.0.0", port), Handler)

    def open(self, port):
        """Serve on one more port; OSError when it cannot be had."""
        other = Server(port, like=self)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        return other

    def close(self, port):
        other = self.listeners.pop(port, None)
        if other:
            other.shutdown()
            other.server_close()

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
        handshake = request.recv(1, socket.MSG_PEEK) == b"\x16"
        if not handshake and settings()["http"] is True and private(address[0]):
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

    def secure(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def cookie_name(self):
        # a browser takes a __Host- cookie only over HTTPS
        return "__Host-session" if self.secure() else "xray-ui-session"

    def token(self):
        try:
            morsel = http.cookies.SimpleCookie(self.headers.get("Cookie", "")).get(self.cookie_name())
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
        if url.path == "/api/status":
            self.moved()
        if url.path in ("/api/status", "/api/reach", "/api/proxies", "/api/settings"):
            return self.reply(200, ask_helper({"op": url.path.rsplit("/", 1)[1]}))
        unit = parse_qs(url.query).get("unit", [""])[0]
        if url.path == "/api/log" and unit in UNITS:
            return self.reply(200, ask_helper({"op": "log", "unit": unit}))
        self.fail(404, "Not found.")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
            # room for many proxies switched or pasted at once
            body = json.loads(self.rfile.read(length)) if 0 <= length <= 262144 else None
        except ValueError:
            body = None
        # A browser names the page a request comes from; only this one may change things.
        # Checked with the body read: closing on an unread one loses the answer.
        if self.headers.get("Origin") != "%s://%s" % ("https" if self.secure() else "http",
                                                      self.headers.get("Host")):
            return self.fail(403, "Refused: the request did not come from this page.")
        if not isinstance(body, dict):
            return self.fail(400, "Unreadable request.")
        if self.path == "/api/login":
            return self.login(body.get("password"))
        if not self.server.sessions.valid(self.token()):
            return self.fail(401, "Sign in first.")
        if self.path == "/api/logout":
            self.server.sessions.end(self.token())
            return self.reply(200, {"ok": True}, extra=[("Set-Cookie", self.cookie("", 0))])
        if self.path == "/api/password":
            return self.password(body.get("current"), body.get("password"))
        if self.path == "/api/do" and body.get("op") in OPS:
            return self.do(body)
        self.fail(404, "Not found.")

    def do(self, body):
        wanted = body["set"].get("ui") if body["op"] == "apply" and isinstance(body.get("set"), dict) else None
        wanted = wanted.strip() if isinstance(wanted, str) else ""      # as the helper reads it
        port = int(wanted) if wanted.isdecimal() and len(wanted) < 6 else 0
        opened = False
        # Listen before the helper writes it, so a port that cannot be had changes nothing.
        if 0 < port < 65536 and port not in self.server.listeners:
            try:
                self.server.open(port)
                opened = True
            except OSError:
                return self.reply(200, {"ok": False, "error": "This page cannot use port %d: it is in "
                                        "use, or below 1024." % port})
        answer = ask_helper(body)
        if opened and (answer.get("busy") or not (answer.get("ok") or answer.get("lost"))):
            self.server.close(port)
        if port and answer.get("ok") and not answer.get("busy"):
            answer["port"] = port
        if body["op"] == "certificate" and answer.get("ok"):
            Server.tls = tls_context()      # new connections get it
        self.reply(200, answer)

    def moved(self):
        """The page has loaded on its new port: the helper closes the old one in
        the capture, and this closes its listener."""
        config = settings()
        old = config.get("old_port")
        if old and self.server.server_address[1] == config["port"]:
            if ask_helper({"op": "moved"}).get("ok"):
                threading.Thread(target=self.server.close, args=(old,), daemon=True).start()

    def cookie(self, token, seconds):
        return "%s=%s; Max-Age=%d; Path=/; %sHttpOnly; SameSite=Strict" % (
            self.cookie_name(), token, seconds, "Secure; " if self.secure() else "")

    def right_password(self, password, wrong):
        """The stored password, or None after answering why not."""
        server, address = self.server, self.client_address[0]
        # One try at a time, so guesses sent together cannot all beat the count.
        with server.signing_in:
            wait = server.throttle.wait(address)
            if wait:
                return self.fail(429, "Too many wrong tries.", wait=int(wait) + 1)
            stored = load(DIR + "/password", None)
            if not stored:
                return self.fail(500, "No password is set. Run "
                                      "sudo ./webui/server.py password on the router.")
            if not (isinstance(password, str) and hmac.compare_digest(
                    scrypt(password, stored["salt"]), stored["hash"])):
                server.throttle.wrong(address)
                print("wrong password from %s" % address, file=sys.stderr, flush=True)
                return self.fail(wrong, "Wrong password.", wait=int(server.throttle.wait(address)))
            server.throttle.right(address)
        return stored

    def password(self, current, new):
        if not (isinstance(new, str) and 8 <= len(new) <= 200):
            return self.reply(200, {"ok": False, "error": "Use at least 8 characters."})
        # 200, not 401: the page would take that for being signed out.
        if self.right_password(current, 200):
            self.reply(200, ask_helper({"op": "password", "password": new}))

    def login(self, password):
        server = self.server
        stored = self.right_password(password, 401)
        if not stored:
            return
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
            if request["op"] == "password":      # the helper writes it
                set_password(request["password"])
            if request["op"] == "certificate":   # the helper writes where they are
                with open(box + "/ui.json", "w") as f:
                    json.dump({"cert": request["cert"], "key": request["key"]}, f)
            refused = request.get("set", {}).get("days") == "0"
            self.wfile.write(b'{"ok": false}\n' if refused else b'{"ok": true}\n')

    with tempfile.TemporaryDirectory() as box:
        DIR = STATE = box
        HELPER = box + "/helper.sock"

        def made(name, *kind):
            pair = box + "/%s.crt" % name, box + "/%s.key" % name
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "2", "-subj", "/CN=" + name,
                            "-newkey", *kind, "-out", pair[0], "-keyout", pair[1]],
                           check=True, capture_output=True)
            return pair

        routers = made("cert", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")
        Server.tls = tls_context()
        unchecked = ssl._create_unverified_context()
        stub = socketserver.ThreadingUnixStreamServer(HELPER, Stub)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        set_password("correct horse battery")
        clock = [1000.0]

        def serve():
            server = Server(0, "127.0.0.1")
            server.throttle = Throttle(lambda: clock[0])
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        def connect(port, scheme="https"):
            if scheme == "http":
                return http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            return http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=unchecked)

        def call(method, path, body=None, cookie="", origin=None, scheme="https"):
            port = server.server_address[1]
            c = connect(port, scheme)
            headers = {"Cookie": cookie, "Origin": origin or "%s://127.0.0.1:%d" % (scheme, port)}
            c.request(method, path, None if body is None else json.dumps(body), headers)
            r = c.getresponse()
            data = r.read()
            c.close()
            return r.status, dict(r.getheaders()), data

        def login(password, scheme="https"):
            status, headers, data = call("POST", "/api/login", {"password": password}, scheme=scheme)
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
        for op in ("apply", "check", "proxy", "link", "list"):
            assert call("POST", "/api/do", {"op": op}, session)[0] == 200, op
        assert [a["op"] for a in asked] == ["proxies", "apply", "check", "proxy", "link", "list"], asked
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

        # The plan: "Changing this page's port keeps the old port open until the
        # page has loaded on the new one."
        os.remove(box + "/ui.json")
        session = login("another password")[1].split("; ")[0]

        def free_port():
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        def answers(port):
            try:
                c = connect(port)
                c.request("GET", "/api/status", headers={"Cookie": session})
                return c.getresponse().status == 200
            except OSError:
                return False

        first, second = server.server_address[1], free_port()
        with open(box + "/ui.json", "w") as f:
            json.dump({"port": first}, f)
        _, _, data = call("POST", "/api/do", {"op": "apply", "set": {"ui": str(second), "days": "0"}}, session)
        assert not json.loads(data)["ok"] and second not in server.listeners, data
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            del asked[:]
            _, _, data = call("POST", "/api/do", {"op": "apply",
                              "set": {"ui": "%d " % taken.getsockname()[1]}}, session)
            assert "cannot use port" in json.loads(data)["error"] and not asked, (data, asked)
        # bug: a port typed with a space was saved and never opened
        _, _, data = call("POST", "/api/do", {"op": "apply", "set": {"ui": "%d " % second}}, session)
        assert json.loads(data)["port"] == second, data
        assert answers(first) and answers(second)
        ok("a new port is served beside the old one, and one that cannot be had changes nothing")

        with open(box + "/ui.json", "w") as f:       # as the helper leaves it
            json.dump({"port": second, "old_port": first}, f)
        del asked[:]
        assert answers(first) and not any(a["op"] == "moved" for a in asked), asked
        assert answers(second) and any(a["op"] == "moved" for a in asked), asked
        deadline = time.monotonic() + 10
        while answers(first) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not answers(first) and answers(second)
        ok("the old port closes once the page has loaded on the new one")
        server.close(second)
        os.remove(box + "/ui.json")
        server = serve()

        def change(current, new):
            _, _, data = call("POST", "/api/password", {"current": current, "password": new}, session)
            return json.loads(data)

        del asked[:]
        assert not change("wrong", "a brand new one")["ok"] and not change("another password", "short")["ok"]
        assert not asked, asked
        assert change("another password", "a brand new one") == {"ok": True}
        assert call("GET", "/api/status", cookie=session)[0] == 401
        assert login("a brand new one")[0] == 200
        ok("the password changes only with the current one, and signs every device out")
        set_password("another password")

        # Asked for: the page works over HTTP too when that is turned on, and
        # stays HTTPS only until then.
        def cut_off():
            try:
                call("GET", "/", scheme="http")
            except OSError:
                return True

        assert cut_off()
        with open(box + "/ui.json", "w") as f:
            json.dump({"http": True}, f)
        assert call("GET", "/", scheme="http")[0] == 200
        status, cookie, _ = login("another password", "http")
        flags = cookie.split("; ")
        # a browser drops a cookie that is Secure, or named __Host-, when it comes over HTTP
        assert status == 200 and "Secure" not in flags and not cookie.startswith("__"), cookie
        assert {"Path=/", "HttpOnly", "SameSite=Strict"} <= set(flags), cookie
        del asked[:]
        assert call("POST", "/api/do", {"op": "off"}, flags[0], scheme="http")[0] == 200
        assert call("POST", "/api/do", {"op": "off"}, flags[0], "http://evil.example", "http")[0] == 403
        assert asked == [{"op": "off"}], asked
        session = login("another password")[1].split("; ")[0]
        assert session.startswith("__Host-session=") and call("GET", "/api/status", cookie=session)[0] == 200
        # a page changed on its way over HTTP must not use the HTTPS sign-in
        over_http = "http://127.0.0.1:%d" % server.server_address[1]
        assert call("POST", "/api/do", {"op": "off"}, session, over_http)[0] == 403

        def answered(address):
            ours, theirs = socket.socketpair()
            with ours, theirs:
                theirs.sendall(b"GET /api/status HTTP/1.0\r\n\r\n")
                try:
                    server.finish_request(ours, (address, 50000))
                except ssl.SSLError:
                    return False
                return theirs.recv(12) == b"HTTP/1.0 401"

        for address, near in (("192.168.1.20", True), ("::ffff:192.168.1.20", True), ("10.100.0.2", True),
                              ("127.0.0.1", True), ("fd12:3456::20", True), ("fe80::1%eth0", True),
                              ("8.8.8.8", False), ("::ffff:8.8.8.8", False), ("100.64.0.9", False),
                              ("2001:4860:4860::8888", False),
                              # bug: tunnels across the internet, which Python calls private
                              ("2002:808:808::8", False), ("2001:0:4136:e378::1", False)):
            assert answered(address) is near, address
        ok("plain HTTP answers private addresses, not the internet")

        os.remove(box + "/ui.json")
        assert cut_off() and call("GET", "/api/status", cookie=session)[0] == 200
        ok("plain HTTP answers beside HTTPS, and only while it is turned on")

        # bug: your own RSA certificate was not served beside the router's EC one
        own = made("own", "rsa:2048")
        address = ("127.0.0.1", server.server_address[1])

        def served():
            return ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(address))

        def der(pair):
            with open(pair[0]) as f:
                return ssl.PEM_cert_to_DER_cert(f.read())

        assert served() == der(routers)
        assert call("POST", "/api/do", {"op": "certificate", "cert": own[0], "key": own[1]}, session)[0] == 200
        assert served() == der(own)
        os.remove(box + "/ui.json")
        ok("a certificate you give is the one served from then on")

        # bug: a change whose answer was lost was reported as refused
        stub.shutdown()
        stub.server_close()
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
        Server.tls = tls_context()
        server = Server(config["port"])
        threading.Thread(target=server.serve_forever, daemon=True).start()
        if config.get("old_port"):
            try:
                server.open(config["old_port"])
            except OSError:
                print("port %d is taken" % config["old_port"], file=sys.stderr, flush=True)
        print("serving https on port %d" % config["port"], flush=True)
        # not one listener's thread: the old port's is closed once the new one loads
        threading.Event().wait()


if __name__ == "__main__":
    main()

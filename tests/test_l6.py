"""L6 frame reader, model order, and the daily LCAI limit.

A false relay and a false gateway on 127.0.0.1. No live job, no signature.
"""

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

_here = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(_here) if os.path.basename(_here) == "tests" else _here
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from aivm_client import (  # noqa: E402
    AIVM_MODEL,
    AIVM_MODEL_FALLBACK,
    AnswerFrames,
    choose_model,
    model_fee_lcai,
)
from free_limit import MSG_APP, FreeLimit  # noqa: E402

NY = ZoneInfo("America/New_York")
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WHEN = datetime(2026, 12, 23, 12, 0, tzinfo=NY)


def _readn(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            break
        buf += part
    return buf


def _ws_text(payload):
    data = payload.encode("utf-8")
    n = len(data)
    if n < 126:
        head = bytes([0x81, n])
    elif n < 65536:
        head = bytes([0x81, 126]) + struct.pack("!H", n)
    else:
        head = bytes([0x81, 127]) + struct.pack("!Q", n)
    return head + data


def _play(frames):
    """Send these JSON frames from a relay on 127.0.0.1 and read them back."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    box = {}

    def serve():
        conn, _ = server.accept()
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            key = ""
            for line in req.decode("latin1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + GUID).encode()).digest()
            ).decode()
            conn.sendall(
                ("HTTP/1.1 101 Switching Protocols\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Accept: %s\r\n\r\n" % accept).encode()
            )
            for frame in frames:
                conn.sendall(_ws_text(json.dumps(frame)))
            conn.sendall(b"\x88\x00")
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        key = base64.b64encode(b"l6-relay-key!!").decode()
        client.sendall(
            ("GET /ws HTTP/1.1\r\n"
             "Host: 127.0.0.1\r\n"
             "Upgrade: websocket\r\n"
             "Connection: Upgrade\r\n"
             "Sec-WebSocket-Key: %s\r\n"
             "Sec-WebSocket-Version: 13\r\n\r\n" % key).encode()
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += client.recv(4096)
        rest = buf.split(b"\r\n\r\n", 1)[1]
        state = AnswerFrames()

        def take(n):
            nonlocal rest
            while len(rest) < n:
                more = client.recv(4096)
                if not more:
                    break
                rest += more
            got = rest[:n]
            rest = rest[n:]
            return got

        while True:
            hdr = take(2)
            if len(hdr) < 2:
                break
            opcode = hdr[0] & 0x0F
            ln = hdr[1] & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", take(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", take(8))[0]
            data = take(ln)
            if opcode == 8:
                break
            if opcode != 1:
                continue
            frame = json.loads(data.decode())
            text = frame.get("payload") if frame.get("payload") is not None else None
            state.take(frame, text)
        box["state"] = state
    finally:
        client.close()
        server.close()
        thread.join(timeout=2)
    return box["state"]


def _expect(name, frames, want, raises=False):
    state = _play(frames)
    if raises:
        try:
            state.result()
        except RuntimeError as exc:
            if want not in str(exc):
                raise SystemExit("%s raised %s" % (name, exc))
            return
        raise SystemExit("%s did not raise" % name)
    got = state.result()
    if got != want:
        raise SystemExit("%s got %r" % (name, got))


def frames():
    twice = "The bell rings at noon. The bell rings at noon."
    _expect("pieces then whole", [
        {"type": "chunk", "seq": 0, "payload": "part one "},
        {"type": "chunk", "seq": 1, "payload": "part two"},
        {"type": "complete", "seq": 2, "payload": "THE WHOLE"},
    ], "THE WHOLE")
    _expect("pieces only", [
        {"type": "chunk", "seq": 0, "payload": "A"},
        {"type": "chunk", "seq": 1, "payload": "B"},
    ], "worker error", raises=True)
    _expect("whole only", [
        {"type": "complete", "seq": 0, "payload": "ONLY"},
    ], "ONLY")
    _expect("piece twice", [
        {"type": "chunk", "seq": 0, "payload": "Once"},
        {"type": "chunk", "seq": 0, "payload": "TWICE"},
    ], "worker error", raises=True)
    _expect("out of order", [
        {"type": "chunk", "seq": 2, "payload": "C"},
        {"type": "chunk", "seq": 0, "payload": "A"},
        {"type": "chunk", "seq": 1, "payload": "B"},
    ], "worker error", raises=True)
    _expect("missing piece but whole", [
        {"type": "chunk", "seq": 0, "payload": "A"},
        {"type": "chunk", "seq": 2, "payload": "C"},
        {"type": "complete", "seq": 3, "payload": "WHOLE"},
    ], "WHOLE")
    _expect("telemetry", [
        {"type": "chunk", "seq": 0, "payload": "Answer"},
        {"type": "chunk", "kind": "stats", "seq": 1, "payload": "{\"promptTokens\": 4}"},
        {"type": "metadata", "seq": 2, "payload": "sources"},
        {"type": "chunk", "kind": "reasoning", "seq": 3, "payload": "hidden"},
    ], "worker error", raises=True)
    _expect("error after pieces", [
        {"type": "chunk", "seq": 0, "payload": "Hello "},
        {"type": "chunk", "seq": 1, "payload": "there"},
        {"type": "error", "message": "worker stopped", "code": "WORKER"},
    ], "worker stopped", raises=True)
    _expect("sentence twice", [
        {"type": "chunk", "seq": 0, "payload": "The bell rings at noon. "},
        {"type": "complete", "seq": 1, "payload": twice},
    ], twice)
    _expect("error alone", [
        {"type": "error", "error": "worker stopped"},
    ], "worker stopped", raises=True)
    _expect("empty complete uses pieces", [
        {"type": "chunk", "seq": 1, "totalChunks": 2, "payload": "A"},
        {"type": "chunk", "seq": 2, "totalChunks": 2, "payload": "B"},
        {"type": "complete", "seq": 3, "totalChunks": 2, "payload": ""},
    ], "AB")
    _expect("empty complete missing piece", [
        {"type": "chunk", "seq": 1, "totalChunks": 2, "payload": "A"},
        {"type": "complete", "seq": 3, "totalChunks": 2, "payload": ""},
    ], "worker error", raises=True)
    _expect("rate limit waits", [
        {"type": "chunk", "seq": 1, "totalChunks": 1, "payload": "kept"},
        {"type": "error", "code": "RATE_LIMITED", "droppedSeq": 3, "message": "rate limited"},
        {"type": "complete", "seq": 2, "totalChunks": 1, "payload": "WHOLE AFTER LIMIT"},
    ], "WHOLE AFTER LIMIT")
    _expect("envelope", [
        {"type": "complete", "seq": 1, "payload": json.dumps(
            {"v": 2, "answer": "INSIDE", "searchContext": []})},
    ], "INSIDE")


class _Gateway(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/models"):
            self._json(200, {"models": self.server.models})
            return
        self._json(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        body = json.loads(raw.decode() or "{}")
        name = ""
        for model in self.server.models:
            if model.get("id") == body.get("modelId"):
                name = model.get("name") or ""
        self.server.posts.append(name)
        if name in self.server.open_names:
            self._json(200, {"reqId": "req-" + name})
            return
        self._json(200, {})


def _gateway(models, open_names):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Gateway)
    httpd.models = models
    httpd.open_names = set(open_names)
    httpd.posts = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _models_from(httpd):
    import urllib.request
    url = "http://127.0.0.1:%d/api/models" % httpd.server_address[1]
    with urllib.request.urlopen(url, timeout=5) as res:
        return json.loads(res.read().decode())["models"]


def _draw(httpd):
    import urllib.request

    def draw(model):
        url = "http://127.0.0.1:%d/api/sessions/sortition/request" % httpd.server_address[1]
        req = urllib.request.Request(
            url,
            data=json.dumps({"modelId": model["id"]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            body = json.loads(res.read().decode())
        if not body.get("reqId"):
            raise RuntimeError("no worker is running %s at the moment" % model.get("name"))
        return body, body["reqId"]

    return draw


MODELS = [
    {"id": "gemma", "name": "gemma4:26b"},
    {"id": "mistral", "name": "mistral-small:24b"},
]


def gateway():
    if AIVM_MODEL != "gemma4:26b" or AIVM_MODEL_FALLBACK != "mistral-small:24b":
        raise SystemExit("defaults %s %s" % (AIVM_MODEL, AIVM_MODEL_FALLBACK))
    first = _gateway(MODELS, {"gemma4:26b"})
    try:
        chosen, _, _ = choose_model(_models_from(first), AIVM_MODEL, AIVM_MODEL_FALLBACK, _draw(first))
        if chosen["name"] != "gemma4:26b" or first.posts != ["gemma4:26b"]:
            raise SystemExit("first there %s" % first.posts)
    finally:
        first.shutdown()

    missing = _gateway(MODELS, {"mistral-small:24b"})
    try:
        chosen, _, _ = choose_model(
            _models_from(missing), AIVM_MODEL, AIVM_MODEL_FALLBACK, _draw(missing))
        if chosen["name"] != "mistral-small:24b" or missing.posts != ["gemma4:26b", "mistral-small:24b"]:
            raise SystemExit("first missing %s" % missing.posts)
    finally:
        missing.shutdown()

    both = _gateway(MODELS, set())
    try:
        try:
            choose_model(_models_from(both), AIVM_MODEL, AIVM_MODEL_FALLBACK, _draw(both))
        except RuntimeError as exc:
            if not str(exc).startswith("no worker is running"):
                raise
        else:
            raise SystemExit("both missing returned a model")
        if both.posts != ["gemma4:26b", "mistral-small:24b"]:
            raise SystemExit("both posts %s" % both.posts)
    finally:
        both.shutdown()


class _Rpc(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(n).decode() or "{}")
        method = req.get("method")
        if method == "eth_chainId":
            result = hex(9200)
        elif method == "eth_call":
            result = "0x" + int(self.server.wei).to_bytes(32, "big").hex()
        else:
            result = "0x0"
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def fees_and_limit():
    from web3 import Web3
    rpc = ThreadingHTTPServer(("127.0.0.1", 0), _Rpc)
    rpc.wei = 4 * 10 ** 16
    threading.Thread(target=rpc.serve_forever, daemon=True).start()
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:%d" % rpc.server_address[1]))
    try:
        first = model_fee_lcai("gemma4:26b", w3)
        rpc.wei = 7 * 10 ** 16
        changed = model_fee_lcai("gemma4:26b", w3)
    finally:
        rpc.shutdown()
    if abs(first - 0.04) > 1e-9 or abs(changed - 0.07) > 1e-9:
        raise SystemExit("fee %s %s" % (first, changed))

    folder = tempfile.mkdtemp(prefix="l6-limit-")
    try:
        limit = FreeLimit(folder, visitor_limit=12, app_limit=300, lcai_limit=12, clock=lambda: WHEN)
        if limit.take_fee(changed):
            raise SystemExit("take fee blocked early")
        if abs(limit.lcai_spent() - 0.07) > 1e-9:
            raise SystemExit("stored fee %s" % limit.lcai_spent())
        again = FreeLimit(folder, visitor_limit=12, app_limit=300, lcai_limit=12, clock=lambda: WHEN)
        if abs(again.lcai_spent() - 0.07) > 1e-9:
            raise SystemExit("restart lost the fee")
        over = os.path.join(folder, "over")
        os.makedirs(over)
        with open(os.path.join(over, "free-limit.json"), "w", encoding="utf-8") as handle:
            json.dump({"day": "2026-12-23", "app": 1, "lcai": 12.0, "visitors": {}}, handle)
        capped = FreeLimit(over, visitor_limit=12, app_limit=300, lcai_limit=12, clock=lambda: WHEN)
        if capped.snapshot()["app"] != 1:
            raise SystemExit("count %s" % capped.snapshot()["app"])
        blocked = capped.fee_block(0.04)
        if blocked != MSG_APP:
            raise SystemExit("limit words %r" % blocked)
        if capped.take_fee(0.04) != MSG_APP:
            raise SystemExit("take did not stop")
        if abs(capped.lcai_spent() - 12.0) > 1e-9:
            raise SystemExit("fee changed after the stop")
        restarted = FreeLimit(over, lcai_limit=12, clock=lambda: WHEN)
        if restarted.snapshot()["app"] != 1 or abs(restarted.lcai_spent() - 12.0) > 1e-9:
            raise SystemExit("restart mid-day lost the folder")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def redirect():
    server_path = os.path.join(ROOT, "orcaguard-server.py")
    if not os.path.isfile(server_path):
        return
    folder = tempfile.mkdtemp(prefix="l6-redirect-")
    os.environ["DATA_DIR"] = folder
    os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("orcaguard_l6_redirect", server_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        page = mod.railway_page_target(
            "orcaguard-production.up.railway.app", "/", "")
        api = mod.railway_page_target(
            "orcaguard-production.up.railway.app", "/api/health", "")
        other = mod.railway_page_target("orcaguard.win", "/", "")
        if page != "https://orcaguard.win/":
            raise SystemExit("redirect %s" % page)
        if api is not None or other is not None:
            raise SystemExit("api or public host moved")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        os.environ.pop("DATA_DIR", None)


def main():
    frames()
    gateway()
    fees_and_limit()
    redirect()
    data = os.path.join(ROOT, ".data")
    if os.path.isdir(data):
        raise SystemExit(".data was created")
    print("L6 FRAMES 9 GATEWAY 3 FEE 2 LIMIT 1")


if __name__ == "__main__":
    main()

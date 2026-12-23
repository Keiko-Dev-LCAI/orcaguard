"""Pretend gateway: jobs open one at a time, answers wait side by side. No paid job."""

import base64
import json
import os
import sys
import tempfile
import threading
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import websocket
import aivm_client as A
import free_limit as F
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH, SECP256R1, generate_private_key, EllipticCurvePublicNumbers,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

real_time = time.time
real_sleep = time.sleep
PRIV = generate_private_key(SECP256R1())
NUMS = PRIV.public_key().public_numbers()
PUB = "0x04" + NUMS.x.to_bytes(32, "big").hex() + NUMS.y.to_bytes(32, "big").hex()
FEE = {"gemma4:26b": 0.04, "mistral-small:24b": 0.05}
S = {}
LOCK = threading.Lock()


def _begin_step(name):
    with LOCK:
        S["step_on"][name] += 1
        if S["step_on"][name] > 1:
            S["step_refused"] += 1
            S["step_on"][name] -= 1
            return False
    return True


def _end_step(name):
    with LOCK:
        S["step_on"][name] -= 1


class R:
    def __init__(self, code, body):
        self.status_code = code
        self._b = body
        self.content = b"x"
        self.text = json.dumps(body)

    def json(self):
        return self._b

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class Req:
    def get(self, url, **kwargs):
        if url.endswith("/api/models"):
            names = ["llama3-8b", "gemma4:26b", "mistral-small:24b"]
            return R(200, {"models": [{"name": name, "id": name} for name in names]})
        if url.endswith("/token"):
            sid = url.split("/sessions/")[1].split("/")[0]
            token = "t" + sid
            S["sessions"][sid]["token"] = token
            return R(200, {"token": token})
        raise Exception("get")

    def request(self, method, url, json=None, **kwargs):
        if url.endswith("/api/balance"):
            S["balance_reads"] += 1
            if S["balance_mode"] == "topup" and S["balance_reads"] >= 2:
                S["prepaid"] = 1.0
            if S["balance_mode"] == "nonce" and S["balance_reads"] >= 3:
                S["prepaid"] = 1.0
            return R(200, {
                "balance": str(int(round(S["prepaid"] * 1e18))),
                "delegate": "0x" + ("11" * 20),
                "delegateAuthorized": True,
            })
        if url.endswith("/sortition/request"):
            if not _begin_step("draw"):
                return R(500, {"message": "step overlap"})
            try:
                if S.get("step_pause"):
                    real_sleep(S["step_pause"])
                S["draws"] += 1
                return R(200, {
                    "reqId": "0xab",
                    "worker": "0x" + ("22" * 20),
                    "workerEncryptionKey": PUB,
                    "disputerEncryptionKey": PUB,
                })
            finally:
                _end_step("draw")
        if url.endswith("/keys"):
            if not _begin_step("session"):
                return R(500, {"message": "step overlap"})
            try:
                if S.get("step_pause"):
                    real_sleep(S["step_pause"])
                S["keys"] += 1
                if S["fail_keys"] > 0:
                    S["fail_keys"] -= 1
                    return R(500, {"message": "session step failed"})
                raw = bytes.fromhex(json["encWorkerKey"][2:])
                point = EllipticCurvePublicNumbers(
                    int.from_bytes(raw[1:33], "big"),
                    int.from_bytes(raw[33:65], "big"),
                    SECP256R1(),
                ).public_key()
                key = AESGCM(PRIV.exchange(ECDH(), point)).decrypt(raw[65:77], raw[77:], None)
                sid = str(S["next_id"])
                S["next_id"] += 1
                S["sessions"][sid] = {"key": key}
                return R(200, {"sessionId": sid, "txHash": "0x1"})
            finally:
                _end_step("session")
        if url.endswith("/blobs"):
            sid = str(json["sessionId"])
            blob = base64.b64decode(json["data"])
            plain = AESGCM(S["sessions"][sid]["key"]).decrypt(blob[:12], blob[12:], None)
            S["sessions"][sid]["prompt"] = plain.decode()
            return R(200, {"blobHashes": ["0x1"]})
        if url.endswith("/messages"):
            return self._messages(url)
        raise Exception("request")

    def _messages(self, url):
        if not _begin_step("submit"):
            return R(500, {"message": "step overlap"})
        sid = url.rstrip("/").split("/")[-2]
        S["messages"] += 1
        try:
            if S.get("step_pause"):
                real_sleep(S["step_pause"])
            return self._messages_body(sid)
        finally:
            _end_step("submit")

    def _messages_body(self, sid):
        with LOCK:
            S["inflight"] += 1
            if S["inflight"] > 1:
                S["overlap"] += 1
            S["max_inflight"] = max(S["max_inflight"], S["inflight"])
        try:
            if S["busy_forever"] or S["busy_left"] > 0:
                if S["busy_left"] > 0:
                    S["busy_left"] -= 1
                return R(503, {"message": "submitter_busy"})
            if S["timeout_submit"]:
                raise Exception("Read timed out")
            S["prepaid"] -= FEE["gemma4:26b"]
            threading.Thread(target=_worker, args=(sid,), daemon=True).start()
            return R(200, {"jobId": sid})
        finally:
            with LOCK:
                S["inflight"] -= 1


def _worker(sid):
    ws = None
    for _ in range(50):
        ws = S["sessions"].get(sid, {}).get("ws")
        if ws is not None:
            break
        real_sleep(0.01)
    if ws is None:
        return
    key = S["sessions"][sid]["key"]
    prompt = S["sessions"][sid].get("prompt") or ""

    def enc(text):
        nonce = os.urandom(12)
        return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, text.encode(), None)).decode()

    if "FAILTHIS" in prompt:
        ws.on_message(ws, json.dumps({
            "type": "error", "code": "WORKER", "message": "worker died",
        }))
        return
    ws.on_message(ws, json.dumps({
        "type": "complete", "seq": 1, "totalChunks": 1, "payload": enc(prompt),
    }))


class WS:
    def __init__(self, url, on_message, on_open, on_error):
        self.on_message = on_message
        self.on_open = on_open
        self.on_error = on_error
        token = url.split("token=")[-1]
        for sid, item in S["sessions"].items():
            if item.get("token") == token:
                item["ws"] = self
                break

    def run_forever(self):
        self.on_open(self)

    def close(self):
        pass


def use_fast():
    A.time = types.SimpleNamespace(
        time=real_time,
        sleep=lambda seconds: real_sleep(min(float(seconds), 0.01)),
    )


def reset():
    S.clear()
    S.update({
        "prepaid": 5.0,
        "native": 5.0,
        "deposits": 0,
        "messages": 0,
        "keys": 0,
        "draws": 0,
        "inflight": 0,
        "max_inflight": 0,
        "overlap": 0,
        "sessions": {},
        "next_id": 1,
        "fail_keys": 0,
        "busy_left": 0,
        "busy_forever": False,
        "timeout_submit": False,
        "balance_mode": "plain",
        "balance_reads": 0,
        "nonce_inflight": False,
        "step_on": {"draw": 0, "session": 0, "submit": 0},
        "step_refused": 0,
        "step_pause": 0,
    })


def make_client(with_nonce=False):
    client = object.__new__(A.AIVMClient)
    client._req = Req()
    client._jwt = "x"
    client._jwt_exp = real_time() + 90000
    client._local_nonce = None
    client.last_worker = None
    client._account = types.SimpleNamespace(address="0x" + ("33" * 20))

    def get_balance(_addr):
        return int(S["native"] * 1e18)

    eth = types.SimpleNamespace(get_balance=get_balance)
    if with_nonce:
        def get_transaction_count(_addr, block):
            if S["nonce_inflight"] and S["balance_reads"] < 3:
                return 5 if block == "pending" else 4
            return 4
        eth.get_transaction_count = get_transaction_count
    client._w3 = types.SimpleNamespace(eth=eth)
    client._registry = types.SimpleNamespace(functions=types.SimpleNamespace(
        deposit=lambda: 0,
        depositAndAuthorize=lambda _delegate: 0,
    ))

    def send(_fn, gas=0, value=0, label=""):
        S["deposits"] += 1
        S["prepaid"] += value / 1e18

    client._send_contract_tx = send
    return client


def ask(client, prompt, timeout_secs=30):
    return client.run_inference(prompt, timeout_secs=timeout_secs, meter=True)


def together(client, prompts, timeout_secs=30):
    out = [None] * len(prompts)

    def run(index):
        try:
            out[index] = ("ok", ask(client, prompts[index], timeout_secs))
        except Exception as exc:
            out[index] = ("err", str(exc))

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(prompts))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)
    return out


def main():
    websocket.WebSocketApp = WS
    A.model_fee_lcai = lambda name, w3=None: FEE[name]
    A._builtin_print = lambda *args, **kwargs: None
    use_fast()
    folder = tempfile.mkdtemp(prefix="og-l6f-")
    limiter = F.FreeLimit(folder)
    limiter.lcai_limit = 100.0
    A.set_limiter(limiter)

    reset()
    client = make_client()
    prompts = ["visitor-%d is this site a lookalike" % i for i in range(5)]
    got = together(client, prompts)
    if [item[1] for item in got] != prompts or S["overlap"] or S["max_inflight"] != 1:
        raise SystemExit("five at once")

    reset()
    S["busy_left"] = 1
    client = make_client()
    if ask(client, "busy once") != "busy once" or S["messages"] != 2:
        raise SystemExit("busy once")

    reset()
    S["busy_left"] = 3
    client = make_client()
    if ask(client, "busy three") != "busy three" or S["messages"] != 4:
        raise SystemExit("busy three")

    reset()
    S["busy_forever"] = True
    client = make_client()
    spent_before = limiter.lcai_spent()
    try:
        ask(client, "busy forever")
    except Exception as exc:
        if str(exc) != "busy, try again" or abs(limiter.lcai_spent() - spent_before) > 1e-9:
            raise SystemExit("busy forever")
    else:
        raise SystemExit("busy forever")
    if S["messages"] != 21:
        raise SystemExit("busy forever count")

    reset()
    S["fail_keys"] = 1
    spent_before = limiter.lcai_spent()
    client = make_client()
    if ask(client, "keys once") != "keys once" or S["keys"] != 2 or S["messages"] != 1:
        raise SystemExit("session 500")
    if abs(limiter.lcai_spent() - spent_before - 0.04) > 1e-9:
        raise SystemExit("retry fee")

    reset()
    S["timeout_submit"] = True
    client = make_client()
    try:
        ask(client, "submit timeout")
    except Exception as exc:
        if "Read timed out" not in str(exc) or S["messages"] != 1:
            raise SystemExit("submit once")
    else:
        raise SystemExit("submit once")

    reset()
    S["prepaid"] = 0.01
    S["balance_mode"] = "topup"
    client = make_client()
    if ask(client, "other program topped up") != "other program topped up" or S["deposits"] != 0:
        raise SystemExit("second top-up")

    reset()
    S["prepaid"] = 0.01
    S["balance_mode"] = "nonce"
    S["nonce_inflight"] = True
    client = make_client(with_nonce=True)
    if ask(client, "top-up already sent") != "top-up already sent" or S["deposits"] != 0:
        raise SystemExit("nonce top-up")

    reset()
    S["prepaid"] = 0.04
    S["native"] = 0.06
    client = make_client()
    pair = together(client, ["only one", "the other"])
    oks = [item for item in pair if item[0] == "ok"]
    errs = [item for item in pair if item[0] == "err"]
    if len(oks) != 1 or len(errs) != 1 or S["deposits"] != 0 or "too low" not in errs[0][1]:
        raise SystemExit("one balance")
    if oks[0][1] not in ("only one", "the other"):
        raise SystemExit("one answer")

    reset()
    S["prepaid"] = 5.0
    S["native"] = 5.0
    client = make_client()
    mixed = together(client, ["alpha", "FAILTHIS", "beta", "gamma"])
    good = sorted(item[1] for item in mixed if item[0] == "ok")
    bad = [item for item in mixed if item[0] == "err"]
    if good != ["alpha", "beta", "gamma"] or len(bad) != 1:
        raise SystemExit("one failure")

    count_dir = tempfile.mkdtemp(prefix="og-l6f-count-")
    counter = F.FreeLimit(count_dir, app_limit=300)
    for i in range(299):
        token, why = counter.reserve("seed-%d" % i)
        if token is None:
            raise SystemExit("seed count")
    accepted = []
    gate = threading.Lock()

    def reserve_one(i):
        token, _why = counter.reserve("late-%d" % i)
        with gate:
            accepted.append(token is not None)

    threads = [threading.Thread(target=reserve_one, args=(i,)) for i in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if accepted.count(True) != 1:
        raise SystemExit("count 299")

    reset()
    S["step_pause"] = 0.2
    client = make_client()
    prompts = ["six-%d" % i for i in range(6)]
    out = [None] * 6
    times = [0.0] * 6
    started = real_time()

    def run_one(index):
        began = real_time()
        try:
            out[index] = ("ok", ask(client, prompts[index], 30))
        except Exception as exc:
            out[index] = ("err", str(exc)[:40])
        times[index] = real_time() - began

    threads = [threading.Thread(target=run_one, args=(i,)) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)
    wall = real_time() - started
    print("L6G SIX", " ".join("%.2f" % item for item in times), "wall", round(wall, 2))
    if [item[1] for item in out] != prompts or S["step_refused"] or wall >= 3.0:
        raise SystemExit("six")

    reset()
    client = make_client()
    spent = limiter.lcai_spent()
    seen = client._thread_state()
    seen.budget = 360
    seen.deadline = real_time() + 80
    try:
        client._open_job("eighty", None, None, True)
    except Exception as exc:
        if str(exc) != "busy, try again" or S["draws"] or S["deposits"] or S["messages"]:
            raise SystemExit("eighty")
        if abs(limiter.lcai_spent() - spent) > 1e-9:
            raise SystemExit("eighty paid")
    else:
        raise SystemExit("eighty opened")

    print("L6F PARALLEL")
    print("L6G EIGHTY")


if __name__ == "__main__":
    main()

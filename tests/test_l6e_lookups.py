"""Pretend lookups on 127.0.0.1, then one real public nonce. No paid job.

A failed lookup is not 0 and not "nothing found". The public address is not printed.
"""

import http.client
import importlib.util
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

folder = tempfile.mkdtemp(prefix="og-l6e-")
os.environ["DATA_DIR"] = folder
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
os.environ["ETHERSCAN_API_KEY"] = "test-key"
os.environ.pop("ETH_RPC_URL", None)
os.environ.pop("ETH_RPC_URLS", None)
for _name in list(os.environ):
    if _name.startswith("RAILWAY_"):
        os.environ.pop(_name, None)

spec = importlib.util.spec_from_file_location(
    "orcaguard_l6e_lookups", os.path.join(ROOT, "orcaguard-server.py"))
og = importlib.util.module_from_spec(spec)
sys.modules["orcaguard_l6e_lookups"] = og
spec.loader.exec_module(og)
og._free.visitor_limit = 500
og._free.app_limit = 500
og._free.lcai_limit = 100.0

ADDR = "0x" + ("11" * 20)
TOKEN = "0x" + ("ab" * 20)
PROMPTS = []
REAL_URLOPEN = urllib.request.urlopen


def run_inference(prompt):
    PROMPTS.append(prompt)
    if "trading bot" in prompt:
        return "VERDICT: HUMAN\nA person."
    return "VERDICT: SAFE\nLooks fine."


og.run_inference = run_inference
og.get_aivm_client = lambda: object()


class Mode:
    name = "data"


class _Resp:
    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def urlopen(req, timeout=10):
    url = getattr(req, "full_url", "") or str(req)
    mode = Mode.name
    if mode == "slow":
        raise TimeoutError("timed out")
    if mode == "down":
        raise OSError("connection down")
    if mode == "525":
        raise OSError("HTTP Error 525")
    if mode == "ratelimit":
        raise OSError("429 rate limit")
    if "etherscan" in url:
        if mode == "notok":
            body = {"status": "0", "message": "NOTOK", "result": "Missing/Invalid API Key"}
        elif mode == "empty":
            body = {"status": "0", "message": "No transactions found", "result": []}
        elif mode != "data":
            raise OSError("the lookup did not answer")
        elif "tokentx" in url:
            body = {
                "status": "1",
                "message": "OK",
                "result": [{
                    "to": ADDR.lower(),
                    "contractAddress": TOKEN,
                    "tokenName": "claim reward",
                    "tokenSymbol": "claim",
                }],
            }
        elif "getsourcecode" in url:
            body = {
                "status": "1",
                "message": "OK",
                "result": [{
                    "SourceCode": "contract X {}",
                    "ContractName": "X",
                    "CompilerVersion": "0.8.0",
                    "IsProxy": "0",
                }],
            }
        else:
            body = {
                "status": "1",
                "message": "OK",
                "result": [{
                    "from": "0x" + ("22" * 20),
                    "to": ADDR,
                    "timeStamp": "1700000000",
                }],
            }
        return _Resp(json.dumps(body).encode())
    if "lightscan" in url:
        if mode in ("down", "slow", "525", "ratelimit", "notok"):
            raise OSError("the lookup did not answer")
        if mode == "empty":
            return _Resp(b'{"items":[]}')
        return _Resp(json.dumps({
            "items": [{
                "to": {"hash": "0x" + ("33" * 20)},
                "token": {
                    "address_hash": TOKEN,
                    "name": "claim reward",
                    "symbol": "claim",
                    "decimals": "18",
                },
                "value": "1",
            }],
        }).encode())
    if mode in ("down", "slow", "525", "ratelimit", "notok"):
        raise OSError("the lookup did not answer")
    method = ""
    try:
        method = json.loads(req.data or b"{}").get("method") or ""
    except Exception:
        method = ""
    if method == "eth_getCode":
        result = "0x"
    elif mode == "empty":
        result = "0x0"
    elif method == "eth_getBalance":
        result = "0xde0b6b3a7640000"
    else:
        result = "0x5"
    return _Resp(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode())


urllib.request.urlopen = urlopen


class Server(socketserver.ThreadingMixIn, og.HTTPServer):
    daemon_threads = True


httpd = Server(("127.0.0.1", 0), og.Handler)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()


def call(method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    raw = None if body is None else json.dumps(body).encode()
    headers = {} if body is None else {"Content-Type": "application/json"}
    conn.request(method, path, body=raw, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode() or "{}")
    conn.close()
    return data


def wait_job(job_id):
    deadline = time.time() + 20
    while time.time() < deadline:
        data = call("GET", "/api/job?id=" + job_id)
        if data.get("status") in ("done", "error"):
            return data
        time.sleep(0.05)
    raise SystemExit("job")


FAILS = ("down", "slow", "525", "notok", "ratelimit")


def fail_text(blob):
    text = json.dumps(blob)
    if "No ERC-20 tokens found" in text:
        raise SystemExit("empty tokens on a failure")
    if "No activity or balance found" in text:
        raise SystemExit("no activity on a failure")
    if "0 outbound" in text:
        raise SystemExit("zero outbound")
    if "0 on Ethereum" in text:
        raise SystemExit("zero ethereum")
    return text


try:
    for mode in FAILS + ("empty", "data"):
        Mode.name = mode
        PROMPTS.clear()
        wallet = call("POST", "/api/check-wallet", {"address": ADDR})
        note = wallet.get("note") or ""
        facts = (wallet.get("facts") or {}).get("eth") or {}
        if mode in FAILS:
            fail_text(wallet)
            if "not available" not in note:
                raise SystemExit("wallet failure")
            if facts.get("nonce") not in (None,):
                raise SystemExit("wallet nonce")
        elif mode == "empty":
            if "No transactions found" not in note:
                raise SystemExit("wallet empty")
            if facts.get("nonce") != 0:
                raise SystemExit("wallet zero")
        else:
            if "5" not in note or "1.000000" not in note:
                raise SystemExit("wallet data")
            if facts.get("nonce") != 5:
                raise SystemExit("wallet count")

        before = len(PROMPTS)
        contract = call("POST", "/api/check-contract", {"address": ADDR, "lang": "en"})
        if not contract.get("jobId"):
            raise SystemExit("contract job")
        done = wait_job(contract["jobId"])
        answer = done.get("answer") or ""
        prompt = PROMPTS[-1] if len(PROMPTS) > before else ""
        if mode in FAILS:
            fail_text({"answer": answer, "prompt": prompt})
            if "not available" not in prompt or prompt.count("VERDICT:") != 1:
                raise SystemExit("contract prompt")
            if "VERDICT: SAFE" in answer or "VERDICT: CAUTION" not in answer:
                raise SystemExit("contract answer")
            if "No transactions found" in prompt and "not available" not in prompt:
                raise SystemExit("contract empty words")
        elif mode == "data":
            if "5" not in prompt or "VERDICT: SAFE" not in answer:
                raise SystemExit("contract data")

        before = len(PROMPTS)
        bot = call("POST", "/api/check-bot", {"address": ADDR, "lang": "en"})
        if not bot.get("jobId"):
            raise SystemExit("bot job")
        done = wait_job(bot["jobId"])
        answer = done.get("answer") or ""
        prompt = PROMPTS[-1] if len(PROMPTS) > before else ""
        if mode in FAILS:
            fail_text({"answer": answer, "prompt": prompt})
            if "not available" not in prompt or "0 outbound" in prompt:
                raise SystemExit("bot prompt")
            if prompt.count("VERDICT:") != 1:
                raise SystemExit("bot verdict lines")
            if "VERDICT: HUMAN" in answer or "VERDICT: UNCLEAR" not in answer:
                raise SystemExit("bot answer")
        elif mode == "data":
            if "5" not in prompt or "VERDICT: HUMAN" not in answer:
                raise SystemExit("bot data")

        air = call("POST", "/api/scan-airdrops", {"address": ADDR, "lang": "en"})
        if mode in FAILS:
            fail_text(air)
            message = air.get("message") or ""
            if "not available" not in message or "No transactions found" in message:
                raise SystemExit("airdrop failure")
            if air.get("jobId"):
                raise SystemExit("airdrop spent a failure")
        elif mode == "empty":
            message = air.get("message") or ""
            if "No transactions found" not in message or "No ERC-20 tokens found" in message:
                raise SystemExit("airdrop empty")
        else:
            if not air.get("jobId"):
                raise SystemExit("airdrop job")
            done = wait_job(air["jobId"])
            if "VERDICT: SAFE" not in (done.get("answer") or ""):
                raise SystemExit("airdrop data")

    urllib.request.urlopen = REAL_URLOPEN
    public = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
    counts = []
    for url in og._ETH_RPC_DEFAULTS:
        fact = og.chain_rpc((url,), "eth_getTransactionCount", [public, "latest"], timeout=20)
        if not fact.get("ok") or not fact.get("value"):
            raise SystemExit("public lookup failed")
        counts.append(int(fact["value"], 16))
    if len(set(counts)) != 1 or counts[0] < 5979:
        raise SystemExit("public nonce mismatch")
    print("PUBLIC_NONCE", counts[0])
    print("L6E LOOKUPS 7")
finally:
    httpd.shutdown()
    shutil.rmtree(folder, ignore_errors=True)
    os.environ.pop("DATA_DIR", None)
    os.environ.pop("ETHERSCAN_API_KEY", None)

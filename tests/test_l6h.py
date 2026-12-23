"""L6h: the Lightchain part of the prompt, the shared Etherscan line, and a draw that did not open.

No paid job. Token addresses are built in code. The page words are read from the file.
"""

import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import types
import urllib.request

os.environ["TMPDIR"] = "/mnt/storage/keiko-backup/.tmp-w3"
tempfile.tempdir = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

folder = tempfile.mkdtemp(prefix="og-l6h-")
os.environ["DATA_DIR"] = folder
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
os.environ.pop("ETHERSCAN_API_KEY", None)
os.environ.pop("ETH_RPC_URL", None)
os.environ.pop("ETH_RPC_URLS", None)
for _name in list(os.environ):
    if _name.startswith("DAILY_") or _name.startswith("RAILWAY_"):
        os.environ.pop(_name, None)

spec = importlib.util.spec_from_file_location(
    "orcaguard_l6h", os.path.join(ROOT, "orcaguard-server.py"))
og = importlib.util.module_from_spec(spec)
sys.modules["orcaguard_l6h"] = og
spec.loader.exec_module(og)

WORD = re.compile(r"(?<![A-Za-z0-9])LCAI(?![A-Za-z0-9])", re.I)
SENTENCE = "The AI network is busy. Nothing was used up. Try again in a minute."
FAKE_SENTENCE = "This is a fake."
OFFICIAL_SENTENCE = "This is the official address."
REAL_URLOPEN = urllib.request.urlopen
captured = []
logs = []


def hexaddr(body):
    return "0x" + body


TOKENS = (
    (hexaddr("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"), "USDC"),
    (hexaddr("95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE"), "SHIB"),
    (hexaddr("514910771AF9Ca656af840dff83E8264EcF986CA"), "LINK"),
    (hexaddr("6B175474E89094C44Da98b954EedeAC495271d0F"), "DAI"),
    (hexaddr("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"), "WETH"),
)


def run_inference(prompt):
    captured.append(prompt)
    if "trading bot" in prompt or "LIKELY" in prompt or "Analyze this EVM" in prompt:
        return "VERDICT: LIKELY HUMAN\nfacts seen"
    return "VERDICT: CAUTION\nnoted"


og.run_inference = run_inference
og.get_aivm_client = lambda: object()
og._free.visitor_limit = 100
og._free.app_limit = 100
real_print = og.print


def capturing_print(*args, **kwargs):
    logs.append(" ".join(str(item) for item in args))
    real_print(*args, **kwargs)


class _Resp:
    def __init__(self, body, code=200):
        self._body = body
        self.status = code
        self.code = code

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _rpc_result(value):
    return _Resp(json.dumps({"jsonrpc": "2.0", "id": 1, "result": value}).encode())


def prompt_urlopen(req, timeout=10):
    raw = req.data or b""
    url = getattr(req, "full_url", "") or str(req)
    if b"eth_call" in raw:
        return REAL_URLOPEN(req, timeout=timeout)
    if b"eth_getCode" in raw:
        result = "0x" if "lightchain" in url else ("0x" + ("60" * 80))
        return _rpc_result(result)
    if b"eth_getTransactionCount" in raw:
        return _rpc_result("0x10")
    if b"eth_getBalance" in raw:
        return _rpc_result("0x0")
    if "lightscan" in url:
        return _Resp(b'{"items":[]}')
    return REAL_URLOPEN(req, timeout=timeout)


class Fake(og.Handler):
    def __init__(self, body):
        self.body = body
        self.sent = []
        self.client_address = ("127.0.0.1", 9)
        self.headers = {}

    def _read_body(self):
        return self.body

    def _send_json(self, obj, code=200):
        self.sent.append((code, obj))

    def _send_error(self, msg, code=400):
        self.sent.append((code, {"error": msg}))


def _job_id(fake):
    for _code, obj in fake.sent:
        if isinstance(obj, dict) and obj.get("jobId"):
            return obj["jobId"]
    err = ""
    for _code, obj in fake.sent:
        if isinstance(obj, dict):
            err = str(obj.get("error") or obj.get("ok") or "")[:60]
    raise SystemExit("no job %s active %s" % (err, og._ai_active))


def _wait_prompt(before, job_id, limit=45):
    deadline = time.time() + limit
    while time.time() < deadline:
        if len(captured) > before:
            job = og._jobs.get(job_id) or {}
            if job.get("status") in ("done", "error"):
                return captured[-1], job
        time.sleep(0.05)
    raise SystemExit("no prompt")


def abi_string(text):
    raw = text.encode()
    pad = (32 - (len(raw) % 32)) % 32
    blob = (32).to_bytes(32, "big") + len(raw).to_bytes(32, "big") + raw + (b"\x00" * pad)
    return "0x" + blob.hex()


def abi_uint(number):
    return "0x" + int(number).to_bytes(32, "big").hex()


def contract_code():
    return "0x" + ("60" * 40)


try:
    urllib.request.urlopen = prompt_urlopen
    for address, symbol in TOKENS:
        before = len(captured)
        fake = Fake({"address": address, "lang": "en"})
        fake._handle_check_contract()
        prompt, _job = _wait_prompt(before, _job_id(fake))
        if WORD.search(prompt):
            raise SystemExit("lightchain part in " + symbol)
        if ("symbol=" + symbol) not in prompt:
            raise SystemExit("symbol missing " + symbol)
        if "name=not available" in prompt:
            raise SystemExit("name missing " + symbol)
        if "Ethereum token:" not in prompt:
            raise SystemExit("token facts missing " + symbol)
        if prompt.count("VERDICT:") != 1:
            raise SystemExit("verdict lines " + symbol)
        if "HONEYPOT CONTRACTS" not in prompt:
            raise SystemExit("rules missing " + symbol)
        if "WHERE LCAI IS NOT LISTED" in prompt:
            raise SystemExit("lightchain block in " + symbol)
        if "Name the token by the name and symbol" not in prompt:
            raise SystemExit("name rule missing " + symbol)
    print("L6H TOKENS 5")

    official = og.official_lcai_address()
    if not official:
        raise SystemExit("no official")
    block, about, _names, _symbols = og.token_fact_block(official, contract_code(), "0x")
    if OFFICIAL_SENTENCE not in block or FAKE_SENTENCE in block or not about:
        raise SystemExit("official fact")
    official_prompt = og._guard_prompt(
        "Name the token by the name and symbol in these facts.\n" + block,
        "en", "contract", about)
    if WORD.search(official_prompt) is None or "WHERE LCAI IS NOT LISTED" not in official_prompt:
        raise SystemExit("official prompt")
    if FAKE_SENTENCE in official_prompt or OFFICIAL_SENTENCE not in official_prompt:
        raise SystemExit("official wording")
    print("L6H OFFICIAL")

    saved_rpc = og.chain_rpc

    def canned_rpc(urls, method, params, timeout=8, deadline=None):
        if method != "eth_call":
            return {"ok": False, "value": None, "reason": "not available"}
        data = (params[0] or {}).get("data")
        table = {
            "0x06fdde03": abi_string("Pretend Token"),
            "0x95d89b41": abi_string("LCAI"),
            "0x313ce567": abi_uint(18),
            "0x18160ddd": abi_uint(1000),
        }
        if data not in table:
            return {"ok": False, "value": None, "reason": "not available"}
        return {"ok": True, "value": table[data], "reason": ""}

    og.chain_rpc = canned_rpc
    try:
        made = "0x" + ("44" * 20)
        block, about, _names, symbols = og.token_fact_block(made, contract_code(), "0x")
    finally:
        og.chain_rpc = saved_rpc
    if "symbol=LCAI" not in block or FAKE_SENTENCE not in block or OFFICIAL_SENTENCE in block:
        raise SystemExit("fake fact")
    if not about:
        raise SystemExit("fake about")
    fake_prompt = og._guard_prompt(
        "Name the token by the name and symbol in these facts.\n" + block,
        "en", "contract", about)
    if WORD.search(fake_prompt) is None or FAKE_SENTENCE not in fake_prompt:
        raise SystemExit("fake prompt")
    print("L6H FAKE")

    before = len(captured)
    plain = Fake({"question": "what is a honeypot zz-plain", "lang": "en"})
    plain._handle_ask()
    plain_prompt, _job = _wait_prompt(before, _job_id(plain), 15)
    if WORD.search(plain_prompt) or "WHERE LCAI IS NOT LISTED" in plain_prompt:
        raise SystemExit("plain ask")
    if "SAFE means" not in plain_prompt or "CAUTION means" not in plain_prompt or "DANGER needs" not in plain_prompt:
        raise SystemExit("verdict meanings")
    if plain_prompt.count("VERDICT:") != 1:
        raise SystemExit("plain verdict")

    before = len(captured)
    named = Fake({"question": "is Lightchain support real zz-chain", "lang": "en"})
    named._handle_ask()
    named_prompt, _job = _wait_prompt(before, _job_id(named), 15)
    if "WHERE LCAI IS NOT LISTED" not in named_prompt or WORD.search(named_prompt) is None:
        raise SystemExit("lightchain ask")
    print("L6H ASK")
    time.sleep(0.3)

    og.print = capturing_print
    os.environ["ETHERSCAN_API_KEY"] = "l6h-pretend-key"
    og._ES_PER_SEC = 100
    og._ES_NEXT = 0.0
    es_times = []
    es_lock = threading.Lock()

    def rate_urlopen(req, timeout=10):
        url = getattr(req, "full_url", "") or str(req)
        raw = req.data or b""
        if "etherscan" in url:
            now = time.time()
            with es_lock:
                es_times[:] = [stamp for stamp in es_times if now - stamp < 1.0]
                if len(es_times) >= 3:
                    body = {
                        "status": "0",
                        "message": "NOTOK",
                        "result": "Max calls per sec rate limit reached (3/sec)",
                    }
                else:
                    es_times.append(now)
                    if "tokentx" in url:
                        body = {
                            "status": "1",
                            "message": "OK",
                            "result": [{
                                "to": "0x" + ("22" * 20),
                                "contractAddress": "0x" + ("ab" * 20),
                                "tokenSymbol": "ZZ",
                            }],
                        }
                    else:
                        body = {
                            "status": "1",
                            "message": "OK",
                            "result": [{
                                "to": "0x" + ("33" * 20),
                                "timeStamp": "1700000000",
                            }],
                        }
            return _Resp(json.dumps(body).encode())
        if "lightscan" in url:
            return _Resp(b'{"items":[]}')
        if b"eth_getCode" in raw:
            return _rpc_result("0x")
        if b"eth_getTransactionCount" in raw:
            return _rpc_result("0x10")
        return _rpc_result("0x0")

    urllib.request.urlopen = rate_urlopen
    before = len(captured)
    jobs = []
    for index in range(6):
        fake = Fake({"address": "0x" + (str(index + 1) * 40), "lang": "en"})
        fake._handle_check_bot()
        jobs.append(_job_id(fake))
    deadline = time.time() + 30
    while time.time() < deadline:
        finished = 0
        for job_id in jobs:
            if (og._jobs.get(job_id) or {}).get("status") in ("done", "error"):
                finished += 1
        if finished == 6 and len(captured) >= before + 6:
            break
        time.sleep(0.05)
    else:
        raise SystemExit("six bots")
    answers = []
    for job_id in jobs:
        job = og._jobs.get(job_id) or {}
        answers.append(job.get("answer") or "")
    for prompt in captured[before:]:
        if "Could not look this up" in prompt and "Ethereum transactions" in prompt:
            raise SystemExit("bot prompt dropped transactions")
        if "ZZ" not in prompt or "Ethereum ERC-20" not in prompt:
            raise SystemExit("bot facts")
    for answer in answers:
        if "Could not look this up" in answer:
            raise SystemExit("bot answer dropped a lookup")
        if "LIKELY HUMAN" not in answer:
            raise SystemExit("bot answer")
    log_text = "\n".join(logs)
    if "Max calls per sec rate limit reached (3/sec)" not in log_text:
        raise SystemExit("reason not logged")
    if "l6h-pretend-key" in log_text:
        raise SystemExit("log leaked the key")
    if og._ES_PER_SEC != 3:
        raise SystemExit("limit not learned")
    print("L6H RATE")

    import aivm_client as A

    class R:
        def __init__(self, code, body):
            self.status_code = code
            self._b = body
            self.content = json.dumps(body).encode()
            self.text = json.dumps(body)

        def json(self):
            return self._b

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(self.status_code)

    class Req:
        def __init__(self, mode, counter):
            self.mode = mode
            self.counter = counter

        def get(self, url, **kwargs):
            if str(url).endswith("/api/models"):
                return R(200, {"models": [
                    {"name": "gemma4:26b", "id": "gemma"},
                    {"name": "mistral-small:24b", "id": "mistral"},
                ]})
            raise Exception("get")

        def request(self, method, url, json=None, **kwargs):
            if str(url).endswith("/api/balance"):
                return R(200, {
                    "balance": str(10 ** 20),
                    "delegate": "0x" + ("11" * 20),
                    "delegateAuthorized": True,
                })
            if str(url).endswith("/sortition/request"):
                self.counter["draws"] += 1
                if self.mode == "500":
                    return R(500, {"message": "internal"})
                if self.mode == "cut":
                    raise Exception("Read timed out.")
                if self.mode == "noworker":
                    return R(503, {"message": "no eligible workers for model"})
            raise Exception("request")

    A.model_fee_lcai = lambda name, w3=None: 0.05
    draw_log = io.StringIO()
    real_stdout = sys.stdout

    def one_draw(mode):
        counter = {"draws": 0, "deposits": 0}
        client = object.__new__(A.AIVMClient)
        client._req = Req(mode, counter)
        client._jwt = "x"
        client._jwt_exp = time.time() + 90000
        client._local_nonce = None
        client._promised = 0
        client._w3 = types.SimpleNamespace(eth=types.SimpleNamespace(
            get_balance=lambda _addr: 10 ** 20,
        ))
        client._account = types.SimpleNamespace(address="0x" + ("33" * 20))

        def send(*args, **kwargs):
            counter["deposits"] += 1

        client._send_contract_tx = send
        sys.stdout = draw_log
        try:
            client.run_inference("hello", timeout_secs=30, meter=True)
        except Exception as exc:
            return counter, str(exc)
        finally:
            sys.stdout = real_stdout
        raise SystemExit("draw returned")

    got, text = one_draw("500")
    if got["draws"] != 6 or got["deposits"] != 0 or text != SENTENCE:
        raise SystemExit("draw 500 draws %s deposits %s" % (got["draws"], got["deposits"]))
    if "status 500" not in draw_log.getvalue():
        raise SystemExit("draw 500 log")
    draw_log.seek(0)
    draw_log.truncate(0)
    got, text = one_draw("cut")
    if got["draws"] != 6 or got["deposits"] != 0 or text != SENTENCE:
        raise SystemExit("draw cut draws %s deposits %s" % (got["draws"], got["deposits"]))
    if "status none" not in draw_log.getvalue():
        raise SystemExit("draw cut log")
    draw_log.seek(0)
    draw_log.truncate(0)
    got, text = one_draw("noworker")
    if got["draws"] != 2 or got["deposits"] != 0 or text != SENTENCE:
        raise SystemExit("draw no worker draws %s deposits %s" % (got["draws"], got["deposits"]))
    print("L6H DRAW")

    job_id = "job-l6h-busy"
    og._remember_job(job_id, {"status": "pending", "ts": time.time()})

    def work():
        work.ai_mark["sent"] = True
        raise RuntimeError(SENTENCE)

    work.limit_token = None
    work.ai_mark = {"sent": False, "refused": False, "job_id": job_id}
    og._start_ai(work)
    deadline = time.time() + 5
    while time.time() < deadline:
        job = og._jobs.get(job_id) or {}
        if job.get("status") == "error":
            break
        time.sleep(0.02)
    if (og._jobs.get(job_id) or {}).get("error") != SENTENCE:
        raise SystemExit("page job")

    html = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    start = html.find("function pollFailText")
    end = html.find("// ── Contract checker", start)
    body = html[start:end] if start >= 0 and end > start else ""
    if SENTENCE not in body or "no worker is running" not in body:
        raise SystemExit("page words")
    if "busy, try again" not in body or "ai_unfinished" not in body:
        raise SystemExit("page words")
    print("L6H PAGE")
    if os.path.isdir(os.path.join(ROOT, ".data")):
        raise SystemExit(".data was created")
    print("L6H CHECKS")
finally:
    urllib.request.urlopen = REAL_URLOPEN
    og.print = real_print
    sys.stdout = sys.__stdout__
    os.environ.pop("ETHERSCAN_API_KEY", None)
    os.environ.pop("DATA_DIR", None)
    shutil.rmtree(folder, ignore_errors=True)

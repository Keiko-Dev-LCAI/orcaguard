"""EIP-7702, Lightscan's empty answer, and the daily settings. No paid job.

The public token address is not printed.
"""

import http.client
import importlib.util
import io
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

folder = tempfile.mkdtemp(prefix="og-l6g-")
os.environ["DATA_DIR"] = folder
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
os.environ.pop("DAILY_VISITOR_ANSWERS", None)
os.environ.pop("DAILY_APP_ANSWERS", None)
os.environ.pop("DAILY_VISITOR_FAILS", None)
os.environ.pop("ETH_RPC_URL", None)
os.environ.pop("ETH_RPC_URLS", None)
REAL_KEY = os.environ.get("ETHERSCAN_API_KEY") or ""
if not REAL_KEY:
    os.environ["ETHERSCAN_API_KEY"] = "test-key"
for _name in list(os.environ):
    if _name.startswith("RAILWAY_"):
        os.environ.pop(_name, None)

spec = importlib.util.spec_from_file_location(
    "orcaguard_l6g", os.path.join(ROOT, "orcaguard-server.py"))
og = importlib.util.module_from_spec(spec)
sys.modules["orcaguard_l6g"] = og
spec.loader.exec_module(og)

HELPER = og.HELPER_WALLET
CODE_HELPER = "0xef0100" + ("ab" * 20)
CODE_CONTRACT = "0x" + ("60" * 30)
CODE_EMPTY = "0x"
USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
ADDR = "0x" + ("11" * 20)
PROMPTS = []
REAL_URLOPEN = urllib.request.urlopen
SOURCE_CALLS = []


def run_inference(prompt):
    PROMPTS.append(prompt)
    if "trading bot" in prompt:
        return "VERDICT: HUMAN\nA person."
    return "VERDICT: SAFE\nLooks fine."


og.run_inference = run_inference
og.get_aivm_client = lambda: object()


class Mode:
    eth = CODE_EMPTY
    lc = CODE_EMPTY
    source = "skip"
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


def _http_error(url, code, payload):
    return urllib.error.HTTPError(
        url, code, "error", {}, io.BytesIO(payload))


def urlopen(req, timeout=12):
    url = getattr(req, "full_url", "") or str(req)
    if "smart-contracts/" in url:
        SOURCE_CALLS.append(url)
    if Mode.name == "slow" or Mode.source == "slow" and "lightscan" in url:
        raise TimeoutError("timed out")
    if "lightscan" in url:
        if Mode.source == "404":
            raise _http_error(url, 404, b'{"message":"Not found"}')
        if Mode.source == "500":
            raise _http_error(url, 500, b'{"message":"nope"}')
        if Mode.source == "404other":
            raise _http_error(url, 404, b'{"message":"gone"}')
        if Mode.source == "slow":
            raise TimeoutError("timed out")
        return _Resp(b'{"items":[],"is_contract":false}')
    if "etherscan" in url:
        if "getsourcecode" in url:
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
    method = ""
    try:
        method = json.loads(req.data or b"{}").get("method") or ""
    except Exception:
        method = ""
    if method == "eth_getCode":
        result = Mode.lc if "lightchain" in url else Mode.eth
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


def call(method, path, body=None, timeout=30):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    raw = None if body is None else json.dumps(body).encode()
    headers = {} if body is None else {"Content-Type": "application/json"}
    conn.request(method, path, body=raw, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode() or "{}")
    conn.close()
    return data


def wait_job(job_id, limit=20):
    deadline = time.time() + limit
    while time.time() < deadline:
        data = call("GET", "/api/job?id=" + job_id)
        if data.get("status") in ("done", "error"):
            return data
        time.sleep(0.05)
    raise SystemExit("job")


def line_starting(prompt, prefix):
    for line in prompt.splitlines():
        text = line.strip()
        if text.startswith(prefix):
            return text
    return ""


def one_check(eth_code, lc_code, label):
    Mode.eth = eth_code
    Mode.lc = lc_code
    Mode.source = "404" if og.address_kind(lc_code) == "contract" else "skip"
    Mode.name = "data"
    SOURCE_CALLS.clear()
    PROMPTS.clear()
    wallet = call("POST", "/api/check-wallet", {"address": ADDR})
    note = wallet.get("note") or ""
    facts = wallet.get("facts") or {}
    eth_kind = (facts.get("eth") or {}).get("kind")
    lc_kind = (facts.get("lcai") or {}).get("kind")
    eth_is_helper = og.address_kind(eth_code) == "helper"
    lc_is_helper = og.address_kind(lc_code) == "helper"
    eth_is_contract = og.address_kind(eth_code) == "contract"
    lc_is_contract = og.address_kind(lc_code) == "contract"
    if eth_is_helper or lc_is_helper:
        if HELPER not in note or "smart-contract code" in note:
            raise SystemExit(label + " wallet helper")
        if (eth_is_helper and eth_kind != "wallet") or (lc_is_helper and lc_kind != "wallet"):
            raise SystemExit(label + " wallet kind")
    if eth_is_contract or lc_is_contract:
        if "smart contract" not in note or "smart-contract code" not in note:
            raise SystemExit(label + " wallet contract")
        if (eth_is_contract and eth_kind != "contract") or (lc_is_contract and lc_kind != "contract"):
            raise SystemExit(label + " wallet kind")
    if og.address_kind(eth_code) == "wallet" and og.address_kind(lc_code) == "wallet":
        if "plain wallet (EOA)" not in note or "smart-contract code" in note:
            raise SystemExit(label + " wallet empty")
        if eth_kind != "wallet" or lc_kind != "wallet":
            raise SystemExit(label + " wallet kind")

    contract = call("POST", "/api/check-contract", {"address": ADDR, "lang": "en"})
    if not contract.get("jobId"):
        raise SystemExit(label + " contract job")
    done = wait_job(contract["jobId"])
    prompt = PROMPTS[-1] if PROMPTS else ""
    answer = done.get("answer") or ""
    if prompt.count("VERDICT:") != 1:
        raise SystemExit(label + " contract verdict")
    eth_line = line_starting(prompt, "Ethereum:")
    lc_line = line_starting(prompt, "Lightchain:")
    if eth_is_helper and (HELPER not in eth_line or "smart contract" in eth_line.lower()):
        raise SystemExit(label + " contract helper")
    if lc_is_helper and (HELPER not in lc_line or "smart contract" in lc_line.lower()):
        raise SystemExit(label + " contract helper lc")
    if eth_is_contract and "smart contract code present" not in eth_line:
        raise SystemExit(label + " contract code")
    if lc_is_contract and "contract code present" not in lc_line:
        raise SystemExit(label + " contract code lc")
    if og.address_kind(eth_code) == "wallet" and "NO contract code" not in eth_line:
        raise SystemExit(label + " contract empty")
    if "VERDICT: SAFE" not in answer or "Could not look this up" in answer:
        raise SystemExit(label + " contract safe")
    if lc_is_contract:
        if not SOURCE_CALLS:
            raise SystemExit(label + " source missing")
        if "Lightscan source" in prompt:
            raise SystemExit(label + " source failed")
    elif SOURCE_CALLS:
        raise SystemExit(label + " source asked")

    before = len(PROMPTS)
    bot = call("POST", "/api/check-bot", {"address": ADDR, "lang": "en"})
    if not bot.get("jobId"):
        raise SystemExit(label + " bot job")
    done = wait_job(bot["jobId"])
    prompt = PROMPTS[-1] if len(PROMPTS) > before else ""
    answer = done.get("answer") or ""
    if prompt.count("VERDICT:") != 1:
        raise SystemExit(label + " bot verdict")
    eth_line = line_starting(prompt, "Ethereum:")
    lc_line = line_starting(prompt, "Lightchain Mainnet")
    if eth_is_helper and (HELPER not in eth_line or "Smart contract" in eth_line):
        raise SystemExit(label + " bot helper")
    if lc_is_helper and (HELPER not in lc_line or "Smart contract" in lc_line):
        raise SystemExit(label + " bot helper lc")
    if eth_is_contract and "Smart contract" not in eth_line:
        raise SystemExit(label + " bot contract")
    if lc_is_contract and "Smart contract" not in lc_line:
        raise SystemExit(label + " bot contract lc")
    if og.address_kind(eth_code) == "wallet" and "Regular wallet" not in eth_line:
        raise SystemExit(label + " bot empty")
    if "not proof of a bot by itself" not in prompt:
        raise SystemExit(label + " years")
    if "concentrated on one or two routers" not in prompt:
        raise SystemExit(label + " routers")
    if HELPER not in prompt:
        raise SystemExit(label + " helper rule")
    if "VERDICT: HUMAN" not in answer or "Could not look this up" in answer:
        raise SystemExit(label + " bot human")


def limits_of(limit):
    return (limit.visitor_limit, limit.app_limit, limit.fail_limit)


try:
    if limits_of(og._free) != (12, 300, 5):
        raise SystemExit("settings missing")
    os.environ["DAILY_VISITOR_ANSWERS"] = "7"
    os.environ["DAILY_APP_ANSWERS"] = "40"
    os.environ["DAILY_VISITOR_FAILS"] = "2"
    if limits_of(og._make_free_limit()) != (7, 40, 2):
        raise SystemExit("settings set")
    os.environ["DAILY_VISITOR_ANSWERS"] = "no"
    os.environ["DAILY_APP_ANSWERS"] = "1.5"
    os.environ["DAILY_VISITOR_FAILS"] = "-1"
    if limits_of(og._make_free_limit()) != (12, 300, 5):
        raise SystemExit("settings wrong")
    for name in ("DAILY_VISITOR_ANSWERS", "DAILY_APP_ANSWERS", "DAILY_VISITOR_FAILS"):
        os.environ.pop(name, None)
    if limits_of(og._make_free_limit()) != (12, 300, 5):
        raise SystemExit("settings cleared")
    if og.address_kind("0xEF0100" + ("cd" * 20)) != "helper":
        raise SystemExit("helper case")
    if og.address_kind(CODE_EMPTY) != "wallet" or og.address_kind("0x0") != "wallet":
        raise SystemExit("empty kind")
    if og.address_kind(CODE_CONTRACT) != "contract" or og.address_kind("0xef0100") != "contract":
        raise SystemExit("contract kind")
    print("L6G SETTINGS")

    og._free.visitor_limit = 500
    og._free.app_limit = 500
    og._free.lcai_limit = 100.0
    one_check(CODE_HELPER, CODE_EMPTY, "eth helper")
    one_check(CODE_EMPTY, CODE_HELPER, "lc helper")
    one_check(CODE_CONTRACT, CODE_EMPTY, "eth contract")
    one_check(CODE_EMPTY, CODE_CONTRACT, "lc contract")
    one_check(CODE_EMPTY, CODE_EMPTY, "no code")
    print("L6G KIND")

    urllib.request.urlopen = urlopen
    Mode.source = "404"
    found = og.chain_lightscan("smart-contracts/missing")
    if not found.get("ok") or (found.get("value") or {}).get("items") != []:
        raise SystemExit("lightscan 404")
    Mode.source = "500"
    failed = og.chain_lightscan("smart-contracts/missing")
    if failed.get("ok") or not failed.get("reason"):
        raise SystemExit("lightscan 500")
    Mode.source = "slow"
    slow = og.chain_lightscan("smart-contracts/missing")
    if slow.get("ok") or slow.get("reason") != "too slow":
        raise SystemExit("lightscan slow")
    Mode.source = "404other"
    other = og.chain_lightscan("smart-contracts/missing")
    if other.get("ok"):
        raise SystemExit("lightscan other")
    print("L6G LIGHTSCAN")

    token, why = og._free.reserve("short-visitor")
    if not token or why:
        raise SystemExit("reserve")
    before = og._free.remaining("short-visitor")

    def work():
        raise RuntimeError("busy, try again")

    work.limit_token = token
    work.ai_mark = {"sent": True, "refused": False, "job_id": "job-short"}
    og._start_ai(work)
    deadline = time.time() + 5
    while time.time() < deadline:
        job = og._jobs.get("job-short") or {}
        if job.get("error") == "busy, try again" and og._free.remaining("short-visitor") == before + 1:
            break
        time.sleep(0.02)
    else:
        raise SystemExit("turn")
    print("L6G TURN")

    if not REAL_KEY:
        raise SystemExit("usdc key")
    urllib.request.urlopen = REAL_URLOPEN
    looked = og.chain_lightscan("smart-contracts/" + USDC, timeout=20)
    if not looked.get("ok"):
        raise SystemExit("usdc lightscan")
    SOURCE_CALLS.clear()
    PROMPTS.clear()

    def counting(req, timeout=12):
        url = getattr(req, "full_url", "") or str(req)
        if "smart-contracts/" in url:
            SOURCE_CALLS.append("source")
        return REAL_URLOPEN(req, timeout=timeout)

    urllib.request.urlopen = counting
    contract = call("POST", "/api/check-contract", {"address": USDC, "lang": "en"}, timeout=70)
    if not contract.get("jobId"):
        raise SystemExit("usdc job")
    done = wait_job(contract["jobId"], 70)
    prompt = PROMPTS[-1] if PROMPTS else ""
    answer = done.get("answer") or ""
    if "VERDICT: SAFE" not in answer or "Could not look this up" in answer:
        raise SystemExit("usdc safe")
    if "Lightscan: No transactions found" in prompt or "not a token there" not in prompt:
        raise SystemExit("usdc words")
    if SOURCE_CALLS or "Lightscan source" in prompt:
        raise SystemExit("usdc source")
    print("L6G USDC")
    print("L6G CHECKS")
finally:
    httpd.shutdown()
    shutil.rmtree(folder, ignore_errors=True)
    os.environ.pop("DATA_DIR", None)
    if not REAL_KEY:
        os.environ.pop("ETHERSCAN_API_KEY", None)
    for name in ("DAILY_VISITOR_ANSWERS", "DAILY_APP_ANSWERS", "DAILY_VISITOR_FAILS"):
        os.environ.pop(name, None)

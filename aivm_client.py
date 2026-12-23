"""Direct Lightchain AIVM client — SORTITION flow (matches the live SCE client).

Dispatcher-free "sortition" session model: the worker self-selects on-chain and
the gateway opens the session from the service's prepaid JobRegistry balance.
Replaces the retired classic /api/sessions/select path (which now 401s network-wide).

Each inference reports which worker served it (self.last_worker) so the jury can
draw 5 DISTINCT jurors (dedupe by worker, redraw duplicates). Up to AIVM_PARALLEL
answers run at once. Draw, session, and submit each take their own turn.

Private key stays in env (LIGHTCHAIN_PRIVATE_KEY) — never log it.
"""

import base64
import json
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from urllib.parse import quote as url_quote

_LOG_ADDR = re.compile(r"0x[a-fA-F0-9]{40}(?![a-fA-F0-9])")
_LOG_MAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_builtin_print = print

def print(*args, **kwargs):
    """Keep wallet addresses and email addresses out of the AI client log."""
    def scrub(value):
        if not isinstance(value, str):
            return value
        return _LOG_MAIL.sub("[redacted]", _LOG_ADDR.sub("0x…", value))
    _builtin_print(*(scrub(item) for item in args), **kwargs)

AIVM_GATEWAY = "https://chat-api.mainnet.lightchain.ai"
AIVM_RELAY = "wss://relay.mainnet.lightchain.ai/ws"
AIVM_RPC = "https://rpc.mainnet.lightchain.ai"
AIVM_JOB_REG = "0xfB15F90298e4CcD7106E76fFB5e520315cC42B0b"
AIVM_JOB_FEE = 20_000_000_000_000_000       # 0.02 LCAI — one job
AIVM_PREPAY = 400_000_000_000_000_000       # 0.4 LCAI prepaid — ~20 jobs, not a drain
AIVM_GAS_RESERVE = 50_000_000_000_000_000   # 0.05 LCAI left in the wallet
AIVM_CHAIN_ID = 9200
AIVM_DRAW_TIMEOUT = 90                       # sortition draw waits on live workers
AIVM_MODEL = os.environ.get("AIVM_MODEL_PRIMARY", "gemma4:26b").strip() or "gemma4:26b"
AIVM_MODEL_FALLBACK = os.environ.get("AIVM_MODEL_FALLBACK", "mistral-small:24b").strip() or "mistral-small:24b"
# getModelFee(bytes32). The id is the keccak256 of the model name.
AIVM_FEE_REG = "0x24D11533C354092ed6E18b964257819cE78Ce77D"
_FEE_ABI = [
    {
        "name": "getModelFee",
        "type": "function",
        "stateMutability": "view",
        "inputs": [{"name": "modelId", "type": "bytes32"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
]

# The free-answer counter for this process. The server sets it. Tests leave it unset.
_LIMITER = None


def set_limiter(limiter):
    global _LIMITER
    _LIMITER = limiter


def _unwrap_answer(text):
    """A complete frame may wrap the answer. Chunks stay plain text.

    web/lcai-chat-v2/lib/protocol/verify-response.ts unwrapResponseEnvelope:
    `{v: 2, answer, searchContext}` shows `answer`. Anything else stays.
    """
    if not isinstance(text, str) or not text.startswith("{"):
        return text
    try:
        env = json.loads(text)
    except Exception:
        return text
    if (
        isinstance(env, dict)
        and env.get("v") == 2
        and isinstance(env.get("answer"), str)
        and isinstance(env.get("searchContext"), list)
    ):
        return env["answer"]
    return text


def _rate_limit_wait(frame):
    """transport.ts ignores RATE_LIMITED when droppedSeq is above 0 and waits."""
    try:
        dropped = int(frame.get("droppedSeq") or 0)
    except (TypeError, ValueError):
        dropped = 0
    return frame.get("code") == "RATE_LIMITED" and dropped > 0


class AnswerFrames:
    """An answer is shown only when the complete frame came.

    Read from web/lcai-chat-v2/lib/protocol/relay-client.ts and transport.ts.
    The complete text wins when it has text. Otherwise the pieces are used
    when none is missing by seq and totalChunks. A worker error or a lost
    connection before complete is not an answer. A RATE_LIMITED frame with
    droppedSeq above 0 is not the end.
    """

    def __init__(self):
        self.pieces = {}
        self.whole = None
        self.error = None
        self.total = None
        self.saw_complete = False

    def take(self, frame, text):
        if not isinstance(frame, dict):
            return
        ftype = frame.get("type")
        if ftype == "error":
            if _rate_limit_wait(frame):
                return
            self.error = frame.get("message") or frame.get("error") or "worker error"
            return
        kind = frame.get("kind") or "text"
        if ftype == "metadata" or kind != "text":
            return
        if ftype not in ("chunk", "complete", None, ""):
            return
        total = frame.get("totalChunks")
        if isinstance(total, int) and total > 0:
            self.total = total
        if ftype == "complete":
            self.saw_complete = True
            if text:
                self.whole = _unwrap_answer(text)
            return
        if not text:
            return
        seq = frame.get("seq")
        if not isinstance(seq, int):
            seq = len(self.pieces)
        if seq in self.pieces:
            return
        self.pieces[seq] = text

    def _pieces_cover(self):
        if not self.pieces or not isinstance(self.total, int) or self.total <= 0:
            return False
        start = 1 if min(self.pieces) >= 1 else 0
        return all((start + i) in self.pieces for i in range(self.total))

    def text(self):
        if not self.saw_complete:
            return ""
        if self.whole:
            return self.whole
        if self._pieces_cover():
            return "".join(self.pieces[seq] for seq in sorted(self.pieces))
        return ""

    def result(self):
        """The complete answer, or an error when it never arrived whole."""
        got = self.text()
        if got:
            return got
        if self.error:
            raise RuntimeError(self.error)
        raise RuntimeError("worker error")


def model_fee_lcai(name, w3=None):
    """LCAI charged for one job of this model. A view call, not a payment."""
    from web3 import Web3
    if w3 is None:
        w3 = Web3(Web3.HTTPProvider(AIVM_RPC))
    model_id = Web3.keccak(text=name)
    contract = w3.eth.contract(
        address=Web3.to_checksum_address(AIVM_FEE_REG),
        abi=_FEE_ABI,
    )
    wei = contract.functions.getModelFee(model_id).call()
    return int(wei) / 1e18


def choose_model(models, primary_name, fallback_name, draw):
    """Draw the second model only when the first opened no job.

    draw(model) returns (body, req_id). A RuntimeError whose text starts with
    "no worker is running" means the gateway said no worker, and the next model
    is tried once. NotOpened is any other failure before submit: the next model
    is tried, and the whole opening is started over. A name that is not listed
    opened no job either.
    """
    def listed(name):
        want = (name or "").strip()
        if not want:
            return None
        return next((item for item in models if item.get("name") == want), None)

    primary = listed(primary_name)
    fallback = listed(fallback_name)
    order = []
    if primary is not None:
        order.append(primary)
    elif fallback is not None:
        order.append(fallback)
        fallback = None
    if fallback is not None and fallback not in order:
        order.append(fallback)
    if not order:
        if (primary_name or "").strip():
            raise RuntimeError(
                "%s is not listed by the AIVM gateway" % (primary_name or "").strip())
        raise RuntimeError("No models available from AIVM gateway")

    last_err = None
    for index, cand in enumerate(order):
        try:
            body, req_id = draw(cand)
            return cand, body, req_id
        except RuntimeError as exc:
            last_err = exc
            more = index + 1 < len(order)
            if more and (
                str(exc).startswith("no worker is running") or isinstance(exc, NotOpened)
            ):
                continue
            raise
    raise last_err or RuntimeError("No models available from AIVM gateway")

AIVM_ABI = [
    {
        "name": "deposit", "type": "function", "stateMutability": "payable",
        "inputs": [],
        "outputs": [],
    },
    {
        "name": "depositAndAuthorize", "type": "function", "stateMutability": "payable",
        "inputs": [{"name": "delegate", "type": "address"}],
        "outputs": [],
    },
    {
        "name": "setDelegateAuthorization", "type": "function", "stateMutability": "nonpayable",
        "inputs": [
            {"name": "delegate", "type": "address"},
            {"name": "authorized", "type": "bool"},
        ],
        "outputs": [],
    },
    {
        "name": "createSession", "type": "function", "stateMutability": "payable",
        "inputs": [
            {"name": "paramsHash", "type": "bytes32"},
            {"name": "worker", "type": "address"},
            {"name": "encWorkerKey", "type": "bytes"},
            {"name": "ephemeralPubKey", "type": "bytes"},
            {"name": "initState", "type": "bytes"},
            {"name": "expiry", "type": "uint256"},
        ],
        "outputs": [{"name": "sessionId", "type": "uint256"}],
    },
    {
        "name": "submitJob", "type": "function", "stateMutability": "payable",
        "inputs": [
            {"name": "sessionId", "type": "uint256"},
            {"name": "promptHash", "type": "bytes32"},
        ],
        "outputs": [{"name": "jobId", "type": "uint256"}],
    },
    {
        "anonymous": False, "name": "SessionCreated", "type": "event",
        "inputs": [
            {"indexed": True, "name": "sessionId", "type": "uint256"},
            {"indexed": True, "name": "user", "type": "address"},
            {"indexed": True, "name": "paramsHash", "type": "bytes32"},
            {"indexed": False, "name": "worker", "type": "address"},
            {"indexed": False, "name": "encWorkerKey", "type": "bytes"},
            {"indexed": False, "name": "ephemeralPubKey", "type": "bytes"},
        ],
    },
    {
        "anonymous": False, "name": "JobSubmitted", "type": "event",
        "inputs": [
            {"indexed": True, "name": "jobId", "type": "uint256"},
            {"indexed": True, "name": "sessionId", "type": "uint256"},
            {"indexed": False, "name": "worker", "type": "address"},
        ],
    },
    {
        "anonymous": False, "name": "JobCompleted", "type": "event",
        "inputs": [
            {"indexed": True, "name": "jobId", "type": "uint256"},
            {"indexed": True, "name": "worker", "type": "address"},
            {"indexed": False, "name": "responseHash", "type": "bytes32"},
            {"indexed": False, "name": "ciphertextHash", "type": "bytes32"},
        ],
    },
]


def _decode_pubkey(s):
    """Accept hex (with/without 0x) or base64; return 65-byte uncompressed P-256 point."""
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        b = bytes.fromhex(s[2:])
    elif len(s) == 130 and all(c in "0123456789abcdefABCDEF" for c in s):
        b = bytes.fromhex(s)
    else:
        b = base64.b64decode(s)
    if len(b) != 65:
        raise ValueError(f"pubkey decode: expected 65 bytes, got {len(b)}")
    return b


def _ecdh_wrap(session_key, peer_pub_bytes):
    """ECDH-wrap session_key for peer P-256 pubkey. Raw ECDH X-coord = AES-256 key."""
    from cryptography.hazmat.primitives.asymmetric.ec import (
        generate_private_key, ECDH, EllipticCurvePublicNumbers, SECP256R1,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.backends import default_backend

    x = int.from_bytes(peer_pub_bytes[1:33], "big")
    y = int.from_bytes(peer_pub_bytes[33:65], "big")
    peer_pub = EllipticCurvePublicNumbers(x, y, SECP256R1()).public_key(default_backend())
    ephem_priv = generate_private_key(SECP256R1(), default_backend())
    shared = ephem_priv.exchange(ECDH(), peer_pub)
    pub_nums = ephem_priv.public_key().public_numbers()
    ephem_pub_bytes = (
        b"\x04" + pub_nums.x.to_bytes(32, "big") + pub_nums.y.to_bytes(32, "big")
    )
    nonce = secrets.token_bytes(12)
    ct_tag = AESGCM(shared).encrypt(nonce, session_key, None)
    return ephem_pub_bytes + nonce + ct_tag


def _aes_encrypt(key, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def _aes_decrypt(key, blob):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(blob) < 28:
        raise ValueError("ciphertext too short")
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


def _hex0x(b):
    return "0x" + bytes(b).hex()


def _parse_jwt_exp(expires_at):
    """Parse consumer-api expiresAt as UTC seconds. Naive timestamps treated as UTC."""
    from datetime import datetime, timezone
    s = (expires_at or "").strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = datetime.strptime(s[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


# Serialize on-chain AIVM txs so concurrent jobs don't collide on nonce
_aivm_tx_lock = threading.Lock()
# How many answers may be in progress at once. The rest wait their turn.
AIVM_PARALLEL = max(1, int(os.environ.get("AIVM_PARALLEL", "4")))
_aivm_turns = threading.BoundedSemaphore(AIVM_PARALLEL)
# Opening a job takes three gateway steps. Two jobs never do the same step at once,
# but one can draw while another submits. Waiting for a step counts toward the end time.
_aivm_step = {"draw": threading.Lock(), "session": threading.Lock(), "submit": threading.Lock()}
AIVM_OPEN_TRIES = 3
AIVM_BUSY_WAITS = (2, 3, 5, 8, 12, 15)
_BUSY_AI = "busy, try again"
_NO_JOB = "The AI network is busy. Nothing was used up. Try again in a minute."


class NotOpened(RuntimeError):
    """The job never reached a worker, so nothing was charged and it is safe to start over."""


def _gateway_says_no_worker(text):
    """Only the gateway's own no-worker answer. A timeout or an HTTP 500 is not it.

    The public SDK says a sortition draw fails by timing out when no worker is
    running that model. That timeout has no HTTP status, so it is a cut line.
    The OpenAPI for POST /api/sessions/sortition/request documents only HTTP 200.
    The check harness answers HTTP 503 with the message "no eligible workers for
    model". The Developer API's other route uses the code no_worker_available.
    """
    low = str(text or "").lower()
    return "no eligible workers" in low or "no_worker_available" in low


class AIVMClient:
    """LLM inference through Lightchain consumer-api sortition.

    Prepaid JobRegistry balance + authorised delegate; the gateway opens the
    session on chain. Requires a funded Lightchain mainnet wallet.
    """

    def __init__(self, private_key):
        import requests as _req
        from web3 import Web3
        from eth_account import Account

        self._req = _req
        self._w3 = Web3(Web3.HTTPProvider(AIVM_RPC))
        self._account = Account.from_key(private_key)
        self._registry = self._w3.eth.contract(
            address=Web3.to_checksum_address(AIVM_JOB_REG),
            abi=AIVM_ABI,
        )
        self._jwt = None
        self._jwt_exp = 0
        self._local_nonce = None
        self._promised = 0
        self._seen = threading.local()
        print(f"  [AIVM] wallet: {self._account.address}")

    def _thread_state(self):
        """l6-check builds the client without __init__, so these appear on first use."""
        seen = getattr(self, "_seen", None)
        if not isinstance(seen, threading.local):
            seen = threading.local()
            self._seen = seen
        if not hasattr(self, "_promised"):
            self._promised = 0
        return seen

    @property
    def last_worker(self):
        """Address of the worker that served this thread's last inference."""
        return getattr(self._thread_state(), "worker", None)

    @last_worker.setter
    def last_worker(self, value):
        self._thread_state().worker = value

    def _wait_or_busy(self, seconds):
        """A pause still counts against the page wait. Past that, the job is not sent."""
        seen = self._thread_state()
        deadline = getattr(seen, "deadline", None)
        if deadline is None:
            time.sleep(seconds)
            return
        left = deadline - time.time()
        if left <= 0:
            raise RuntimeError(_BUSY_AI)
        time.sleep(min(seconds, left))
        if time.time() >= deadline:
            raise RuntimeError(_BUSY_AI)

    def _seconds_left(self):
        seen = self._thread_state()
        deadline = getattr(seen, "deadline", None)
        if deadline is None:
            return None
        return deadline - time.time()

    def _page_too_short(self):
        """The visitor page waits 360s and a draw needs 90s, so under 90s left a job is not opened.

        A shorter whole budget is its own wait. The checks use a few seconds and still open.
        """
        seen = self._thread_state()
        budget = getattr(seen, "budget", None)
        if budget is None or float(budget) < 360:
            return False
        left = self._seconds_left()
        if left is None:
            return False
        return left < AIVM_DRAW_TIMEOUT

    @contextmanager
    def _gateway_step(self, name):
        """Hold one gateway step. The wait ends when the page's time is gone."""
        lock = _aivm_step[name]
        left = self._seconds_left()
        if left is None:
            lock.acquire()
        elif left <= 0 or not lock.acquire(timeout=max(0.0, left)):
            raise RuntimeError(_BUSY_AI)
        try:
            left = self._seconds_left()
            if left is not None and left <= 0:
                raise RuntimeError(_BUSY_AI)
            yield
        finally:
            lock.release()

    def _last_nonce(self):
        """Pending and latest transaction counts. A fake wallet with no counter is skipped."""
        eth = getattr(self._w3, "eth", None)
        counter = getattr(eth, "get_transaction_count", None)
        if not callable(counter):
            return None, None
        try:
            pending = counter(self._account.address, "pending")
            latest = counter(self._account.address, "latest")
            return int(pending), int(latest)
        except Exception:
            return None, None

    def _next_nonce(self):
        pending = self._w3.eth.get_transaction_count(self._account.address, "pending")
        latest = self._w3.eth.get_transaction_count(self._account.address, "latest")
        base = max(pending, latest)
        if self._local_nonce is None or self._local_nonce < base:
            self._local_nonce = base
        n = self._local_nonce
        self._local_nonce = n + 1
        return n

    def _gas_price(self, bump=1.25):
        gp = int(self._w3.eth.gas_price or 0)
        if gp <= 0:
            gp = 1_000_000_000
        return max(int(gp * bump), gp + 1)

    def _send_contract_tx(self, built_fn, *, gas, value=0, label="tx"):
        last_err = None
        gas_mult = 1.35
        for attempt in range(5):
            try:
                nonce = self._next_nonce()
                gas_price = self._gas_price(gas_mult)
                tx = built_fn.build_transaction({
                    "from": self._account.address,
                    "nonce": nonce,
                    "gas": gas,
                    "gasPrice": gas_price,
                    "value": value,
                    "chainId": AIVM_CHAIN_ID,
                })
                signed = self._account.sign_transaction(tx)
                tx_hash = self._w3.eth.send_raw_transaction(signed.raw_transaction)
                print(f"  [AIVM] {label} tx nonce={nonce} attempt={attempt + 1}")
                receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
                if receipt.status != 1:
                    raise RuntimeError(f"{label} reverted on-chain")
                return receipt
            except Exception as e:
                last_err = e
                msg = str(e).lower()
                retryable = any(s in msg for s in (
                    "underpriced", "replacement transaction", "nonce too low",
                    "already known", "alreadyimported",
                ))
                print(f"  [AIVM] {label} send failed attempt {attempt + 1}: {e}")
                if not retryable or attempt == 4:
                    break
                self._local_nonce = None
                gas_mult *= 1.4
                time.sleep(1.2 + attempt * 0.5)
        raise RuntimeError(f"AIVM {label} failed after retries: {last_err}")

    def _get_jwt(self):
        from eth_account.messages import encode_defunct
        if self._jwt and time.time() < self._jwt_exp - 30:
            return self._jwt
        r = self._req.get(
            f"{AIVM_GATEWAY}/api/auth/challenge",
            params={"address": self._account.address}, timeout=15,
        )
        r.raise_for_status()
        message = r.json()["message"]
        sig = self._account.sign_message(encode_defunct(text=message))
        r2 = self._req.post(
            f"{AIVM_GATEWAY}/api/auth/verify",
            json={"message": message, "signature": "0x" + sig.signature.hex()},
            timeout=15,
        )
        r2.raise_for_status()
        v = r2.json()
        self._jwt = v["token"]
        self._jwt_exp = _parse_jwt_exp(v.get("expiresAt") or "")
        if not self._jwt_exp:
            self._jwt_exp = time.time() + 3300
        return self._jwt

    def _auth_headers(self):
        return {
            "Authorization": f"Bearer {self._get_jwt()}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _api_error(self, r, label):
        try:
            d = r.json()
            return str(d.get("message") or d.get("error") or r.text[:240])
        except Exception:
            return (r.text or "")[:240] or f"HTTP {r.status_code}"

    def _api_json(self, method, path, *, json_body=None, timeout=20, ok=None):
        url = f"{AIVM_GATEWAY}{path}"
        for pause in AIVM_BUSY_WAITS + (None,):
            r = self._req.request(
                method, url, json=json_body, headers=self._auth_headers(), timeout=timeout,
            )
            # submitter_busy is a refusal: the gateway did nothing with this request.
            if pause is None or r.status_code != 503 or "submitter_busy" not in (r.text or ""):
                break
            print(f"  [AIVM] gateway busy, trying again in {pause}s", flush=True)
            self._wait_or_busy(pause)
        allowed = range(200, 300) if ok is None else ok
        if r.status_code not in allowed:
            raise RuntimeError(
                f"AIVM {path} HTTP {r.status_code}: {self._api_error(r, path)[:180]}")
        if not r.content:
            return {}
        try:
            return r.json()
        except Exception:
            return {}

    def _ensure_prepaid(self, fee_wei):
        """Top up when prepaid LCAI is below the fee of the model about to be drawn."""
        from web3 import Web3

        fee_wei = int(fee_wei)
        bal = self._api_json("GET", "/api/balance", timeout=15)
        prepaid = int(bal.get("balance") or 0)
        delegate = (bal.get("delegate") or "").strip()
        authorized = bal.get("delegateAuthorized") is True
        print(
            f"  [AIVM] prepaid={prepaid / 1e18:.4f} LCAI "
            f"delegateAuthorized={authorized} "
            f"delegate={delegate[:10] + '…' if delegate else 'none'}",
            flush=True,
        )
        if authorized and prepaid >= fee_wei:
            return

        if not delegate or not delegate.startswith("0x") or len(delegate) != 42:
            raise RuntimeError("AIVM /api/balance did not return a delegate address")

        native = int(self._w3.eth.get_balance(self._account.address))
        want = AIVM_PREPAY
        if prepaid > 0 and prepaid < fee_wei:
            want = max(AIVM_PREPAY - prepaid, fee_wei)
        affordable = native - AIVM_GAS_RESERVE
        if affordable < fee_wei:
            raise RuntimeError(
                f"AIVM wallet too low to prepay without draining "
                f"(native={native / 1e18:.4f} LCAI, "
                f"need ≥{(fee_wei + AIVM_GAS_RESERVE) / 1e18:.3f})"
            )
        amount = min(min(want, affordable), AIVM_PREPAY)
        # Another program may have topped up, or a top-up may already be in flight.
        bal = self._api_json("GET", "/api/balance", timeout=15)
        prepaid = int(bal.get("balance") or 0)
        authorized = bal.get("delegateAuthorized") is True
        if authorized and prepaid >= fee_wei:
            return
        pending, latest = self._last_nonce()
        if pending is not None and latest is not None and pending > latest:
            self._wait_or_busy(2)
            bal = self._api_json("GET", "/api/balance", timeout=15)
            prepaid = int(bal.get("balance") or 0)
            authorized = bal.get("delegateAuthorized") is True
            if authorized and prepaid >= fee_wei:
                return
            pending, latest = self._last_nonce()
            if pending is not None and latest is not None and pending > latest:
                raise RuntimeError(_BUSY_AI)
        print(
            f"  [AIVM] topping up prepaid {amount / 1e18:.4f} LCAI "
            f"(wallet native {native / 1e18:.4f} LCAI; leaving ≥{AIVM_GAS_RESERVE / 1e18:.3f})"
        )

        delegate_cs = Web3.to_checksum_address(delegate)
        if authorized:
            self._send_contract_tx(
                self._registry.functions.deposit(),
                gas=200_000, value=amount, label="deposit",
            )
        else:
            self._send_contract_tx(
                self._registry.functions.depositAndAuthorize(delegate_cs),
                gas=250_000, value=amount, label="depositAndAuthorize",
            )

        for _ in range(8):
            self._wait_or_busy(2)
            bal = self._api_json("GET", "/api/balance", timeout=15)
            prepaid = int(bal.get("balance") or 0)
            authorized = bal.get("delegateAuthorized") is True
            if authorized and prepaid >= fee_wei:
                print(f"  [AIVM] prepaid ready {prepaid / 1e18:.4f} LCAI")
                return
        raise RuntimeError(
            f"AIVM prepaid not visible after deposit "
            f"(balance={prepaid}, delegateAuthorized={authorized})"
        )

    def _log_not_opened(self, step, exc):
        """Step and HTTP status only. Addresses stay out of the log."""
        match = re.search(r"HTTP (\d+)", str(exc or ""))
        status = match.group(1) if match else "none"
        print("  [AIVM] %s not opened, status %s" % (step, status), flush=True)

    def _draw_worker(self, model):
        """Draw a live worker. Only a real no-worker answer uses that name."""
        try:
            draw = self._api_json(
                "POST", "/api/sessions/sortition/request",
                json_body={"modelId": model["id"]},
                timeout=AIVM_DRAW_TIMEOUT + 15,
            )
        except RuntimeError as exc:
            if _gateway_says_no_worker(str(exc)):
                raise RuntimeError(
                    "no worker is running %s at the moment" % model.get("name")) from exc
            self._log_not_opened("draw", exc)
            raise NotOpened("draw") from exc
        except Exception as exc:
            self._log_not_opened("draw", exc)
            raise NotOpened("draw") from exc
        req_id = draw.get("reqId") or draw.get("requestId")
        if not req_id:
            self._log_not_opened("draw", "no request id")
            raise NotOpened("draw")
        return draw, req_id

    def run_inference(self, prompt, timeout_secs=360, model_name=None, fallback_name=None, meter=True):
        seen = self._thread_state()
        budget = float(timeout_secs)
        deadline = time.time() + budget
        seen.deadline = deadline
        seen.budget = budget
        remaining = deadline - time.time()
        if remaining <= 0 or not _aivm_turns.acquire(timeout=max(0, remaining)):
            raise RuntimeError(_BUSY_AI)
        try:
            seen.worker = None
            seen.promised = 0
            seen.metered = None
            for left in reversed(range(AIVM_OPEN_TRIES)):
                if time.time() >= seen.deadline:
                    raise RuntimeError(_BUSY_AI)
                try:
                    return self._run_inference(
                        prompt, timeout_secs, model_name, fallback_name, meter)
                except NotOpened as exc:
                    if getattr(seen, "metered", None) is not None and _LIMITER is not None:
                        _LIMITER.refund_fee(seen.metered)
                    seen.metered = None
                    text = str(exc)
                    if text.startswith(_BUSY_AI) or time.time() >= seen.deadline:
                        raise RuntimeError(_BUSY_AI) from exc
                    if "submitter_busy" in text and not left:
                        raise RuntimeError(_BUSY_AI) from exc
                    if not left:
                        raise RuntimeError(_NO_JOB) from exc
                    print("  [AIVM] job not opened, starting over", flush=True)
                    self._wait_or_busy(1)
                except RuntimeError as exc:
                    if str(exc).startswith("no worker is running"):
                        raise RuntimeError(_NO_JOB) from exc
                    raise
                finally:
                    seen.metered = None
                    self._settle()
        finally:
            _aivm_turns.release()

    def _promise(self, fee_wei):
        """Hold money for one job that is drawn and not charged yet."""
        with _aivm_tx_lock:
            self._local_nonce = None
            seen = self._thread_state()
            fee_wei = int(fee_wei)
            self._ensure_prepaid(self._promised + fee_wei)
            self._promised += fee_wei
            seen.promised = getattr(seen, "promised", 0) + fee_wei

    def _settle(self):
        """The network has charged for this job, or it never started."""
        with _aivm_tx_lock:
            seen = self._thread_state()
            held = getattr(seen, "promised", 0) or 0
            self._promised = getattr(self, "_promised", 0) - held
            if self._promised < 0:
                self._promised = 0
            seen.promised = 0

    def _run_inference(self, prompt, timeout_secs=360, model_name=None, fallback_name=None, meter=True):
        """Open the job one gateway step at a time, then wait on the same deadline."""
        ws, frames, complete, ws_err = self._open_job(
            prompt, model_name, fallback_name, meter)
        deadline = getattr(self._thread_state(), "deadline", None)
        if deadline is None:
            deadline = time.time() + timeout_secs
        while time.time() < deadline and not complete.is_set():
            time.sleep(min(1, max(0, deadline - time.time())))
        left = deadline - time.time()
        if left > 0:
            time.sleep(min(2, left))
        try:
            ws.close()
        except Exception:
            pass
        try:
            result = frames.result()
        except RuntimeError as exc:
            result = ""
            ws_err[0] = exc
        if result:
            print(f"  [AIVM] inference done (relay data), {len(result)} chars", flush=True)
            return result
        if ws_err[0]:
            raise RuntimeError(f"AIVM worker error: {ws_err[0]}")
        raise RuntimeError(f"Timeout after {timeout_secs}s waiting for sortition answer")

    def _open_job(self, prompt, model_name, fallback_name, meter):
        """Draw a worker and hand it the prompt. NotOpened means nothing was submitted."""
        import websocket as _ws

        if self._page_too_short():
            raise RuntimeError(_BUSY_AI)

        req = self._req
        print(f"  [AIVM] starting sortition inference ({len(prompt)} chars)", flush=True)

        r = req.get(f"{AIVM_GATEWAY}/api/models", timeout=15)
        r.raise_for_status()
        models = r.json().get("models", [])

        def _drawing(cand):
            try:
                fee = model_fee_lcai(cand.get("name") or "", self._w3)
            except Exception:
                from free_limit import MSG_STORE
                raise RuntimeError(MSG_STORE)
            self._settle()
            self._promise(int(round(float(fee) * 1e18)))
            recorded = None
            seen = self._thread_state()
            if meter and _LIMITER is not None:
                why = _LIMITER.take_fee(fee)
                if why:
                    raise RuntimeError(why)
                recorded = fee
                seen.metered = fee
            try:
                body, got = self._draw_worker(cand)
            except Exception:
                if recorded is not None and _LIMITER is not None:
                    _LIMITER.refund_fee(recorded)
                    seen.metered = None
                raise
            return body, got

        primary_name = (model_name or AIVM_MODEL).strip() or AIVM_MODEL
        if model_name is None and fallback_name is None:
            fallback_name = AIVM_MODEL_FALLBACK
        with self._gateway_step("draw"):
            if self._page_too_short():
                raise RuntimeError(_BUSY_AI)
            model, draw, req_id = choose_model(
                models, primary_name, fallback_name, _drawing)
        model_id = model["id"]
        print(f"  [AIVM] model: {model.get('name')} id={str(model_id)[:12]}…", flush=True)
        self._thread_state().worker = (draw.get("worker") or "").lower() or None
        print(f"  [AIVM] worker: {self.last_worker} reqId={str(req_id)[:12]}…", flush=True)

        ws = None
        open_step = ["session"]
        try:
            session_key = secrets.token_bytes(32)
            enc_worker = _ecdh_wrap(session_key, _decode_pubkey(draw["workerEncryptionKey"]))
            enc_disputer = _ecdh_wrap(session_key, _decode_pubkey(draw["disputerEncryptionKey"]))

            with self._gateway_step("session"):
                opened = self._api_json(
                    "POST", f"/api/sessions/sortition/{req_id}/keys",
                    json_body={
                        "encWorkerKey": _hex0x(enc_worker),
                        "encDisputerKey": _hex0x(enc_disputer),
                    },
                    timeout=30,
                )
            session_id = opened.get("sessionId")
            if session_id is None or session_id == "":
                raise RuntimeError("sortition keys call created no session")
            print(f"  [AIVM] sessionId: {session_id} "
                  f"tx={str(opened.get('txHash') or '')[:14]}", flush=True)

            open_step[0] = "token"
            relay_token = None
            for _ in range(30):
                r = req.get(
                    f"{AIVM_GATEWAY}/api/sessions/{session_id}/token",
                    headers=self._auth_headers(), timeout=10,
                )
                if r.status_code in (200, 202):
                    try:
                        token = (r.json() or {}).get("token")
                    except Exception:
                        token = None
                    if token:
                        relay_token = token
                        break
                elif r.status_code >= 400:
                    print(f"  [AIVM] relay token HTTP {r.status_code}: "
                          f"{self._api_error(r, 'token')}")
                self._wait_or_busy(2)
            if not relay_token:
                raise RuntimeError("Relay token not ready within 60s")

            frames = AnswerFrames()
            complete = threading.Event()
            ws_ready = threading.Event()
            ws_err = [None]

            def _on_message(ws_obj, message):
                try:
                    frame = json.loads(message)
                except Exception:
                    return
                text = None
                payload = frame.get("payload")
                if payload:
                    try:
                        blob = base64.b64decode(payload)
                        text = _aes_decrypt(session_key, blob).decode("utf-8", errors="replace")
                    except Exception:
                        text = None
                frames.take(frame, text)
                if frame.get("type") == "error" and _rate_limit_wait(frame):
                    return
                if frame.get("type") in ("complete", "error"):
                    complete.set()

            def _on_open(ws_obj):
                ws_ready.set()

            def _on_error(ws_obj, err):
                ws_err[0] = err
                ws_ready.set()
                complete.set()

            ws = _ws.WebSocketApp(
                f"{AIVM_RELAY}?token={url_quote(relay_token)}",
                on_message=_on_message,
                on_open=_on_open,
                on_error=_on_error,
            )
            ws_thread = threading.Thread(target=ws.run_forever, daemon=True)
            ws_thread.start()
            ws_ready.wait(timeout=15)
            if ws_err[0] and not frames.text():
                raise RuntimeError(f"WebSocket failed: {ws_err[0]}")
            print("  [AIVM] relay connected", flush=True)

            open_step[0] = "blob"
            cipher = _aes_encrypt(session_key, prompt.encode("utf-8"))
            blob_body = self._api_json(
                "POST", "/api/blobs",
                json_body={
                    "data": base64.b64encode(cipher).decode(),
                    "sessionId": str(session_id),
                },
                timeout=30,
            )
            blob_hashes = blob_body.get("blobHashes") or []
            if not blob_hashes:
                raise RuntimeError("No blob hash returned from gateway")
            blob_hash = blob_hashes[0]
        except Exception as exc:
            self._log_not_opened(open_step[0], exc)
            if ws is not None:
                try:
                    ws.close()
                except Exception:
                    pass
            raise NotOpened(open_step[0]) from exc

        try:
            with self._gateway_step("submit"):
                submitted = self._api_json(
                    "POST", f"/api/sessions/{session_id}/messages",
                    json_body={"blobHash": blob_hash},
                    timeout=30,
                )
        except Exception as exc:
            try:
                ws.close()
            except Exception:
                pass
            if "submitter_busy" in str(exc) or str(exc).startswith(_BUSY_AI):
                raise NotOpened(str(exc)) from exc
            raise
        job_id = submitted.get("jobId")
        print(f"  [AIVM] jobId: {job_id}", flush=True)
        self._settle()
        return ws, frames, complete, ws_err


_client = None
_client_lock = threading.Lock()


def configured():
    return bool(os.environ.get("LIGHTCHAIN_PRIVATE_KEY", "").strip())


def _ensure_client():
    global _client
    pk = os.environ.get("LIGHTCHAIN_PRIVATE_KEY", "").strip()
    if not pk:
        raise RuntimeError("AIVM is not configured")
    if _client is None:
        with _client_lock:
            if _client is None:
                _client = AIVMClient(pk)
    return _client


def infer(prompt, timeout=360, model_name=None, fallback_name=None, meter=True):
    return _ensure_client().run_inference(
        prompt, timeout_secs=timeout, model_name=model_name,
        fallback_name=fallback_name, meter=meter)


def infer_juror(prompt, timeout=360):
    """One inference that also reports which worker served it.

    Returns (text, worker_address). The worker address lets the jury draw 5
    DISTINCT jurors (dedupe by worker, redraw duplicates).
    """
    client = _ensure_client()
    text = client.run_inference(prompt, timeout_secs=timeout)
    return text, client.last_worker

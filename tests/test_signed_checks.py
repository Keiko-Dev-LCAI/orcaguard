"""Signed safety checks are remembered by the wallet and the message."""
import importlib.util
import os
import tempfile
import time
import unittest

_TMP = tempfile.mkdtemp(prefix="app3-orcaguard-")
os.environ["DATA_DIR"] = _TMP
os.environ.pop("ETHERSCAN_API_KEY", None)
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)

_SPEC = importlib.util.spec_from_file_location(
    "orcaguard_server",
    os.path.join(os.path.dirname(__file__), "..", "orcaguard-server.py"),
)
og = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(og)


def _signed(account, action, extra, ts):
    from eth_account.messages import encode_defunct
    wallet = account.address.lower()
    message = "OrcaGuard|%s|%s|%d|%s" % (action, wallet, ts, extra)
    signed = account.sign_message(encode_defunct(text=message))
    return wallet, message, signed.signature.hex()


class SignedCheckTests(unittest.TestCase):
    def test_another_spelling_is_refused_and_a_new_message_works(self):
        from eth_account import Account
        account = Account.create()
        ts = int(time.time())
        extra = "abc123"
        wallet, message, signature = _signed(account, "ask", extra, ts)
        body = {"wallet": wallet, "auth_message": message, "signature": signature}
        got, err = og._auth_caller(body, "ask", extra)
        self.assertIsNone(err)
        self.assertEqual(got, wallet)

        upper = dict(body, signature="0x" + signature.lower().replace("0x", "").upper())
        got2, err2 = og._auth_caller(upper, "ask", extra)
        self.assertIsNone(got2)
        self.assertIsNotNone(err2)

        bare = signature[2:] if signature.startswith("0x") else signature
        got3, err3 = og._auth_caller(dict(body, signature=bare), "ask", extra)
        self.assertIsNone(got3)

        raw = bytes.fromhex(bare)
        other = bytearray(raw)
        other[-1] = 0 if other[-1] in (27, 28) else (27 if other[-1] == 0 else 28)
        got4, err4 = og._auth_caller(dict(body, signature="0x" + other.hex()), "ask", extra)
        self.assertIsNone(got4)

        stored = list(og._sig_used.values())
        self.assertTrue(stored)
        self.assertGreaterEqual(min(stored), ts + og._AUTH_MAX_AGE - 1)

        og._sig_loaded = False
        og._sig_used.clear()
        got5, err5 = og._auth_caller(body, "ask", extra)
        self.assertIsNone(got5)

        later, message2, signature2 = _signed(account, "ask", extra, ts + 1)
        got6, err6 = og._auth_caller(
            {"wallet": later, "auth_message": message2, "signature": signature2},
            "ask",
            extra,
        )
        self.assertIsNone(err6)
        self.assertEqual(got6, later)

    def test_a_job_answer_needs_the_same_wallet(self):
        og._remember_job("job-1", {"status": "done", "ts": time.time(), "answer": "hello", "wallet": "0x" + "ab" * 20})
        self.assertEqual(og._jobs["job-1"]["wallet"], "0x" + "ab" * 20)
        og._remember_job("job-1", {"status": "done", "ts": time.time(), "answer": "hello"})
        self.assertEqual(og._jobs["job-1"]["wallet"], "0x" + "ab" * 20)


if __name__ == "__main__":
    unittest.main()

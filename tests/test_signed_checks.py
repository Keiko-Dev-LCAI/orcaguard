"""Signed safety checks are remembered by the wallet and the message."""
import importlib.util
import os
import sys
import tempfile
import time
import unittest

_TMP = tempfile.mkdtemp(prefix="app3-orcaguard-")
os.environ["DATA_DIR"] = _TMP
os.environ.pop("ETHERSCAN_API_KEY", None)
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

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

    def test_a_made_up_header_does_not_change_the_caller(self):
        class Fake:
            def __init__(self, peer, headers):
                self.client_address = (peer, 9)
                self.headers = headers
        direct = Fake("8.8.8.8", {
            "CF-Connecting-IP": "1.2.3.4",
            "X-Forwarded-For": "1.2.3.5",
        })
        self.assertEqual(og._get_client_ip(direct), "8.8.8.8")
        proxied = Fake("10.0.0.4", {
            "CF-Connecting-IP": "1.2.3.4",
            "X-Forwarded-For": "8.8.4.4, 10.1.1.1",
        })
        self.assertEqual(og._get_client_ip(proxied), "10.0.0.4")

    def test_daily_limit_survives_a_restart(self):
        from eth_account import Account
        wallet = Account.create().address.lower()
        ip = "203.0.113.50"
        for _ in range(og.AI_DAILY_LIMIT):
            ok, _remaining = og._allow_ai(ip, wallet)
            self.assertTrue(ok)
        ok, _remaining = og._allow_ai(ip, wallet)
        self.assertFalse(ok)
        og._usage_loaded = False
        og._ip_usage.clear()
        ok2, _remaining = og._allow_ai(ip, wallet)
        self.assertFalse(ok2)

    def test_log_lines_leave_out_a_wallet_and_email(self):
        import io
        from contextlib import redirect_stdout
        sample = "0x" + ("cd" * 20)
        buf = io.StringIO()
        with redirect_stdout(buf):
            og.print("note " + sample + " person@example.com")
        text = buf.getvalue()
        self.assertNotIn(sample, text)
        self.assertNotIn("person@example.com", text)
        self.assertIn("note", text)

    def test_ai_client_log_leaves_out_a_wallet_and_email(self):
        import io
        import sys
        from contextlib import redirect_stdout
        root = os.path.join(os.path.dirname(__file__), "..")
        if root not in sys.path:
            sys.path.insert(0, root)
        import aivm_client
        sample = "0x" + ("ef" * 20)
        buf = io.StringIO()
        with redirect_stdout(buf):
            aivm_client.print("note " + sample + " person@example.com")
        text = buf.getvalue()
        self.assertNotIn(sample, text)
        self.assertNotIn("person@example.com", text)
        self.assertIn("note", text)


if __name__ == "__main__":
    unittest.main()

"""Eight AI checks at once, then busy, try again. A long website address is refused."""
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import HTTPServer

_TMP = tempfile.mkdtemp(prefix="app3-orcaguard-slots-")
os.environ["DATA_DIR"] = _TMP
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
os.environ.pop("ETHERSCAN_API_KEY", None)
for _name in list(os.environ):
    if _name.startswith("RAILWAY_"):
        os.environ.pop(_name, None)

_SPEC = importlib.util.spec_from_file_location(
    "orcaguard_slots",
    os.path.join(os.path.dirname(__file__), "..", "orcaguard-server.py"),
)
og = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(og)


class _Fake(og.Handler):
    def __init__(self):
        self.body = {}
        self.sent = []

    def _read_body(self):
        return self.body

    def _send_json(self, obj, code=200):
        self.sent.append((code, obj))


class AiSlotTests(unittest.TestCase):
    def tearDown(self):
        with og._ai_active_lock:
            og._ai_active = 0
        os.environ["DATA_DIR"] = _TMP

    def test_a_full_list_is_not_counted(self):
        for _ in range(8):
            self.assertTrue(og._reserve_ai())
        self.assertFalse(og._reserve_ai())
        self.assertEqual(og._ai_active, 8)
        before = dict(og._ip_usage)
        fake = _Fake()
        fake.body = {"question": "Is this site real?"}
        fake._handle_ask()
        self.assertEqual(fake.sent[0][0], 503)
        self.assertEqual(fake.sent[0][1]["error"], "busy, try again")
        self.assertEqual(og._ai_active, 8)
        self.assertEqual(og._ip_usage, before)
        og._release_ai()
        self.assertTrue(og._reserve_ai())

    def test_a_finished_check_frees_its_slot(self):
        self.assertTrue(og._reserve_ai())
        done = threading.Event()
        og._start_ai(lambda: done.set())
        self.assertTrue(done.wait(2))
        for _ in range(50):
            if og._ai_active == 0:
                break
            time.sleep(0.01)
        self.assertEqual(og._ai_active, 0)

    def test_website_address_limit(self):
        fake = _Fake()
        fake.body = {"url": "https://example.com/" + ("a" * 2000)}
        fake._handle_check_url()
        self.assertEqual(fake.sent[0][0], 400)
        self.assertIn("2000", fake.sent[0][1]["error"])
        self.assertEqual(og._ai_active, 0)

    def test_health_says_whether_the_folder_lasts(self):
        self.assertFalse(og._data_persists())
        httpd = HTTPServer(("127.0.0.1", 0), og.Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/api/health" % port, timeout=5) as res:
                body = json.loads(res.read().decode())
            self.assertIs(body["data_persists"], False)
            os.environ["DATA_DIR"] = "/var/tmp/app3-og-lasting"
            with urllib.request.urlopen("http://127.0.0.1:%d/api/health" % port, timeout=5) as res:
                body = json.loads(res.read().decode())
            self.assertIs(body["data_persists"], True)
            dumped = json.dumps(body)
            self.assertNotIn("/var/tmp", dumped)
            self.assertNotIn("DATA_DIR", dumped)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    program = unittest.main(exit=False)
    if not program.result.wasSuccessful():
        raise SystemExit(1)
    print("AI SLOTS OK")

"""Free answers: one visitor, one app total, no address stored."""
import importlib.util
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from free_limit import MSG_APP, MSG_FAILS, MSG_STORE, MSG_VISITOR, FreeLimit

NY = ZoneInfo("America/New_York")


def _load_server(data_dir):
    os.environ["DATA_DIR"] = data_dir
    os.environ.pop("ETHERSCAN_API_KEY", None)
    os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
    spec = importlib.util.spec_from_file_location(
        "orcaguard_server_free",
        os.path.join(os.path.dirname(__file__), "..", "orcaguard-server.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FreeLimitTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="app3-free-")
        self.when = datetime(2026, 12, 22, 15, 0, tzinfo=NY)
        self.limit = FreeLimit(
            self.dir, visitor_limit=12, app_limit=300, fail_limit=5,
            clock=lambda: self.when,
        )

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_the_13th_question_stops(self):
        for _ in range(12):
            token, message = self.limit.reserve("203.0.113.10")
            self.assertIsNotNone(token)
            self.assertEqual(message, "")
        token, message = self.limit.reserve("203.0.113.10")
        self.assertIsNone(token)
        self.assertEqual(message, MSG_VISITOR)

    def test_a_new_cookie_or_wallet_does_not_add_turns(self):
        self.limit.visitor_limit = 2
        self.assertIsNotNone(self.limit.reserve("203.0.113.10")[0])
        self.assertIsNotNone(self.limit.reserve("203.0.113.10")[0])
        token, message = self.limit.reserve("203.0.113.10")
        self.assertIsNone(token)
        self.assertEqual(message, MSG_VISITOR)

    def test_another_ipv6_in_the_same_block_is_one_visitor(self):
        server = _load_server(self.dir)
        one = server._choose_visitor("2001:db8:1:2::1", {})
        two = server._choose_visitor("2001:db8:1:2::abcd", {})
        self.assertEqual(one, two)
        self.limit.visitor_limit = 1
        self.assertIsNotNone(self.limit.reserve(one)[0])
        token, message = self.limit.reserve(two)
        self.assertIsNone(token)
        self.assertEqual(message, MSG_VISITOR)

    def test_fifty_at_the_edge_hold(self):
        self.limit.app_limit = 50
        self.limit.visitor_limit = 100
        results = []
        lock = threading.Lock()

        def take(n):
            token, message = self.limit.reserve("visitor-%d" % n)
            with lock:
                results.append(token is not None)

        threads = [threading.Thread(target=take, args=(n,)) for n in range(60)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(1 for ok in results if ok), 50)
        self.assertEqual(self.limit.snapshot()["app"], 50)

    def test_a_restart_keeps_the_count(self):
        self.assertIsNotNone(self.limit.reserve("203.0.113.10")[0])
        again = FreeLimit(self.dir, visitor_limit=12, app_limit=300, fail_limit=5,
                          clock=lambda: self.when)
        self.assertEqual(again.snapshot()["app"], 1)
        self.assertEqual(again.remaining("203.0.113.10"), 11)

    def test_a_broken_store_sends_nothing_and_is_left_alone(self):
        path = os.path.join(self.dir, "free-limit.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        token, message = self.limit.reserve("203.0.113.10")
        self.assertIsNone(token)
        self.assertEqual(message, MSG_STORE)
        with open(path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "{not json")

    def test_a_refused_job_is_given_back_and_a_failed_one_stays_on_the_app(self):
        refused, _ = self.limit.reserve("203.0.113.10")
        self.limit.finish(refused, False, False)
        self.assertEqual(self.limit.snapshot()["app"], 0)
        self.assertEqual(self.limit.remaining("203.0.113.10"), 12)
        failed, _ = self.limit.reserve("203.0.113.10")
        self.limit.finish(failed, True, False)
        self.assertEqual(self.limit.snapshot()["app"], 1)
        self.assertEqual(self.limit.remaining("203.0.113.10"), 12)

    def test_five_failures_stop_the_next_one(self):
        self.limit.visitor_limit = 20
        for _ in range(5):
            token, _ = self.limit.reserve("203.0.113.10")
            self.limit.finish(token, True, False)
        token, message = self.limit.reserve("203.0.113.10")
        self.assertIsNone(token)
        self.assertEqual(message, MSG_FAILS)
        self.assertEqual(self.limit.snapshot()["app"], 5)

    def test_midnight_in_new_york_starts_a_new_day(self):
        self.assertIsNotNone(self.limit.reserve("203.0.113.10")[0])
        self.when = datetime(2026, 12, 23, 0, 5, tzinfo=NY)
        token, message = self.limit.reserve("203.0.113.10")
        self.assertIsNotNone(token)
        self.assertEqual(message, "")
        self.assertEqual(self.limit.snapshot()["app"], 1)
        self.assertEqual(self.limit.snapshot()["day"], "2026-12-23")

    def test_the_store_has_no_address(self):
        self.limit.reserve("203.0.113.77")
        with open(os.path.join(self.dir, "free-limit.json"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("203.0.113.77", text)
        mode = stat.S_IMODE(os.stat(os.path.join(self.dir, "limit-key")).st_mode)
        self.assertEqual(mode & 0o077, 0)

    def test_the_app_total_message(self):
        self.limit.app_limit = 1
        self.limit.visitor_limit = 5
        self.assertIsNotNone(self.limit.reserve("203.0.113.1")[0])
        token, message = self.limit.reserve("203.0.113.2")
        self.assertIsNone(token)
        self.assertEqual(message, MSG_APP)


if __name__ == "__main__":
    unittest.main()

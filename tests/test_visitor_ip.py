"""One visitor stays one visitor."""
import importlib.util
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp(prefix="app3-orcaguard-")
os.environ["DATA_DIR"] = _TMP
os.environ.pop("ETHERSCAN_API_KEY", None)
os.environ.pop("LIGHTCHAIN_PRIVATE_KEY", None)
for _name in list(os.environ):
    if _name.startswith("RAILWAY_"):
        os.environ.pop(_name, None)

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_SPEC = importlib.util.spec_from_file_location(
    "orcaguard_visitor",
    os.path.join(os.path.dirname(__file__), "..", "orcaguard-server.py"),
)
og = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(og)


class _H:
    def __init__(self, peer, headers):
        self.client_address = (peer, 9)
        self.headers = headers


class VisitorTests(unittest.TestCase):
    def tearDown(self):
        for name in list(os.environ):
            if name.startswith("RAILWAY_"):
                os.environ.pop(name, None)

    def _ip(self, peer, headers):
        return og._get_client_ip(_H(peer, headers))

    def test_off_railway_headers_do_not_count(self):
        got = self._ip("8.8.8.8", {
            "X-Real-IP": "1.1.1.1",
            "CF-Connecting-IP": "9.9.9.9",
            "X-Forwarded-For": "1.2.3.4",
        })
        self.assertEqual(got, "8.8.8.8")

    def test_two_visitors_behind_cloudflare_count_apart(self):
        os.environ["RAILWAY_ENVIRONMENT"] = "test"
        one = self._ip("10.1.1.1", {
            "X-Real-IP": "104.16.1.1",
            "CF-Connecting-IP": "1.1.1.1",
            "X-Forwarded-For": "104.16.1.1",
        })
        two = self._ip("10.1.1.1", {
            "X-Real-IP": "104.16.1.1",
            "CF-Connecting-IP": "8.8.8.8",
            "X-Forwarded-For": "9.9.9.9",
        })
        self.assertEqual(one, "1.1.1.1")
        self.assertEqual(two, "8.8.8.8")
        self.assertNotEqual(one, two)

    def test_changing_headers_stay_one_visitor(self):
        os.environ["RAILWAY_ENVIRONMENT"] = "test"
        first = self._ip("10.1.1.1", {
            "X-Real-IP": "1.1.1.1",
            "CF-Connecting-IP": "9.9.9.9",
            "X-Forwarded-For": "2.2.2.2",
        })
        second = self._ip("10.1.1.1", {
            "X-Real-IP": "1.1.1.1",
            "CF-Connecting-IP": "3.3.3.3",
            "X-Forwarded-For": "4.4.4.4",
        })
        self.assertEqual(first, "1.1.1.1")
        self.assertEqual(second, first)

    def test_cf_header_outside_cloudflare_does_nothing(self):
        os.environ["RAILWAY_ENVIRONMENT"] = "test"
        got = self._ip("10.1.1.1", {
            "X-Real-IP": "1.1.1.1",
            "CF-Connecting-IP": "9.9.9.9",
        })
        self.assertEqual(got, "1.1.1.1")
        self.assertTrue(og._peer_is_proxy("104.16.1.1"))
        self.assertFalse(og._peer_is_proxy("1.1.1.1"))

    def test_a_bad_address_falls_back_to_the_socket(self):
        os.environ["RAILWAY_ENVIRONMENT"] = "test"
        bad_real = self._ip("8.8.8.8", {"X-Real-IP": "not-an-ip"})
        self.assertEqual(bad_real, "8.8.8.8")
        bad_cf = self._ip("8.8.8.8", {
            "X-Real-IP": "104.16.1.1",
            "CF-Connecting-IP": "not-an-ip",
        })
        self.assertEqual(bad_cf, "8.8.8.8")

    def test_ipv6_uses_the_64(self):
        os.environ["RAILWAY_ENVIRONMENT"] = "test"
        one = self._ip("10.1.1.1", {"X-Real-IP": "2001:db8:1:2::1"})
        two = self._ip("10.1.1.1", {"X-Real-IP": "2001:db8:1:2::99"})
        other = self._ip("10.1.1.1", {"X-Real-IP": "2001:db8:1:3::1"})
        self.assertEqual(one, "2001:db8:1:2::")
        self.assertEqual(two, one)
        self.assertNotEqual(other, one)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(VisitorTests)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print("VISITOR IP OK")

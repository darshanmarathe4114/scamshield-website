"""Automated unit and API integration tests for ScamShield (Message & URL Edition)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_server
from database import ScanDatabase
from message_scanner import scan_message
from url_scanner import scan_url


class MessageScannerTests(unittest.TestCase):
    def test_detects_phishing_sms(self) -> None:
        msg = (
            "URGENT FINAL WARNING!! Your bank account will be suspended within 24 hours. "
            "Verify your account and share your OTP at http://paypa1-secure-verify.xyz/login"
        )
        res = scan_message(msg, sender="bank-alerts@gmail.com")
        self.assertGreaterEqual(res["score"], 70)
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertTrue(res["is_fake"])
        self.assertEqual(res["fake_status"], "FAKE")
        self.assertEqual(res["fake_label"], "FAKE MESSAGE")
        self.assertTrue(res["metadata"]["embedded_urls"])
        self.assertNotIn("embedded_phones", res["metadata"])

    def test_detects_lottery_scam(self) -> None:
        msg = "Congratulations! You have won $5,000 free cash prize! Click here to claim your reward now!!!"
        res = scan_message(msg)
        self.assertGreaterEqual(res["score"], 40)
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertEqual(res["fake_status"], "FAKE")

    def test_safe_normal_message(self) -> None:
        res = scan_message("Hey, are we still meeting at 4 PM to review the project slides?")
        self.assertLess(res["score"], 20)
        self.assertEqual(res["risk_level"], "Safe")
        self.assertFalse(res["is_fake"])
        self.assertEqual(res["fake_status"], "NOT FAKE")

    def test_empty_message_raises(self) -> None:
        with self.assertRaises(ValueError):
            scan_message("   ")


class UrlScannerTests(unittest.TestCase):
    def test_detects_lookalike_phishing_url(self) -> None:
        res = scan_url("http://paypa1-account-verify-login.xyz/webscr/confirm")
        self.assertGreaterEqual(res["score"], 70)
        self.assertEqual(res["risk_level"], "High Risk")
        self.assertTrue(res["is_fake"])
        self.assertEqual(res["fake_status"], "FAKE")
        self.assertEqual(res["fake_label"], "FAKE URL")

    def test_detects_ip_and_port(self) -> None:
        res = scan_url("http://198.51.100.42:8080/bank/login.php")
        self.assertGreaterEqual(res["score"], 60)

    def test_detects_at_trick_and_punycode(self) -> None:
        res = scan_url("https://google.com@xn--paypl-9qa.com/signin")
        self.assertGreaterEqual(res["score"], 60)

    def test_detects_url_shortener(self) -> None:
        res = scan_url("https://bit.ly/3xFakeLink")
        self.assertGreaterEqual(res["score"], 20)

    def test_safe_official_url(self) -> None:
        res = scan_url("https://www.wikipedia.org/wiki/Phishing")
        self.assertLess(res["score"], 20)
        self.assertEqual(res["risk_level"], "Safe")

    def test_invalid_url_raises(self) -> None:
        with self.assertRaises(ValueError):
            scan_url("not a valid url")


class DatabaseAndApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_scans.db"
        self.server = create_server("127.0.0.1", 0, db_path=self.db_path)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmpdir.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            try:
                return err.code, err.read(), dict(err.headers)
            finally:
                err.close()

    def test_static_index_and_traversal_block(self) -> None:
        status, html, headers = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Fake Message &amp; URL Scanner", html)
        self.assertIn(b"msg-show-verdict", html)
        self.assertNotIn(b"Mobile Number", html)
        self.assertNotIn(b"stat-suspicious", html)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")

        status, css, _ = self._req("GET", "/styles.css")
        self.assertEqual(status, 200)
        self.assertIn(b"--accent", css)

        status, js, _ = self._req("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn(b"/api/scan/message", js)
        self.assertNotIn(b"/api/scan/phone", js)

        status, _, _ = self._req("GET", "/static/../app.py")
        self.assertEqual(status, 404)

    def test_phone_route_removed(self) -> None:
        status, _, _ = self._req("POST", "/api/scan/phone", {"phone": "+1 415 890 2345"})
        self.assertEqual(status, 404)

    def test_full_api_lifecycle(self) -> None:
        status, data, _ = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["status"], "ok")

        status, data, _ = self._req(
            "POST",
            "/api/scan/all",
            {
                "message": "Urgent! Verify your bank account now at http://paypa1-login.xyz",
                "url": "http://198.51.100.42/login",
            },
        )
        self.assertEqual(status, 200)
        payload = json.loads(data)
        self.assertEqual(len(payload["results"]), 2)
        self.assertEqual(payload["stats"]["total"], 2)
        self.assertNotIn("phones", payload["stats"])
        self.assertNotIn("suspicious", payload["stats"])

        status, data, _ = self._req("GET", "/api/history?type=url")
        self.assertEqual(status, 200)
        hist = json.loads(data)
        self.assertEqual(len(hist["items"]), 1)
        self.assertIn("fake_status", hist["items"][0])
        self.assertIn("is_fake", hist["items"][0])
        scan_id = hist["items"][0]["id"]

        status, _, _ = self._req("DELETE", f"/api/history/{scan_id}")
        self.assertEqual(status, 200)

        status, data, _ = self._req("DELETE", "/api/history")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["stats"]["total"], 0)

    def test_bad_request_handling(self) -> None:
        status, data, _ = self._req("POST", "/api/scan/url", {"url": ""})
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(data))

    def test_database_direct(self) -> None:
        db = ScanDatabase(Path(self.tmpdir.name) / "direct.db")
        sid = db.save_scan(scan_url("https://www.wikipedia.org/wiki/Phishing"))
        self.assertGreater(sid, 0)
        self.assertEqual(db.get_stats()["urls"], 1)
        self.assertTrue(db.delete_scan(sid))
        self.assertEqual(db.get_stats()["total"], 0)


if __name__ == "__main__":
    unittest.main()

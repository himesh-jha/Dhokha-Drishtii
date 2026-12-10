"""Run with:  python -m pytest -q     (or)   python -m unittest discover -s tests
All tests are offline: no real malicious site is ever contacted. Network layers are mocked."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["DD_OFFLINE"] = "1"
_tmp = tempfile.mkdtemp()
os.environ["DATABASE_PATH"] = os.path.join(_tmp, "t.db")

import requests  # noqa: E402

from backend.app import create_app  # noqa: E402
from reports.pdf_report import build_pdf  # noqa: E402
from security_engine import domain_intel, scoring, threat_intel  # noqa: E402
from security_engine.engine import scan_url  # noqa: E402
from security_engine.ssrf import UnsafeURL, normalize_url  # noqa: E402

CID = "testclient1234567890"
H = {"X-Client-Id": CID}


class UrlValidation(unittest.TestCase):
    def test_valid(self):
        for u in ["example.com", "https://example.com/path?a=1", "http://sub.example.co.in:8080/x"]:
            self.assertTrue(normalize_url(u)["url"].startswith("http"))

    def test_invalid(self):
        for u in ["", "   ", "javascript:alert(1)", "ftp://x.com", "http://", "not a url", "a" * 3000, None, "http://exa mple.com", "localhost"]:
            with self.assertRaises(ValueError):
                normalize_url(u)

    def test_ssrf_blocked(self):
        for u in ["http://127.0.0.1", "http://localhost.localdomain", "http://169.254.169.254/latest/meta-data", "http://10.1.2.3", "http://192.168.1.1",
                  "http://[::1]/", "http://2130706433/", "http://0x7f.0.0.1/", "http://metadata.google.internal", "http://printer.local", "http://[::ffff:127.0.0.1]/"]:
            with self.assertRaises(ValueError, msg=u):
                scan_url(u)

    def test_unsafe_exception_type(self):
        with self.assertRaises(UnsafeURL):
            scan_url("http://10.0.0.1")


class Detection(unittest.TestCase):
    def ids(self, u):
        return {f["id"] for f in scan_url(u)["findings"] if f["points"]}

    def test_known_safe_test_urls_are_low(self):
        for u in ["https://example.com", "https://www.google.com", "https://github.com/user/repo"]:
            self.assertEqual(scan_url(u)["level"], "low", u)

    def test_synthetic_phishing_patterns(self):
        r = scan_url("http://paypa1-secure-login.xyz/verify/account")  # made-up string, never contacted
        self.assertEqual(r["level"], "high")
        self.assertIn("brand_impersonation", {f["id"] for f in r["findings"]})

    def test_patterns(self):
        self.assertIn("ip_host", self.ids("http://93.184.216.34/login"))
        self.assertIn("shortener", self.ids("https://bit.ly/abc"))
        self.assertIn("userinfo", self.ids("https://google.com@evil-site.top/"))
        self.assertIn("idn", self.ids("https://xn--pypal-4ve.com/"))
        self.assertIn("fraud_job", self.ids("https://naukri-jobs-registration-fee.in/apply"))
        self.assertIn("download", self.ids("https://example.org/app.apk"))

    def test_official_domain_not_flagged_as_impersonation(self):
        self.assertNotIn("brand_impersonation", self.ids("https://www.amazon.in/"))

    def test_https_alone_not_safe_and_unavailable_not_counted(self):
        r = scan_url("https://example.com")
        self.assertTrue(any(f["status"] == "unavailable" for f in r["findings"]))
        self.assertTrue(all(f["points"] == 0 for f in r["findings"] if f["status"] == "unavailable"))
        self.assertIn("100%", r["summary"]["en"])


class Scoring(unittest.TestCase):
    def test_bands(self):
        self.assertEqual([scoring.classify(s) for s in (0, 29, 30, 69, 70, 100)], ["low", "low", "suspicious", "suspicious", "high", "high"])

    def test_cap(self):
        self.assertEqual(scoring.score_findings([{"points": 80}, {"points": 80}]), 100)


class FailureModes(unittest.TestCase):
    def test_whois_failure_is_unavailable(self):
        fake = mock.MagicMock()
        fake.whois.side_effect = RuntimeError("boom")
        with mock.patch.dict(sys.modules, {"whois": fake}):
            f, t = domain_intel.whois_check("example.com")
        self.assertEqual(f[0]["status"], "unavailable")
        self.assertEqual(t, [])

    def test_gsb_not_configured(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
            self.assertEqual(threat_intel.google_safe_browsing("http://x.com")[0]["status"], "unavailable")

    def test_gsb_api_failure_and_hit(self):
        with mock.patch.dict(os.environ, {"GOOGLE_SAFE_BROWSING_API_KEY": "k"}):
            with mock.patch("requests.post", side_effect=requests.ConnectionError()):
                self.assertEqual(threat_intel.google_safe_browsing("http://x.com")[0]["status"], "unavailable")
            ok = mock.Mock(status_code=200, json=lambda: {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
            with mock.patch("requests.post", return_value=ok):
                f = threat_intel.google_safe_browsing("http://x.com")[0]
            self.assertEqual((f["status"], f["points"]), ("fail", 80))

    def test_virustotal_rate_limit_and_malicious(self):
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}):
            with mock.patch("requests.get", return_value=mock.Mock(status_code=429)):
                self.assertEqual(threat_intel.virustotal("http://x.com")[0]["status"], "unavailable")
            body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 0}}}}
            with mock.patch("requests.get", return_value=mock.Mock(status_code=200, json=lambda: body)):
                self.assertEqual(threat_intel.virustotal("http://x.com")[0]["points"], 70)

    def test_community_only_confirmed_counts(self):
        self.assertEqual(threat_intel.community("evil.top", lambda d: None)[0]["points"], 0)
        self.assertEqual(threat_intel.community("evil.top", lambda d: "job")[0]["points"], 60)
        self.assertEqual(threat_intel.community("evil.top", mock.Mock(side_effect=RuntimeError))[0]["status"], "unavailable")


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app({"TESTING": True, "SCAN_LIMIT": 1000, "ADMIN_TOKEN": "adm", "NETWORK": False})
        cls.c = cls.app.test_client()

    def scan(self, u="http://paypa1-secure-login.xyz/verify"):
        return self.c.post("/api/scan", json={"url": u}, headers=H)

    def test_requires_client_id(self):
        self.assertEqual(self.c.get("/api/scans").status_code, 400)

    def test_scan_contract_used_by_extension(self):
        d = self.scan().json
        for k in ("id", "score", "level", "domain", "findings", "recommendations", "link_dna", "fraud_categories", "impersonation"):
            self.assertIn(k, d)
        self.assertIn("en", d["alert"]["title"])
        self.assertIn("hi", d["alert"]["message"])

    def test_errors(self):
        self.assertEqual(self.scan("http://127.0.0.1").json["code"], "unsafe_url")
        self.assertEqual(self.scan("javascript:alert(1)").status_code, 400)
        self.assertEqual(self.c.post("/api/scan", data="nope", headers=H).status_code, 400)

    def test_history_search_filter_delete_clear_isolation(self):
        a = self.scan("https://example.com").json["id"]
        b = self.scan().json["id"]
        self.assertTrue(any(s["id"] == b for s in self.c.get("/api/scans?risk=high", headers=H).json["scans"]))
        self.assertFalse(any(s["id"] == a for s in self.c.get("/api/scans?risk=high", headers=H).json["scans"]))
        self.assertTrue(self.c.get("/api/scans?q=example", headers=H).json["scans"])
        other = {"X-Client-Id": "someoneelse123456789"}
        self.assertEqual(self.c.get(f"/api/scans/{a}", headers=other).status_code, 404)
        self.assertTrue(self.c.delete(f"/api/scans/{a}", headers=H).json["deleted"])
        self.assertEqual(self.c.get(f"/api/scans/{a}", headers=H).status_code, 404)
        self.assertGreaterEqual(self.c.get("/api/stats", headers=H).json["total"], 1)
        self.c.delete("/api/scans", headers=H)
        self.assertEqual(self.c.get("/api/stats", headers=H).json["total"], 0)

    def test_pdf_en_and_hi(self):
        sid = self.scan().json["id"]
        for lang in ("en", "hi"):
            r = self.c.get(f"/api/scans/{sid}/report.pdf?cid={CID}&lang={lang}")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.data.startswith(b"%PDF"))

    def test_pdf_function(self):
        self.assertTrue(build_pdf(scan_url("https://example.com"), "en").startswith(b"%PDF"))

    def test_assistant_fallback_uses_real_scan(self):
        sid = self.scan().json["id"]
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            d = self.c.post("/api/assistant", json={"message": "why is this suspicious?", "scan_id": sid}, headers=H).json
        self.assertEqual(d["source"], "rule-based")
        self.assertIn("/100", d["reply"])
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            d2 = self.c.post("/api/assistant", json={"message": "what is phishing"}, headers=H).json
        self.assertIn("scammers", d2["reply"].lower())

    def test_assistant_ai_failure_falls_back(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}), mock.patch("requests.post", side_effect=requests.ConnectionError()):
            d = self.c.post("/api/assistant", json={"message": "hello"}, headers=H).json
        self.assertEqual(d["source"], "rule-based")

    def test_community_moderation_flow(self):
        r = self.c.post("/api/community-report", json={"url": "http://scam-demo-site.top/x", "category": "job"}, headers=H)
        self.assertEqual(r.json["status"], "pending")
        self.assertFalse(any(f["id"] == "community_hit" for f in self.scan("http://scam-demo-site.top/x").json["findings"]))
        self.assertEqual(self.c.get("/api/admin/reports").status_code, 403)
        AH = {"X-Admin-Token": "adm"}
        rid = self.c.get("/api/admin/reports", headers=AH).json["reports"][0]["id"]
        self.c.post(f"/api/admin/reports/{rid}", json={"status": "confirmed"}, headers=AH)
        self.assertTrue(any(f["id"] == "community_hit" for f in self.scan("http://scam-demo-site.top/x").json["findings"]))

    def test_contact_validation(self):
        self.assertEqual(self.c.post("/api/contact", json={"name": "a", "email": "bad", "message": "m"}).status_code, 400)
        self.assertEqual(self.c.post("/api/contact", json={"name": "a", "email": "a@b.co", "message": "m"}).status_code, 200)

    def test_rate_limit(self):
        app = create_app({"TESTING": True, "SCAN_LIMIT": 2, "NETWORK": False})
        c = app.test_client()
        codes = [c.post("/api/scan", json={"url": "https://example.com"}, headers=H).status_code for _ in range(4)]
        self.assertEqual(codes[-1], 429)

    def test_security_headers_and_frontend(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src", r.headers["Content-Security-Policy"])

    def test_database_error_returns_json_500(self):
        with mock.patch("database.db.save_scan", side_effect=RuntimeError("disk full")):
            r = self.scan()
        self.assertEqual(r.status_code, 500)
        self.assertIn("error", r.json)


class Extension(unittest.TestCase):
    def test_manifest(self):
        m = json.loads((ROOT / "browser_extension" / "manifest.json").read_text())
        self.assertEqual(m["manifest_version"], 3)
        self.assertIn("notifications", m["permissions"])
        for f in ["background.js", "content.js", "popup.html", "popup.js", "options.html", "options.js"]:
            self.assertTrue((ROOT / "browser_extension" / f).exists(), f)
        self.assertNotIn("<all_urls>", json.dumps(m))


if __name__ == "__main__":
    unittest.main()

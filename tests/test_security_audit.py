"""Offline test suite: a local HTTP server, no internet, no dependencies.

    python -m unittest discover -s tests -v
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security_audit import (  # noqa: E402
    FetchError,
    Options,
    audit_url,
    inspect_tls,
    normalize_url,
    render,
    score_findings,
    summary_table,
    to_json,
)
from security_audit.core_types import Finding  # noqa: E402
from security_audit.headers import check_headers  # noqa: E402
from security_audit.leaks import check_banners, check_cookies  # noqa: E402
from security_audit.redirects import analyze_redirects  # noqa: E402

HARDENED = {
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'; report-uri /csp",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=(), camera=(), microphone=()",
}

WEAK = {
    "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
    "strict-transport-security": "max-age=600",
    "x-frame-options": "ALLOW-FROM https://example.com",
    "x-content-type-options": "sniff",
    "referrer-policy": "unsafe-url",
    "permissions-policy": "geolocation=*",
}


class Handler(BaseHTTPRequestHandler):
    """Tiny site with one route per scenario."""

    def do_GET(self):  # noqa: N802 - http.server API
        path = self.path.split("?")[0]
        if path.startswith("/hardened"):
            self._send(200, HARDENED, b"<html>ok</html>")
        elif path.startswith("/bare"):
            self._send(200, {}, b"<html>bare</html>")
        elif path.startswith("/weak"):
            self._send(200, WEAK, b"<html>weak</html>")
        elif path.startswith("/leaky"):
            self._send(
                200,
                {"Server": "Apache/2.4.49", "X-Powered-By": "PHP/7.2.1"},
                b"<html>Traceback (most recent call last): boom</html>",
            )
        elif path.startswith("/cookies"):
            self._send(200, {"Set-Cookie": "sid=abc123; Path=/"}, b"<html>cookies</html>")
        elif path.startswith("/error"):
            self._send(500, {}, b"<html>boom</html>")
        elif path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/hardened")
            self.end_headers()
        elif path.startswith("/hop1"):
            self.send_response(301)
            self.send_header("Location", "/hop2")
            self.end_headers()
        elif path.startswith("/hop2"):
            self.send_response(302)
            self.send_header("Location", "/hop3")
            self.end_headers()
        elif path.startswith("/hop3"):
            self.send_response(307)
            self.send_header("Location", "/hop4")
            self.end_headers()
        elif path.startswith("/hop4"):
            self.send_response(308)
            self.send_header("Location", "/hardened")
            self.end_headers()
        else:
            self._send(404, {}, b"not found")

    def _send(self, status, headers, body):
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def audit(self, route):
        return audit_url(self.base + route, Options(timeout=5))


class TestHeaderChecks(unittest.TestCase):
    def test_hardened_site_has_no_penalties(self):
        findings = check_headers(dict(HARDENED), "https")
        penalties = [item for item in findings if item.status != "present" and item.severity != "info"]
        self.assertEqual(penalties, [], [item.name for item in penalties])
        score, grade = score_findings(findings)
        self.assertEqual(score, 100)
        self.assertEqual(grade, "A")

    def test_missing_headers_are_high_and_medium(self):
        findings = check_headers({}, "https")
        by_name = {item.name: item for item in findings}
        self.assertEqual(by_name["Content-Security-Policy"].severity, "high")
        self.assertEqual(by_name["Strict-Transport-Security"].severity, "high")
        self.assertEqual(by_name["X-Content-Type-Options"].severity, "medium")
        self.assertEqual(by_name["X-Frame-Options"].severity, "medium")
        self.assertEqual(by_name["Referrer-Policy"].severity, "low")

    def test_plain_http_cannot_set_hsts(self):
        findings = check_headers({"strict-transport-security": "max-age=31536000"}, "http")
        hsts = next(item for item in findings if item.name == "Strict-Transport-Security")
        self.assertEqual(hsts.status, "missing")
        self.assertIn("plain HTTP", hsts.detail)

    def test_weak_values_are_flagged(self):
        findings = {item.name: item for item in check_headers(dict(WEAK), "https")}
        self.assertEqual(findings["Content-Security-Policy"].status, "weak")
        self.assertIn("unsafe-inline", findings["Content-Security-Policy"].detail)
        self.assertEqual(findings["Strict-Transport-Security"].status, "weak")
        self.assertIn("max-age", findings["Strict-Transport-Security"].detail)
        self.assertEqual(findings["X-Frame-Options"].status, "weak")
        self.assertEqual(findings["X-Content-Type-Options"].status, "weak")
        self.assertEqual(findings["Referrer-Policy"].status, "weak")

    def test_csp_frame_ancestors_replaces_x_frame_options(self):
        headers = {"content-security-policy": "default-src 'self'; frame-ancestors 'none'"}
        findings = {item.name: item for item in check_headers(headers, "https")}
        self.assertEqual(findings["X-Frame-Options"].severity, "info")
        self.assertIn("frame-ancestors", findings["X-Frame-Options"].detail)

    def test_referrer_policy_uses_the_last_value(self):
        headers = {"referrer-policy": "unsafe-url, strict-origin-when-cross-origin"}
        findings = {item.name: item for item in check_headers(headers, "https")}
        self.assertEqual(findings["Referrer-Policy"].status, "present")


class TestRedirects(unittest.TestCase):
    def test_http_to_https_upgrade_is_noted(self):
        findings = analyze_redirects(
            [{"url": "http://example.com/", "status": 301, "location": "https://example.com/"}],
            "http://example.com/",
            "https://example.com/",
        )
        upgrade = next(item for item in findings if item.name == "HTTPS upgrade")
        self.assertEqual(upgrade.status, "present")

    def test_downgrade_is_high(self):
        findings = analyze_redirects(
            [{"url": "https://example.com/", "status": 302, "location": "http://example.com/"}],
            "https://example.com/",
            "http://example.com/",
        )
        downgrade = next(item for item in findings if item.name == "Redirect downgrade")
        self.assertEqual(downgrade.severity, "high")

    def test_cross_host_and_long_chain(self):
        hops = [
            {"url": "https://a.example/", "status": 301, "location": "https://b.example/"},
            {"url": "https://b.example/", "status": 301, "location": "https://b.example/2"},
            {"url": "https://b.example/2", "status": 301, "location": "https://b.example/3"},
            {"url": "https://b.example/3", "status": 200, "location": None},
        ]
        findings = {item.name: item for item in analyze_redirects(hops, "https://a.example/", "https://b.example/3")}
        self.assertIn("Cross-host redirect", findings)
        self.assertEqual(findings["Redirect chain"].severity, "medium")


class TestLeaksAndCookies(unittest.TestCase):
    def test_banners_and_version_headers(self):
        findings, found = check_banners({"server": "Apache/2.4.49", "x-powered-by": "PHP/7.2.1"}, "")
        self.assertEqual(found["server"], "Apache/2.4.49")
        self.assertTrue(all(item.status == "weak" for item in findings))
        self.assertTrue(any(item.severity == "medium" for item in findings))

    def test_clean_server_is_reported_as_present(self):
        findings, found = check_banners({"content-type": "text/html"}, "")
        self.assertEqual(found, {})
        self.assertEqual(findings[0].status, "present")

    def test_stack_trace_in_body(self):
        findings, _ = check_banners({}, "Traceback (most recent call last): boom")
        self.assertTrue(any(item.name == "Response body" for item in findings))

    def test_cookie_flags(self):
        findings, cookies = check_cookies(["sid=abc; Path=/"], "https")
        self.assertEqual(cookies[0]["name"], "sid")
        self.assertFalse(cookies[0]["secure"])
        self.assertEqual(findings[0].status, "weak")
        self.assertIn("Secure is missing", findings[0].detail)

        findings, _ = check_cookies(["sid=abc; Secure; HttpOnly; SameSite=Lax"], "https")
        self.assertEqual(findings[0].status, "present")

    def test_samesite_none_needs_secure(self):
        findings, _ = check_cookies(["sid=abc; HttpOnly; SameSite=None"], "https")
        self.assertIn("SameSite=None requires Secure", findings[0].detail)


class TestScoring(unittest.TestCase):
    def test_score_floor_is_zero(self):
        findings = [Finding("x", "missing", "high", "d") for _ in range(8)]
        score, grade = score_findings(findings)
        self.assertEqual(score, 0)
        self.assertEqual(grade, "F")

    def test_present_findings_never_cost_points(self):
        score, grade = score_findings([Finding("x", "present", "info", "d")])
        self.assertEqual((score, grade), (100, "A"))

    def test_grade_boundaries(self):
        self.assertEqual(score_findings([Finding("x", "weak", "low", "d")]), (95, "A"))
        self.assertEqual(score_findings([Finding("x", "weak", "medium", "d")] * 2), (76, "C"))


class TestNormalize(unittest.TestCase):
    def test_adds_scheme_and_path(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")
        self.assertEqual(normalize_url("http://example.com/a?b=1"), "http://example.com/a?b=1")

    def test_rejects_other_schemes(self):
        with self.assertRaises(FetchError):
            normalize_url("ftp://example.com")
        with self.assertRaises(FetchError):
            normalize_url("")


class TestEndToEnd(ServerTestCase):
    def test_hardened_route(self):
        audit = self.audit("/hardened")
        self.assertTrue(audit.ok, audit.error)
        self.assertEqual(audit.status_code, 200)
        # The fixture server speaks plain HTTP, so transport findings apply;
        # every security header itself must come out clean.
        penalties = [
            item
            for item in audit.findings
            if item.area == "headers"
            and item.name != "Strict-Transport-Security"  # cannot exist over plain HTTP
            and item.status != "present"
            and item.severity != "info"
        ]
        self.assertEqual(penalties, [], [item.name for item in penalties])
        self.assertIn("Strict-Transport-Security", [item.name for item in audit.of_severity("high")])
        self.assertTrue(audit.final_url.endswith("/hardened"))

    def test_bare_route_scores_badly(self):
        audit = self.audit("/bare")
        self.assertTrue(audit.ok)
        self.assertGreaterEqual(audit.counts()["high"], 2)
        self.assertLess(audit.score, 50)

    def test_redirect_chain_is_recorded(self):
        audit = self.audit("/redirect")
        self.assertEqual(len(audit.redirects), 1)
        self.assertTrue(audit.final_url.endswith("/hardened"))

    def test_long_chain_is_flagged(self):
        audit = self.audit("/hop1")
        self.assertEqual(len(audit.redirects), 4)
        names = {item.name: item for item in audit.findings}
        self.assertEqual(names["Redirect chain"].severity, "medium")

    def test_error_status_is_reported(self):
        audit = self.audit("/error")
        names = {item.name: item for item in audit.findings}
        self.assertEqual(names["HTTP status"].severity, "medium")

    def test_leaky_route(self):
        audit = self.audit("/leaky")
        self.assertIn("server", audit.banners)
        self.assertGreaterEqual(audit.counts()["medium"], 1)

    def test_cookie_route(self):
        audit = self.audit("/cookies")
        self.assertEqual(audit.cookies[0]["name"], "sid")
        self.assertFalse(audit.cookies[0]["http_only"])

    def test_unreachable_host_is_an_error_not_a_crash(self):
        audit = audit_url("http://127.0.0.1:1/", Options(timeout=2))
        self.assertFalse(audit.ok)
        self.assertIn("connection failed", audit.error or "")

    def test_json_and_text_render(self):
        audits = [self.audit("/hardened"), self.audit("/bare")]
        payload = json.loads(to_json(audits))
        self.assertEqual(len(payload), 2)
        self.assertIn("findings", payload[0])
        single = json.loads(to_json(audits[:1]))
        self.assertEqual(single["target"], audits[0].target)
        text = render(audits[0], color=False)
        self.assertIn("Security audit", text)
        self.assertIn("grade", text)
        self.assertIn("score", summary_table(audits))


class TestTls(unittest.TestCase):
    def test_closed_port_fails_cleanly(self):
        info = inspect_tls("127.0.0.1", port=1, timeout=2)
        self.assertFalse(info.connected)
        self.assertIsNotNone(info.error)


if __name__ == "__main__":
    unittest.main(verbosity=2)

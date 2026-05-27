"""Tests for security headers scanner."""

import pytest
from scanners.headers import HeaderScanner
from scanners.models import Severity


@pytest.fixture
def scanner():
    return HeaderScanner()


class TestHeaderScanner:
    def test_all_headers_present(self, scanner):
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
        }
        result = scanner.scan("https://example.com", headers)
        # No missing header findings (may still have quality findings)
        missing = [f for f in result.findings if "Missing" in f.title]
        assert len(missing) == 0

    def test_no_headers_generates_findings(self, scanner):
        result = scanner.scan("https://example.com", {})
        assert result.finding_count >= 6  # All required headers missing

    def test_missing_csp_is_high(self, scanner):
        result = scanner.scan("https://example.com", {})
        csp_finding = next(f for f in result.findings if "Content-Security-Policy" in f.title)
        assert csp_finding.severity == Severity.HIGH

    def test_missing_hsts_is_high(self, scanner):
        result = scanner.scan("https://example.com", {})
        hsts_finding = next(f for f in result.findings if "Strict-Transport-Security" in f.title)
        assert hsts_finding.severity == Severity.HIGH

    def test_server_version_disclosure(self, scanner):
        headers = {"Server": "Apache/2.4.51 (Ubuntu)"}
        result = scanner.scan("https://example.com", headers)
        version_finding = next(
            (f for f in result.findings if "Server version" in f.title), None
        )
        assert version_finding is not None
        assert "Apache/2.4.51" in version_finding.evidence

    def test_x_powered_by_flagged(self, scanner):
        headers = {"X-Powered-By": "Express"}
        result = scanner.scan("https://example.com", headers)
        xpb = next((f for f in result.findings if "X-Powered-By" in f.title), None)
        assert xpb is not None

    def test_csp_unsafe_inline_flagged(self, scanner):
        headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
        }
        result = scanner.scan("https://example.com", headers)
        unsafe = next((f for f in result.findings if "unsafe-inline" in f.title), None)
        assert unsafe is not None
        assert unsafe.severity == Severity.MEDIUM

    def test_csp_unsafe_eval_flagged(self, scanner):
        headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-eval'",
        }
        result = scanner.scan("https://example.com", headers)
        unsafe = next((f for f in result.findings if "unsafe-eval" in f.title), None)
        assert unsafe is not None
        assert unsafe.severity == Severity.HIGH

    def test_case_insensitive_headers(self, scanner):
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=()",
        }
        result = scanner.scan("https://example.com", headers)
        missing = [f for f in result.findings if "Missing" in f.title]
        assert len(missing) == 0

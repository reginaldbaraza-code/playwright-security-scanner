"""Tests for open redirect scanner."""

import pytest
from scanners.redirects import RedirectScanner
from scanners.models import Severity


@pytest.fixture
def scanner():
    return RedirectScanner()


class TestRedirectScanner:
    def test_no_redirect_params(self, scanner):
        result = scanner.scan_url("https://example.com/page", "https://example.com/page", 200)
        assert result.finding_count == 0

    def test_external_redirect_param(self, scanner):
        url = "https://example.com/login?next=https://evil.com/steal"
        result = scanner.scan_url(url, url, 200)
        assert result.finding_count >= 1
        finding = result.findings[0]
        assert "open redirect" in finding.title.lower()
        assert finding.severity == Severity.MEDIUM

    def test_protocol_relative_redirect(self, scanner):
        url = "https://example.com/login?redirect=//evil.com"
        result = scanner.scan_url(url, url, 200)
        assert result.finding_count >= 1

    def test_internal_redirect_param_ok(self, scanner):
        url = "https://example.com/login?next=https://example.com/dashboard"
        result = scanner.scan_url(url, url, 200)
        redirect_findings = [f for f in result.findings if "open redirect" in f.title.lower()]
        assert len(redirect_findings) == 0

    def test_cross_domain_redirect_detected(self, scanner):
        result = scanner.scan_url(
            "https://example.com/go",
            "https://other-site.com/landing",
            302,
        )
        cross_domain = [f for f in result.findings if "Cross-domain" in f.title]
        assert len(cross_domain) == 1

    def test_same_domain_redirect_ok(self, scanner):
        result = scanner.scan_url(
            "https://example.com/old",
            "https://example.com/new",
            301,
        )
        cross_domain = [f for f in result.findings if "Cross-domain" in f.title]
        assert len(cross_domain) == 0

    def test_various_redirect_param_names(self, scanner):
        for param in ["redirect_url", "return_url", "goto", "destination"]:
            url = f"https://example.com/auth?{param}=https://evil.com"
            result = scanner.scan_url(url, url, 200)
            assert result.finding_count >= 1, f"Should detect redirect in '{param}' param"

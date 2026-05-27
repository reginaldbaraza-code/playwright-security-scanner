"""Tests for cookie security scanner."""

import pytest
from scanners.cookies import CookieScanner, ParsedCookie
from scanners.models import Severity


@pytest.fixture
def scanner():
    return CookieScanner()


class TestCookieScanner:
    def test_secure_session_cookie_no_findings(self, scanner):
        cookies = [ParsedCookie(
            name="session_id", value="abc123",
            secure=True, http_only=True, same_site="Lax",
        )]
        result = scanner.scan("https://example.com", cookies)
        assert result.finding_count == 0

    def test_missing_secure_flag_on_https(self, scanner):
        cookies = [ParsedCookie(name="session_id", secure=False)]
        result = scanner.scan("https://example.com", cookies)
        secure_finding = next(
            (f for f in result.findings if "Secure flag" in f.title), None
        )
        assert secure_finding is not None
        assert secure_finding.severity == Severity.HIGH  # Session cookie

    def test_missing_httponly_on_session_cookie(self, scanner):
        cookies = [ParsedCookie(name="auth_token", http_only=False)]
        result = scanner.scan("https://example.com", cookies)
        httponly_finding = next(
            (f for f in result.findings if "HttpOnly" in f.title), None
        )
        assert httponly_finding is not None
        assert httponly_finding.severity == Severity.HIGH

    def test_non_session_cookie_lower_severity(self, scanner):
        cookies = [ParsedCookie(name="theme", secure=False)]
        result = scanner.scan("https://example.com", cookies)
        findings = [f for f in result.findings if "Secure flag" in f.title]
        if findings:
            assert findings[0].severity == Severity.MEDIUM  # Not a session cookie

    def test_missing_samesite(self, scanner):
        cookies = [ParsedCookie(name="session", same_site="")]
        result = scanner.scan("https://example.com", cookies)
        ss = next((f for f in result.findings if "SameSite" in f.title), None)
        assert ss is not None

    def test_samesite_none_without_secure(self, scanner):
        cookies = [ParsedCookie(
            name="session_id", same_site="None", secure=False,
        )]
        result = scanner.scan("https://example.com", cookies)
        finding = next(
            (f for f in result.findings if "SameSite=None" in f.title), None
        )
        assert finding is not None
        assert finding.severity == Severity.HIGH

    def test_broad_domain_flagged(self, scanner):
        cookies = [ParsedCookie(name="tracking", domain=".com")]
        result = scanner.scan("https://example.com", cookies)
        domain_finding = next(
            (f for f in result.findings if "broad domain" in f.title), None
        )
        assert domain_finding is not None

    def test_http_site_no_secure_flag_issue(self, scanner):
        cookies = [ParsedCookie(name="session_id", secure=False)]
        result = scanner.scan("http://example.com", cookies)
        # On HTTP, missing Secure flag is not flagged (site isn't HTTPS)
        secure_findings = [f for f in result.findings if "Secure flag" in f.title]
        assert len(secure_findings) == 0

    def test_is_session_cookie_detection(self):
        assert ParsedCookie(name="JSESSIONID").is_session_cookie
        assert ParsedCookie(name="auth_token").is_session_cookie
        assert ParsedCookie(name="csrf_token").is_session_cookie
        assert not ParsedCookie(name="theme").is_session_cookie
        assert not ParsedCookie(name="language").is_session_cookie

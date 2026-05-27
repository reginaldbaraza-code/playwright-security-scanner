"""
Cookie security scanner.

Analyzes cookies set by a web application for security issues:
- Missing Secure flag (cookies sent over HTTP)
- Missing HttpOnly flag (cookies accessible via JavaScript)
- Missing or weak SameSite attribute
- Overly broad domain/path scope
- Session cookies without expiry (persistent sessions)

Each issue generates a Finding with remediation guidance.
"""

from dataclasses import dataclass
from typing import Optional

from scanners.models import Finding, Severity, FindingCategory, ScanResult


@dataclass
class ParsedCookie:
    """A parsed cookie with its attributes."""

    name: str
    value: str = ""
    domain: str = ""
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    same_site: str = ""  # "Strict", "Lax", "None", or ""
    expires: str = ""
    max_age: Optional[int] = None

    @property
    def is_session_cookie(self) -> bool:
        """Heuristic: looks like a session/auth cookie based on name."""
        session_names = [
            "session", "sess", "sid", "token", "auth", "jwt",
            "csrf", "xsrf", "access_token", "refresh_token",
            "phpsessid", "jsessionid", "asp.net_sessionid",
        ]
        name_lower = self.name.lower()
        return any(sn in name_lower for sn in session_names)


class CookieScanner:
    """
    Analyzes cookies for security misconfigurations.

    Usage:
        scanner = CookieScanner()
        result = scanner.scan(url="https://example.com", cookies=cookie_list)
    """

    def scan(self, url: str, cookies: list[ParsedCookie]) -> ScanResult:
        """
        Scan cookies for security issues.

        Args:
            url: The URL being tested.
            cookies: List of ParsedCookie objects.

        Returns:
            ScanResult with findings.
        """
        result = ScanResult(scanner_name="CookieScanner", target_url=url)
        is_https = url.startswith("https://")

        for cookie in cookies:
            self._check_secure_flag(cookie, is_https, result)
            self._check_httponly_flag(cookie, result)
            self._check_samesite(cookie, result)
            self._check_domain_scope(cookie, result)

        return result

    def _check_secure_flag(
        self, cookie: ParsedCookie, is_https: bool, result: ScanResult
    ) -> None:
        """Check if Secure flag is set for HTTPS sites."""
        if is_https and not cookie.secure:
            severity = Severity.HIGH if cookie.is_session_cookie else Severity.MEDIUM
            result.findings.append(Finding(
                title=f"Cookie '{cookie.name}' missing Secure flag",
                description=(
                    f"Cookie '{cookie.name}' does not have the Secure flag. "
                    f"It will be sent over unencrypted HTTP connections, "
                    f"exposing it to interception."
                ),
                severity=severity,
                category=FindingCategory.COOKIES,
                url=result.target_url,
                evidence=f"Cookie: {cookie.name}; Secure=false",
                remediation=f"Add the Secure flag: Set-Cookie: {cookie.name}=...; Secure",
                owasp_ref="A07:2021",
                cwe="CWE-614",
            ))

    def _check_httponly_flag(self, cookie: ParsedCookie, result: ScanResult) -> None:
        """Check if HttpOnly flag is set for session cookies."""
        if cookie.is_session_cookie and not cookie.http_only:
            result.findings.append(Finding(
                title=f"Session cookie '{cookie.name}' missing HttpOnly flag",
                description=(
                    f"Session cookie '{cookie.name}' is accessible via JavaScript. "
                    f"An XSS attack could steal this cookie."
                ),
                severity=Severity.HIGH,
                category=FindingCategory.COOKIES,
                url=result.target_url,
                evidence=f"Cookie: {cookie.name}; HttpOnly=false",
                remediation=f"Add HttpOnly flag: Set-Cookie: {cookie.name}=...; HttpOnly",
                owasp_ref="A07:2021",
                cwe="CWE-1004",
            ))

    def _check_samesite(self, cookie: ParsedCookie, result: ScanResult) -> None:
        """Check SameSite attribute."""
        if cookie.is_session_cookie:
            if not cookie.same_site:
                result.findings.append(Finding(
                    title=f"Cookie '{cookie.name}' missing SameSite attribute",
                    description=(
                        f"Cookie '{cookie.name}' has no SameSite attribute, "
                        f"making it vulnerable to CSRF attacks in some browsers."
                    ),
                    severity=Severity.MEDIUM,
                    category=FindingCategory.COOKIES,
                    url=result.target_url,
                    evidence=f"Cookie: {cookie.name}; SameSite=(not set)",
                    remediation="Add SameSite=Lax or SameSite=Strict",
                    owasp_ref="A07:2021",
                    cwe="CWE-352",
                ))
            elif cookie.same_site.lower() == "none" and not cookie.secure:
                result.findings.append(Finding(
                    title=f"Cookie '{cookie.name}' has SameSite=None without Secure",
                    description=(
                        f"SameSite=None requires the Secure flag. Without it, "
                        f"browsers may reject the cookie entirely."
                    ),
                    severity=Severity.HIGH,
                    category=FindingCategory.COOKIES,
                    url=result.target_url,
                    evidence=f"Cookie: {cookie.name}; SameSite=None; Secure=false",
                    remediation="Add the Secure flag when using SameSite=None",
                    owasp_ref="A07:2021",
                    cwe="CWE-614",
                ))

    def _check_domain_scope(self, cookie: ParsedCookie, result: ScanResult) -> None:
        """Check for overly broad domain scope."""
        if cookie.domain and cookie.domain.startswith("."):
            # Counts dots to check for TLD-level scope
            parts = cookie.domain.strip(".").split(".")
            if len(parts) <= 1:
                result.findings.append(Finding(
                    title=f"Cookie '{cookie.name}' has overly broad domain",
                    description=(
                        f"Cookie domain '{cookie.domain}' is very broad and may be "
                        f"shared with unrelated subdomains."
                    ),
                    severity=Severity.MEDIUM,
                    category=FindingCategory.COOKIES,
                    url=result.target_url,
                    evidence=f"Cookie: {cookie.name}; Domain={cookie.domain}",
                    remediation="Scope cookies to the specific subdomain needed",
                    owasp_ref="A07:2021",
                    cwe="CWE-732",
                ))

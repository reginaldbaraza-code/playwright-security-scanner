"""
Open redirect scanner.

Tests whether a web application redirects users to arbitrary external URLs.
Open redirects are used in phishing attacks — an attacker crafts a link like
`https://trusted-site.com/login?next=https://evil.com` and the victim
trusts the domain in the URL bar.

This scanner checks common redirect parameters with external URLs
and flags any that result in a redirect to the attacker-controlled domain.
"""

from scanners.models import Finding, Severity, FindingCategory, ScanResult


# Common parameter names used for redirect URLs
REDIRECT_PARAMS = [
    "next", "url", "redirect", "redirect_url", "redirect_uri",
    "return", "return_url", "returnTo", "goto", "target",
    "dest", "destination", "redir", "continue", "forward",
]

# Test payloads — external URLs an attacker might inject
TEST_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "https://evil.com%2f%2f",
    "/\\evil.com",
]


class RedirectScanner:
    """
    Tests for open redirect vulnerabilities.

    The scanner works in two modes:

    1. **Parameter analysis** (no browser needed): Given a URL and its
       response, checks if the URL contains redirect parameters pointing
       to external domains.

    2. **Active testing** (needs Playwright): Injects external URLs into
       redirect parameters and checks where the browser actually navigates.

    This implementation provides mode 1 for unit testing. Mode 2 would
    use Playwright's page.goto() and check page.url after redirect.
    """

    def scan_url(self, url: str, final_url: str, status_code: int) -> ScanResult:
        """
        Analyze a URL and its redirect behavior.

        Args:
            url: The original URL requested.
            final_url: The URL after all redirects resolved.
            status_code: The HTTP status code of the response.

        Returns:
            ScanResult with findings.
        """
        result = ScanResult(scanner_name="RedirectScanner", target_url=url)

        # Check if the URL contains a redirect parameter pointing externally
        from urllib.parse import urlparse, parse_qs

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param_name in REDIRECT_PARAMS:
            if param_name in params:
                redirect_target = params[param_name][0]
                if self._is_external(redirect_target, parsed.netloc):
                    result.findings.append(Finding(
                        title=f"Potential open redirect via '{param_name}' parameter",
                        description=(
                            f"The URL contains a '{param_name}' parameter pointing to "
                            f"an external domain: '{redirect_target}'. If the server "
                            f"follows this redirect without validation, attackers can "
                            f"redirect users to malicious sites."
                        ),
                        severity=Severity.MEDIUM,
                        category=FindingCategory.REDIRECTS,
                        url=url,
                        evidence=f"Parameter: {param_name}={redirect_target}",
                        remediation=(
                            "Validate redirect targets against an allowlist of trusted domains. "
                            "Never redirect to user-supplied URLs without validation."
                        ),
                        owasp_ref="A01:2021",
                        cwe="CWE-601",
                    ))

        # Check if the final URL is on a different domain (actual redirect happened)
        if final_url and url != final_url:
            original_domain = urlparse(url).netloc
            final_domain = urlparse(final_url).netloc
            if final_domain and original_domain and final_domain != original_domain:
                result.findings.append(Finding(
                    title="Cross-domain redirect detected",
                    description=(
                        f"The request to {original_domain} was redirected to "
                        f"{final_domain}. Verify this is intentional and not "
                        f"exploitable via parameter manipulation."
                    ),
                    severity=Severity.LOW,
                    category=FindingCategory.REDIRECTS,
                    url=url,
                    evidence=f"Redirected: {url} → {final_url}",
                    remediation="Ensure cross-domain redirects are intentional and validated",
                    owasp_ref="A01:2021",
                    cwe="CWE-601",
                ))

        return result

    @staticmethod
    def _is_external(target: str, current_host: str) -> bool:
        """Check if a redirect target points to an external domain."""
        if not target:
            return False

        # Obvious external URLs
        if target.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            target_host = urlparse(target).netloc
            return target_host != current_host and target_host != ""

        # Protocol-relative URLs
        if target.startswith("//"):
            return True

        # Backslash tricks
        if target.startswith("/\\"):
            return True

        return False

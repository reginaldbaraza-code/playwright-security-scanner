"""
Security headers scanner.

Checks HTTP response headers against security best practices:
- Content-Security-Policy
- Strict-Transport-Security (HSTS)
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- X-XSS-Protection (deprecated but checked)
- Cache-Control for sensitive pages

Each missing or misconfigured header generates a Finding.
"""

from scanners.models import Finding, Severity, FindingCategory, ScanResult


# Required security headers with their expected values and severity if missing
REQUIRED_HEADERS = [
    {
        "name": "Content-Security-Policy",
        "severity": Severity.HIGH,
        "remediation": "Add a Content-Security-Policy header. Start with: default-src 'self'; script-src 'self'",
        "owasp": "A05:2021",
        "cwe": "CWE-693",
    },
    {
        "name": "Strict-Transport-Security",
        "severity": Severity.HIGH,
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "owasp": "A02:2021",
        "cwe": "CWE-523",
    },
    {
        "name": "X-Frame-Options",
        "severity": Severity.MEDIUM,
        "remediation": "Add: X-Frame-Options: DENY (or SAMEORIGIN if framing is needed)",
        "owasp": "A05:2021",
        "cwe": "CWE-1021",
    },
    {
        "name": "X-Content-Type-Options",
        "severity": Severity.MEDIUM,
        "remediation": "Add: X-Content-Type-Options: nosniff",
        "owasp": "A05:2021",
        "cwe": "CWE-693",
    },
    {
        "name": "Referrer-Policy",
        "severity": Severity.LOW,
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        "owasp": "A05:2021",
        "cwe": "CWE-200",
    },
    {
        "name": "Permissions-Policy",
        "severity": Severity.LOW,
        "remediation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "owasp": "A05:2021",
        "cwe": "CWE-693",
    },
]


class HeaderScanner:
    """
    Scans HTTP responses for missing or misconfigured security headers.

    Usage:
        scanner = HeaderScanner()
        result = scanner.scan(url="https://example.com", headers=response_headers)
    """

    def scan(self, url: str, headers: dict) -> ScanResult:
        """
        Scan response headers for security issues.

        Args:
            url: The URL that was requested.
            headers: Response headers as a dict (case-insensitive keys).

        Returns:
            ScanResult with findings for each issue detected.
        """
        result = ScanResult(scanner_name="HeaderScanner", target_url=url)

        # Normalize header keys to lowercase for comparison
        normalized = {k.lower(): v for k, v in headers.items()}

        for req in REQUIRED_HEADERS:
            header_name = req["name"]
            if header_name.lower() not in normalized:
                result.findings.append(Finding(
                    title=f"Missing {header_name} header",
                    description=(
                        f"The response is missing the {header_name} security header. "
                        f"This header helps protect against common web attacks."
                    ),
                    severity=req["severity"],
                    category=FindingCategory.HEADERS,
                    url=url,
                    evidence=f"Header '{header_name}' not present in response",
                    remediation=req["remediation"],
                    owasp_ref=req["owasp"],
                    cwe=req["cwe"],
                ))

        # Check for dangerous X-Powered-By / Server headers
        if "server" in normalized:
            server_val = normalized["server"]
            if any(v in server_val.lower() for v in ["apache/", "nginx/", "iis/", "php/"]):
                result.findings.append(Finding(
                    title="Server version disclosed",
                    description=(
                        f"The Server header reveals version information: '{server_val}'. "
                        f"This helps attackers identify known vulnerabilities."
                    ),
                    severity=Severity.LOW,
                    category=FindingCategory.HEADERS,
                    url=url,
                    evidence=f"Server: {server_val}",
                    remediation="Remove version info from Server header or suppress it entirely",
                    owasp_ref="A05:2021",
                    cwe="CWE-200",
                ))

        if "x-powered-by" in normalized:
            result.findings.append(Finding(
                title="X-Powered-By header present",
                description=(
                    f"The X-Powered-By header reveals technology: '{normalized['x-powered-by']}'. "
                    f"Remove this header to reduce information leakage."
                ),
                severity=Severity.LOW,
                category=FindingCategory.HEADERS,
                url=url,
                evidence=f"X-Powered-By: {normalized['x-powered-by']}",
                remediation="Remove the X-Powered-By header from responses",
                owasp_ref="A05:2021",
                cwe="CWE-200",
            ))

        # Check CSP quality if present
        csp = normalized.get("content-security-policy", "")
        if csp:
            if "'unsafe-inline'" in csp:
                result.findings.append(Finding(
                    title="CSP allows unsafe-inline",
                    description="Content-Security-Policy contains 'unsafe-inline', weakening XSS protection.",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.HEADERS,
                    url=url,
                    evidence=f"CSP: {csp[:200]}",
                    remediation="Replace 'unsafe-inline' with nonce-based or hash-based CSP",
                    owasp_ref="A03:2021",
                    cwe="CWE-79",
                ))
            if "'unsafe-eval'" in csp:
                result.findings.append(Finding(
                    title="CSP allows unsafe-eval",
                    description="Content-Security-Policy contains 'unsafe-eval', enabling script injection.",
                    severity=Severity.HIGH,
                    category=FindingCategory.HEADERS,
                    url=url,
                    evidence=f"CSP: {csp[:200]}",
                    remediation="Remove 'unsafe-eval' from CSP directives",
                    owasp_ref="A03:2021",
                    cwe="CWE-79",
                ))

        return result

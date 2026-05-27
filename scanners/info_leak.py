"""
Information disclosure scanner.

Detects when a web application accidentally reveals internal details:
- Stack traces or debug output in error responses
- Server version strings in headers
- Debug endpoints left enabled in production
- Source code comments with sensitive information
- Directory listings enabled
"""

import re

from scanners.models import Finding, Severity, FindingCategory, ScanResult


# Patterns that indicate stack traces or debug output
STACK_TRACE_PATTERNS = [
    (r"Traceback \(most recent call last\)", "Python traceback"),
    (r"at\s+[\w.]+\([\w]+\.java:\d+\)", "Java stack trace"),
    (r"at\s+[\w.]+\s+in\s+[\w/\\]+\.cs:line\s+\d+", ".NET stack trace"),
    (r"Fatal error:.*in\s+/[\w/]+\.php\s+on\s+line\s+\d+", "PHP fatal error"),
    (r"<b>Warning</b>:.*in\s+<b>/[\w/]+\.php</b>\s+on\s+line\s+<b>\d+</b>", "PHP warning"),
    (r"Error\s+\d+.*at\s+Object\.<anonymous>.*\.js:\d+", "Node.js error"),
    (r"SQLSTATE\[\w+\]", "SQL error (SQLSTATE)"),
    (r"pg_query\(\)|mysql_query\(\)|sqlite3\.", "Database query error"),
]

# Sensitive information patterns in page content
SENSITIVE_PATTERNS = [
    (r"(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]+['\"]", "Hardcoded password", Severity.HIGH),
    (r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"][^'\"]+['\"]", "Exposed API key", Severity.HIGH),
    (r"(?:secret|token)\s*[:=]\s*['\"][A-Za-z0-9+/=]{20,}['\"]", "Exposed secret/token", Severity.HIGH),
    (r"(?:jdbc:|mongodb://|postgres://|mysql://)\S+", "Database connection string", Severity.HIGH),
    (r"<!--.*(?:TODO|FIXME|HACK|BUG).*-->", "Developer comment left in HTML", Severity.LOW),
    (r"<!--.*(?:password|credential|secret|key).*-->", "Sensitive HTML comment", Severity.MEDIUM),
]

# Common debug/admin endpoints
DEBUG_ENDPOINTS = [
    "/debug", "/debug/vars", "/debug/pprof",
    "/_debug", "/__debug__",
    "/phpinfo.php", "/info.php",
    "/server-status", "/server-info",
    "/elmah.axd", "/trace.axd",
    "/.env", "/config.yml", "/config.json",
    "/actuator", "/actuator/health", "/actuator/env",
    "/swagger-ui.html", "/api-docs",
]


class InfoLeakScanner:
    """
    Scans for information disclosure vulnerabilities.

    Usage:
        scanner = InfoLeakScanner()
        result = scanner.scan_response(url, status_code, body, headers)
    """

    def scan_response(
        self,
        url: str,
        status_code: int,
        body: str,
        headers: dict,
    ) -> ScanResult:
        """
        Scan an HTTP response for information leakage.

        Args:
            url: The requested URL.
            status_code: HTTP status code.
            body: Response body text.
            headers: Response headers.

        Returns:
            ScanResult with findings.
        """
        result = ScanResult(scanner_name="InfoLeakScanner", target_url=url)

        self._check_stack_traces(body, status_code, result)
        self._check_sensitive_patterns(body, result)
        self._check_server_headers(headers, result)

        return result

    def check_debug_endpoint(self, url: str, status_code: int) -> ScanResult:
        """
        Check if a debug endpoint is accessible.

        Args:
            url: The debug endpoint URL.
            status_code: HTTP status code received.

        Returns:
            ScanResult — finding if endpoint returned 200.
        """
        result = ScanResult(scanner_name="InfoLeakScanner", target_url=url)

        if status_code == 200:
            result.findings.append(Finding(
                title=f"Debug endpoint accessible: {url}",
                description=(
                    f"The endpoint {url} returned HTTP 200, suggesting it is "
                    f"enabled in production. Debug endpoints expose internal "
                    f"state, configuration, and potentially sensitive data."
                ),
                severity=Severity.HIGH,
                category=FindingCategory.INFO_LEAK,
                url=url,
                evidence=f"HTTP {status_code} from {url}",
                remediation="Disable debug endpoints in production. Block them at the reverse proxy.",
                owasp_ref="A05:2021",
                cwe="CWE-215",
            ))

        return result

    def _check_stack_traces(
        self, body: str, status_code: int, result: ScanResult
    ) -> None:
        """Check response body for stack traces."""
        if status_code < 400:
            return  # Only check error responses

        for pattern, trace_type in STACK_TRACE_PATTERNS:
            if re.search(pattern, body):
                result.findings.append(Finding(
                    title=f"Stack trace in error response ({trace_type})",
                    description=(
                        f"The HTTP {status_code} response contains a {trace_type}. "
                        f"Stack traces reveal file paths, library versions, "
                        f"and internal architecture details to attackers."
                    ),
                    severity=Severity.MEDIUM,
                    category=FindingCategory.INFO_LEAK,
                    url=result.target_url,
                    evidence=f"Pattern matched: {trace_type} in {status_code} response",
                    remediation=(
                        "Return generic error messages in production. "
                        "Log full stack traces server-side only."
                    ),
                    owasp_ref="A05:2021",
                    cwe="CWE-209",
                ))
                break  # One finding per response is enough

    def _check_sensitive_patterns(self, body: str, result: ScanResult) -> None:
        """Check response body for sensitive information patterns."""
        for pattern, description, severity in SENSITIVE_PATTERNS:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                result.findings.append(Finding(
                    title=f"Possible {description} in page content",
                    description=(
                        f"The page contains content matching a {description} pattern. "
                        f"This may expose credentials or internal configuration."
                    ),
                    severity=severity,
                    category=FindingCategory.INFO_LEAK,
                    url=result.target_url,
                    evidence=f"Matched {len(matches)} instance(s) of: {description}",
                    remediation="Remove sensitive information from client-visible responses",
                    owasp_ref="A01:2021",
                    cwe="CWE-200",
                ))

    def _check_server_headers(self, headers: dict, result: ScanResult) -> None:
        """Check headers for version disclosure (complements HeaderScanner)."""
        normalized = {k.lower(): v for k, v in headers.items()}

        for header in ["x-aspnet-version", "x-aspnetmvc-version"]:
            if header in normalized:
                result.findings.append(Finding(
                    title=f"Technology version disclosed via {header}",
                    description=f"Header {header}: {normalized[header]} reveals framework version.",
                    severity=Severity.LOW,
                    category=FindingCategory.INFO_LEAK,
                    url=result.target_url,
                    evidence=f"{header}: {normalized[header]}",
                    remediation=f"Remove the {header} header from responses",
                    owasp_ref="A05:2021",
                    cwe="CWE-200",
                ))

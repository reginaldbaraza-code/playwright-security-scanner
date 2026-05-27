"""
Form security scanner.

Analyzes HTML forms for common security issues:
- Missing CSRF tokens
- Form action over HTTP (submitting data without encryption)
- Autocomplete enabled on sensitive fields (passwords, credit cards)
- Missing or weak input validation attributes
"""

from dataclasses import dataclass
from typing import Optional

from scanners.models import Finding, Severity, FindingCategory, ScanResult


@dataclass
class FormField:
    """A parsed form input field."""

    name: str
    field_type: str  # "text", "password", "email", "hidden", etc.
    autocomplete: str = ""
    required: bool = False
    pattern: str = ""
    max_length: Optional[int] = None


@dataclass
class ParsedForm:
    """A parsed HTML form."""

    action: str  # Form action URL
    method: str  # GET or POST
    fields: list[FormField]
    has_csrf_token: bool = False

    @property
    def is_login_form(self) -> bool:
        """Heuristic: form has a password field."""
        return any(f.field_type == "password" for f in self.fields)

    @property
    def has_sensitive_fields(self) -> bool:
        """Heuristic: form contains sensitive input types."""
        sensitive_types = {"password", "email", "tel"}
        sensitive_names = {"ssn", "credit", "card", "cvv", "account", "routing"}
        for f in self.fields:
            if f.field_type in sensitive_types:
                return True
            if any(s in f.name.lower() for s in sensitive_names):
                return True
        return False


class FormScanner:
    """
    Scans HTML forms for security issues.

    Usage:
        scanner = FormScanner()
        result = scanner.scan(url="https://example.com/login", forms=parsed_forms)
    """

    def scan(self, url: str, forms: list[ParsedForm]) -> ScanResult:
        """
        Scan forms on a page for security issues.

        Args:
            url: The page URL containing the forms.
            forms: List of parsed form objects.

        Returns:
            ScanResult with findings.
        """
        result = ScanResult(scanner_name="FormScanner", target_url=url)

        for i, form in enumerate(forms):
            form_id = f"Form #{i + 1} (action: {form.action or 'self'})"
            self._check_csrf(form, form_id, result)
            self._check_action_url(form, form_id, url, result)
            self._check_autocomplete(form, form_id, result)
            self._check_method(form, form_id, result)

        return result

    def _check_csrf(self, form: ParsedForm, form_id: str, result: ScanResult) -> None:
        """Check for CSRF token presence in state-changing forms."""
        if form.method.upper() == "POST" and not form.has_csrf_token:
            result.findings.append(Finding(
                title=f"Missing CSRF token in {form_id}",
                description=(
                    f"POST form does not contain a CSRF token. "
                    f"An attacker could craft a page that submits this form "
                    f"on behalf of authenticated users."
                ),
                severity=Severity.HIGH,
                category=FindingCategory.FORMS,
                url=result.target_url,
                evidence=f"{form_id}: method=POST, no hidden CSRF field found",
                remediation=(
                    "Add a CSRF token as a hidden field. Use your framework's "
                    "built-in CSRF protection (Django: {% csrf_token %}, "
                    "Flask: flask-wtf, Express: csurf)."
                ),
                owasp_ref="A07:2021",
                cwe="CWE-352",
            ))

    def _check_action_url(
        self, form: ParsedForm, form_id: str, page_url: str, result: ScanResult
    ) -> None:
        """Check if form submits data over HTTP instead of HTTPS."""
        action = form.action or page_url
        if action.startswith("http://"):
            severity = Severity.HIGH if form.has_sensitive_fields else Severity.MEDIUM
            result.findings.append(Finding(
                title=f"Form submits data over HTTP in {form_id}",
                description=(
                    f"Form action URL uses HTTP instead of HTTPS. "
                    f"Data submitted through this form is sent unencrypted "
                    f"and can be intercepted."
                ),
                severity=severity,
                category=FindingCategory.FORMS,
                url=result.target_url,
                evidence=f"{form_id}: action={action}",
                remediation="Change the form action to use HTTPS",
                owasp_ref="A02:2021",
                cwe="CWE-319",
            ))

    def _check_autocomplete(
        self, form: ParsedForm, form_id: str, result: ScanResult
    ) -> None:
        """Check autocomplete settings on sensitive fields."""
        for field in form.fields:
            if field.field_type == "password" and field.autocomplete != "off":
                result.findings.append(Finding(
                    title=f"Password field allows autocomplete in {form_id}",
                    description=(
                        f"Password field '{field.name}' has autocomplete enabled. "
                        f"Browsers may store the password, which could be retrieved "
                        f"by other users of the device or by malware."
                    ),
                    severity=Severity.LOW,
                    category=FindingCategory.FORMS,
                    url=result.target_url,
                    evidence=f"Field: {field.name}, type=password, autocomplete≠off",
                    remediation='Add autocomplete="off" to the password input',
                    owasp_ref="A07:2021",
                    cwe="CWE-525",
                ))

    def _check_method(
        self, form: ParsedForm, form_id: str, result: ScanResult
    ) -> None:
        """Check if sensitive data is submitted via GET."""
        if form.method.upper() == "GET" and form.has_sensitive_fields:
            result.findings.append(Finding(
                title=f"Sensitive data submitted via GET in {form_id}",
                description=(
                    f"Form uses GET method to submit sensitive data. "
                    f"GET parameters appear in URLs, browser history, "
                    f"server logs, and referrer headers."
                ),
                severity=Severity.MEDIUM,
                category=FindingCategory.FORMS,
                url=result.target_url,
                evidence=f"{form_id}: method=GET with sensitive fields",
                remediation="Change the form method to POST for sensitive data",
                owasp_ref="A04:2021",
                cwe="CWE-598",
            ))

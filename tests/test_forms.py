"""Tests for form security scanner."""

import pytest
from scanners.forms import FormScanner, ParsedForm, FormField
from scanners.models import Severity


@pytest.fixture
def scanner():
    return FormScanner()


class TestFormScanner:
    def test_secure_form_no_findings(self, scanner):
        form = ParsedForm(
            action="https://example.com/login",
            method="POST",
            fields=[
                FormField(name="username", field_type="text"),
                FormField(name="password", field_type="password", autocomplete="off"),
                FormField(name="csrf_token", field_type="hidden"),
            ],
            has_csrf_token=True,
        )
        result = scanner.scan("https://example.com/login", [form])
        assert result.finding_count == 0

    def test_missing_csrf_token(self, scanner):
        form = ParsedForm(
            action="/login",
            method="POST",
            fields=[FormField(name="user", field_type="text")],
            has_csrf_token=False,
        )
        result = scanner.scan("https://example.com/login", [form])
        csrf = next((f for f in result.findings if "CSRF" in f.title), None)
        assert csrf is not None
        assert csrf.severity == Severity.HIGH

    def test_get_form_no_csrf_check(self, scanner):
        form = ParsedForm(
            action="/search", method="GET",
            fields=[FormField(name="q", field_type="text")],
            has_csrf_token=False,
        )
        result = scanner.scan("https://example.com", [form])
        csrf_findings = [f for f in result.findings if "CSRF" in f.title]
        assert len(csrf_findings) == 0  # GET forms don't need CSRF tokens

    def test_http_form_action(self, scanner):
        form = ParsedForm(
            action="http://example.com/submit",
            method="POST",
            fields=[FormField(name="email", field_type="email")],
            has_csrf_token=True,
        )
        result = scanner.scan("https://example.com", [form])
        http_finding = next((f for f in result.findings if "HTTP" in f.title), None)
        assert http_finding is not None

    def test_password_autocomplete(self, scanner):
        form = ParsedForm(
            action="/login", method="POST",
            fields=[
                FormField(name="password", field_type="password", autocomplete=""),
            ],
            has_csrf_token=True,
        )
        result = scanner.scan("https://example.com", [form])
        auto_finding = next((f for f in result.findings if "autocomplete" in f.title.lower()), None)
        assert auto_finding is not None

    def test_sensitive_data_via_get(self, scanner):
        form = ParsedForm(
            action="/search", method="GET",
            fields=[FormField(name="email", field_type="email")],
        )
        result = scanner.scan("https://example.com", [form])
        get_finding = next(
            (f for f in result.findings if "GET" in f.title), None
        )
        assert get_finding is not None
        assert get_finding.severity == Severity.MEDIUM

    def test_multiple_forms(self, scanner):
        forms = [
            ParsedForm(action="/login", method="POST",
                       fields=[FormField(name="pass", field_type="password")],
                       has_csrf_token=False),
            ParsedForm(action="/search", method="GET",
                       fields=[FormField(name="q", field_type="text")]),
        ]
        result = scanner.scan("https://example.com", forms)
        # Form 1 should have CSRF finding, Form 2 should not
        assert result.finding_count >= 1

    def test_is_login_form_detection(self):
        login = ParsedForm(action="/", method="POST",
                           fields=[FormField(name="pass", field_type="password")])
        search = ParsedForm(action="/", method="GET",
                            fields=[FormField(name="q", field_type="text")])
        assert login.is_login_form
        assert not search.is_login_form

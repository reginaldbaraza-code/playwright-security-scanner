"""Tests for information disclosure scanner."""

import pytest
from scanners.info_leak import InfoLeakScanner
from scanners.models import Severity


@pytest.fixture
def scanner():
    return InfoLeakScanner()


class TestInfoLeakScanner:
    def test_clean_response(self, scanner):
        result = scanner.scan_response(
            "https://example.com", 200, "<html><body>Hello</body></html>", {}
        )
        assert result.finding_count == 0

    def test_python_traceback_detected(self, scanner):
        body = """
        <html><body>
        Traceback (most recent call last):
          File "/app/views.py", line 42, in index
            return render()
        TypeError: missing argument
        </body></html>
        """
        result = scanner.scan_response("https://example.com", 500, body, {})
        trace = next((f for f in result.findings if "Stack trace" in f.title), None)
        assert trace is not None
        assert "Python" in trace.description

    def test_java_stack_trace_detected(self, scanner):
        body = "at com.example.MyClass(MyClass.java:42)"
        result = scanner.scan_response("https://example.com", 500, body, {})
        assert any("Stack trace" in f.title for f in result.findings)

    def test_no_stack_trace_on_200(self, scanner):
        body = "Traceback (most recent call last): fake content"
        result = scanner.scan_response("https://example.com", 200, body, {})
        traces = [f for f in result.findings if "Stack trace" in f.title]
        assert len(traces) == 0  # Only check error responses

    def test_exposed_api_key(self, scanner):
        body = '<script>var api_key = "AKIAIOSFODNN7EXAMPLE1234567890abcdefg";</script>'
        result = scanner.scan_response("https://example.com", 200, body, {})
        assert any("API key" in f.title for f in result.findings)

    def test_database_connection_string(self, scanner):
        body = "config: postgres://user:pass@db.internal:5432/mydb"
        result = scanner.scan_response("https://example.com", 200, body, {})
        assert any("Database connection" in f.title for f in result.findings)

    def test_html_comment_with_todo(self, scanner):
        body = "<!-- TODO: remove hardcoded credentials before release -->"
        result = scanner.scan_response("https://example.com", 200, body, {})
        assert any("comment" in f.title.lower() for f in result.findings)

    def test_aspnet_version_header(self, scanner):
        headers = {"X-AspNet-Version": "4.0.30319"}
        result = scanner.scan_response("https://example.com", 200, "", headers)
        assert any("version" in f.title.lower() for f in result.findings)

    def test_debug_endpoint_accessible(self, scanner):
        result = scanner.check_debug_endpoint("https://example.com/debug", 200)
        assert result.finding_count == 1
        assert result.findings[0].severity == Severity.HIGH

    def test_debug_endpoint_blocked(self, scanner):
        result = scanner.check_debug_endpoint("https://example.com/debug", 404)
        assert result.finding_count == 0

    def test_sql_error_detected(self, scanner):
        body = "Error: SQLSTATE[42S02]: Base table not found"
        result = scanner.scan_response("https://example.com/api", 500, body, {})
        assert any("Stack trace" in f.title for f in result.findings)

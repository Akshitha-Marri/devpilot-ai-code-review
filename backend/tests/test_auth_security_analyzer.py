
import pytest

from app.auth_security_analyzer import scan_auth_security_issues


def test_detects_hardcoded_jwt_secret():
    code = """
JWT_SECRET = "super_secret_jwt_key_123"
"""

    findings = scan_auth_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-JWT-001"
        for finding in findings
    )


def test_ignores_placeholder_jwt_secret():
    code = """
JWT_SECRET = "your_jwt_secret"
"""

    findings = scan_auth_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-JWT-001"
        for finding in findings
    )


def test_detects_disabled_jwt_signature_verification():
    code = """
payload = jwt.decode(token, options={"verify_signature": False})
"""

    findings = scan_auth_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-JWT-002"
        for finding in findings
    )


def test_detects_weak_password_hashing():
    code = """
password_hash = hashlib.md5(password.encode()).hexdigest()
"""

    findings = scan_auth_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-PASSWORD-001"
        for finding in findings
    )


def test_detects_potential_plaintext_password_storage():
    code = """
db.execute("INSERT INTO users (password) VALUES (?)", password=password)
"""

    findings = scan_auth_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-PASSWORD-002"
        for finding in findings
    )


def test_supports_javascript():
    code = """
const jwtSecret = "hardcoded_secret_value";
"""

    findings = scan_auth_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-JWT-001"
        for finding in findings
    )


def test_rejects_unsupported_language():
    with pytest.raises(ValueError):
        scan_auth_security_issues("print('hello')", "java")


def test_rejects_empty_code():
    with pytest.raises(ValueError):
        scan_auth_security_issues("", "python")


def test_finding_contains_required_fields():
    code = """
JWT_SECRET = "another_secret_value"
"""

    findings = scan_auth_security_issues(code, "python")

    assert findings

    finding = findings[0]

    assert {
        "line",
        "rule_id",
        "category",
        "severity",
        "message",
        "recommendation",
    }.issubset(finding.keys())

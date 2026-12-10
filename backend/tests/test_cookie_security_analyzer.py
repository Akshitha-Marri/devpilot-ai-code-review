
from app.security_analyzer import scan_security_issues


def test_detects_flask_cookie_without_httponly():
    code = """
response.set_cookie("session", session_token, secure=True)
"""
    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-COOKIE-001"
        for finding in findings
    )


def test_detects_flask_cookie_without_secure():
    code = """
response.set_cookie("session", session_token, httponly=True)
"""
    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-COOKIE-001"
        for finding in findings
    )


def test_detects_javascript_cookie_without_security_flags():
    code = """
document.cookie = "session=abc123; path=/";
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-COOKIE-001"
        for finding in findings
    )


def test_does_not_flag_secure_flask_cookie():
    code = """
response.set_cookie(
    "session",
    session_token,
    httponly=True,
    secure=True,
    samesite="Lax"
)
"""
    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-COOKIE-001"
        for finding in findings
    )


def test_does_not_flag_secure_javascript_cookie():
    code = """
document.cookie = "session=abc123; Secure; SameSite=Strict; path=/";
"""
    findings = scan_security_issues(code, "javascript")

    assert not any(
        finding["rule_id"] == "SECURITY-COOKIE-001"
        for finding in findings
    )

from app.security_analyzer import scan_security_issues

def csrf_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-CSRF-001"
    ]


def test_detects_django_csrf_exempt_decorator():
    findings = csrf_findings("@csrf_exempt\ndef update_profile(request):\n    pass")
    assert len(findings) == 1
    assert findings[0]["line"] == 1
    assert findings[0]["severity"] == "high"


def test_detects_fully_qualified_django_csrf_exempt_decorator():
    findings = csrf_findings(
        "@django.views.decorators.csrf.csrf_exempt\ndef update(request):\n    pass"
    )
    assert len(findings) == 1


def test_detects_flask_wtf_csrf_disabled():
    findings = csrf_findings("WTF_CSRF_ENABLED = False")
    assert len(findings) == 1


def test_detects_flask_wtf_default_csrf_check_disabled():
    findings = csrf_findings("WTF_CSRF_CHECK_DEFAULT = False")
    assert len(findings) == 1


def test_detects_javascript_csrf_protection_disabled():
    findings = csrf_findings("const options = { csrfProtection: false };", "javascript")
    assert len(findings) == 1


def test_detects_typescript_csrf_option_disabled():
    findings = csrf_findings("const config = { csrf: false };", "typescript")
    assert len(findings) == 1


def test_ignores_python_comment_with_csrf_exempt():
    assert csrf_findings("# @csrf_exempt\ndef update(request):\n    pass") == []


def test_ignores_javascript_comment_with_disabled_csrf():
    assert csrf_findings("// csrfProtection: false", "javascript") == []


def test_does_not_flag_enabled_flask_csrf_setting():
    assert csrf_findings("WTF_CSRF_ENABLED = True") == []


def test_does_not_flag_enabled_javascript_csrf_setting():
    assert csrf_findings("const options = { csrfProtection: true };", "javascript") == []


def test_does_not_assume_csrf_is_missing_from_unrelated_code():
    code = """\ndef update_profile(request):\n    profile = request.POST.get('profile')\n    return profile\n"""
    assert csrf_findings(code) == []


def test_csrf_finding_contains_recommendation():
    findings = csrf_findings("WTF_CSRF_ENABLED = False")
    assert findings
    assert "token" in findings[0]["recommendation"].lower()
    assert findings[0]["category"] == "Cross-Site Request Forgery (CSRF) Protection Disabled"


def test_csrf_finding_is_deduplicated_for_single_line():
    findings = csrf_findings("WTF_CSRF_ENABLED = False; WTF_CSRF_CHECK_DEFAULT = False")
    assert len(findings) == 1

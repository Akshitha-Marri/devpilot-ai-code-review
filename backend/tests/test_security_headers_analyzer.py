from app.security_analyzer import scan_security_issues


def header_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-HEADERS-001"
    ]


def test_detects_django_hsts_explicitly_disabled():
    findings = header_findings("SECURE_HSTS_SECONDS = 0")
    assert len(findings) == 1
    assert findings[0]["line"] == 1
    assert findings[0]["severity"] == "medium"


def test_detects_django_content_type_nosniff_disabled():
    assert len(header_findings("SECURE_CONTENT_TYPE_NOSNIFF = False")) == 1


def test_detects_flask_talisman_csp_disabled():
    assert len(header_findings("Talisman(app, content_security_policy=None)")) == 1


def test_detects_helmet_content_security_policy_disabled():
    code = "app.use(helmet({\\n  contentSecurityPolicy: false\\n}));"
    assert len(header_findings(code, "javascript")) == 1


def test_detects_helmet_hsts_disabled():
    assert len(header_findings("helmet({ hsts: false })", "javascript")) == 1


def test_detects_helmet_frameguard_disabled():
    assert len(header_findings("helmet({ frameguard: false })", "javascript")) == 1


def test_detects_typescript_helmet_csp_disabled():
    assert len(header_findings("helmet({ contentSecurityPolicy: false });", "typescript")) == 1


def test_ignores_comment_with_disabled_hsts():
    assert header_findings("# SECURE_HSTS_SECONDS = 0") == []


def test_ignores_javascript_comment_with_disabled_csp():
    assert header_findings("// helmet({ contentSecurityPolicy: false })", "javascript") == []


def test_does_not_flag_enabled_hsts():
    assert header_findings("SECURE_HSTS_SECONDS = 31536000") == []


def test_does_not_flag_enabled_content_type_nosniff():
    assert header_findings("SECURE_CONTENT_TYPE_NOSNIFF = True") == []


def test_does_not_flag_unrelated_object_with_csp_false():
    assert header_findings("const options = { contentSecurityPolicy: false };", "javascript") == []


def test_does_not_assume_headers_are_missing():
    code = """\ndef home(request):\n    return "hello"\n"""
    assert header_findings(code) == []


def test_finding_includes_recommendation_and_category():
    findings = header_findings("SECURE_HSTS_SECONDS = 0")
    assert findings
    assert "HSTS" in findings[0]["recommendation"]
    assert findings[0]["category"] == "Insecure HTTP Security Headers Configuration"


def test_multiple_disabled_headers_are_reported_on_separate_lines():
    code = "SECURE_HSTS_SECONDS = 0\nSECURE_CONTENT_TYPE_NOSNIFF = False"
    findings = header_findings(code)
    assert len(findings) == 2
    assert [item["line"] for item in findings] == [1, 2]

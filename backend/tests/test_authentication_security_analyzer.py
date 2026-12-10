from app.security_analyzer import scan_security_issues


def get_auth_findings(code, language="python"):
    return [
        finding for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-AUTH-SESSION-001"
    ]


def test_detects_flask_session_cookie_secure_disabled():
    assert get_auth_findings("app.config['SESSION_COOKIE_SECURE'] = False")


def test_detects_flask_session_cookie_httponly_disabled():
    assert get_auth_findings("app.config['SESSION_COOKIE_HTTPONLY'] = False")


def test_detects_flask_session_cookie_samesite_none():
    assert get_auth_findings("app.config['SESSION_COOKIE_SAMESITE'] = None")


def test_detects_flask_session_cookie_samesite_string_none():
    assert get_auth_findings("app.config['SESSION_COOKIE_SAMESITE'] = 'None'")


def test_detects_django_session_cookie_secure_disabled():
    assert get_auth_findings("SESSION_COOKIE_SECURE = False")


def test_detects_django_session_cookie_httponly_disabled():
    assert get_auth_findings("SESSION_COOKIE_HTTPONLY = False")


def test_detects_express_session_secure_disabled():
    assert get_auth_findings("app.use(session({ cookie: { secure: false } }))", "javascript")


def test_detects_express_session_httponly_disabled():
    assert get_auth_findings("app.use(session({ cookie: { httpOnly: false } }))", "javascript")


def test_detects_express_session_samesite_none():
    assert get_auth_findings("app.use(session({ cookie: { sameSite: 'none' } }))", "javascript")


def test_detects_typescript_session_secure_disabled():
    assert get_auth_findings("app.use(session({ cookie: { secure: false } }))", "typescript")


def test_safe_flask_session_settings_are_not_flagged():
    code = "app.config['SESSION_COOKIE_SECURE'] = True\napp.config['SESSION_COOKIE_HTTPONLY'] = True\napp.config['SESSION_COOKIE_SAMESITE'] = 'Lax'"
    assert get_auth_findings(code) == []


def test_safe_express_session_settings_are_not_flagged():
    code = "app.use(session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }))"
    assert get_auth_findings(code, "javascript") == []


def test_comment_is_ignored():
    assert get_auth_findings("# SESSION_COOKIE_SECURE = False") == []


def test_finding_has_high_severity_and_recommendation():
    finding = get_auth_findings("SESSION_COOKIE_SECURE = False")[0]
    assert finding["severity"] == "high"
    assert "HttpOnly" in finding["recommendation"]

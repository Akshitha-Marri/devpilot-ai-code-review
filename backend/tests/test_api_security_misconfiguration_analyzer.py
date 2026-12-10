import pytest

from app.security_analyzer import scan_security_issues


def has_rule(code, language, rule_id):
    return any(
        finding["rule_id"] == rule_id
        for finding in scan_security_issues(code, language)
    )


def test_detects_django_debug_true():
    assert has_rule("DEBUG = True", "python", "SECURITY-API-001")


def test_detects_flask_app_debug_true():
    assert has_rule("app.debug = True", "python", "SECURITY-API-001")


def test_detects_flask_run_debug_true():
    assert has_rule("app.run(host='0.0.0.0', debug=True)", "python", "SECURITY-API-001")


def test_detects_express_development_environment():
    assert has_rule("app.set('env', 'development')", "javascript", "SECURITY-API-001")


def test_ignores_debug_false():
    assert not has_rule("DEBUG = False", "python", "SECURITY-API-001")


def test_ignores_debug_comment():
    assert not has_rule("# DEBUG = True", "python", "SECURITY-API-001")


def test_detects_python_traceback_in_return():
    assert has_rule("return {'error': traceback.format_exc()}", "python", "SECURITY-API-002")


def test_detects_python_traceback_in_json_response():
    assert has_rule("return jsonify({'trace': traceback.format_exc()})", "python", "SECURITY-API-002")


def test_detects_express_stack_trace_response():
    assert has_rule("res.status(500).json({ error: err.stack })", "javascript", "SECURITY-API-002")


def test_detects_typescript_stack_trace_response():
    assert has_rule("response.send(exception.stack)", "typescript", "SECURITY-API-002")


def test_ignores_server_side_stack_trace_logging():
    assert not has_rule("logger.error(err.stack)", "javascript", "SECURITY-API-002")


def test_ignores_stack_trace_comment():
    assert not has_rule("// res.send(err.stack)", "javascript", "SECURITY-API-002")


def test_detects_drf_allow_any_default_permission():
    code = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny']}"
    assert has_rule(code, "python", "SECURITY-API-003")


def test_ignores_authenticated_default_permission():
    code = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}"
    assert not has_rule(code, "python", "SECURITY-API-003")


def test_findings_include_severity_and_recommendation():
    findings = scan_security_issues("DEBUG = True", "python")
    finding = next(item for item in findings if item["rule_id"] == "SECURITY-API-001")
    assert finding["severity"] == "medium"
    assert finding["recommendation"]

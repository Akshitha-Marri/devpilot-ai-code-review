import pytest

from app.security_analyzer import scan_security_issues


def has_rule(code, language="javascript"):
    return any(
        finding["rule_id"] == "SECURITY-PROTO-001"
        for finding in scan_security_issues(code, language)
    )


def test_detects_dot_proto_assignment():
    assert has_rule("target.__proto__ = payload")


def test_detects_bracket_proto_assignment():
    assert has_rule("target['__proto__'] = payload")


def test_detects_double_quote_proto_assignment():
    assert has_rule('target["__proto__"] = payload')


def test_detects_constructor_prototype_assignment():
    assert has_rule("target.constructor.prototype.isAdmin = true")


def test_detects_bracket_constructor_prototype_assignment():
    assert has_rule("target['constructor']['prototype'].isAdmin = true")


def test_detects_object_assign_from_request_body():
    assert has_rule("Object.assign(target, req.body)")


def test_detects_object_assign_from_request_query():
    assert has_rule("Object.assign(target, req.query)")


def test_detects_object_assign_from_parsed_json():
    assert has_rule("Object.assign(target, JSON.parse(rawBody))")


def test_detects_merge_from_request_body():
    assert has_rule("merge(target, req.body)")


def test_detects_defaults_deep_from_request_body():
    assert has_rule("defaultsDeep(target, req.body)")


def test_detects_lodash_merge_from_request_body():
    assert has_rule("_.merge(target, req.body)")


def test_detects_typescript_prototype_assignment():
    assert has_rule("const target: any = {}; target.__proto__ = input", "typescript")


def test_ignores_safe_object_assign_from_constant():
    assert not has_rule("Object.assign(target, fixedConfig)")


def test_ignores_normal_property_assignment():
    assert not has_rule("target.isAdmin = true")


def test_ignores_prototype_comment():
    assert not has_rule("// target.__proto__ = payload")


def test_ignores_python_code():
    assert not has_rule("target.__proto__ = payload", "python")


def test_finding_has_high_severity_and_recommendation():
    findings = scan_security_issues("target.__proto__ = payload", "javascript")
    finding = next(item for item in findings if item["rule_id"] == "SECURITY-PROTO-001")
    assert finding["severity"] == "high"
    assert finding["recommendation"]


def test_finding_reports_correct_line_number():
    findings = scan_security_issues("const safe = true\ntarget.__proto__ = payload", "javascript")
    finding = next(item for item in findings if item["rule_id"] == "SECURITY-PROTO-001")
    assert finding["line"] == 2

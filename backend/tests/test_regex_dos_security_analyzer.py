import pytest

from app.security_analyzer import scan_security_issues


def has_redos(code, language="python"):
    return any(
        finding["rule_id"] == "SECURITY-REGEX-001"
        for finding in scan_security_issues(code, language)
    )


def get_redos_finding(code, language="python"):
    return next(
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-REGEX-001"
    )


def test_detects_nested_plus_quantifier_in_re_compile():
    assert has_redos('pattern = re.compile(r"(a+)+$")')


def test_detects_nested_star_quantifier_in_re_compile():
    assert has_redos('pattern = re.compile(r"(a*)*$")')


def test_detects_dot_star_nested_quantifier():
    assert has_redos('re.search(r"(.*)+END", value)')


def test_detects_nested_braced_quantifier():
    assert has_redos('re.compile(r"(a{1,5}){2,}")')


def test_detects_python_re_match_pattern():
    assert has_redos('re.match(r"^(\\w+)+$", value)')


def test_detects_python_re_sub_pattern():
    assert has_redos('re.sub(r"(x+)+", "", value)')


def test_detects_javascript_regex_literal():
    assert has_redos("const pattern = /^(a+)+$/;", "javascript")


def test_detects_typescript_regex_literal():
    assert has_redos("const pattern: RegExp = /(a*)*b/;", "typescript")


def test_detects_javascript_regexp_constructor():
    assert has_redos('const pattern = new RegExp("(a+)+$");', "javascript")


def test_detects_regexp_constructor_without_new():
    assert has_redos('const pattern = RegExp("(.*)+END");', "javascript")


def test_ignores_safe_simple_quantifier():
    assert not has_redos('re.compile(r"a+")')


def test_ignores_separate_non_nested_quantifiers():
    assert not has_redos('re.compile(r"a+b*c?")')


def test_ignores_normal_javascript_regex():
    assert not has_redos("const pattern = /^[a-z0-9]+$/i;", "javascript")


def test_ignores_comment():
    assert not has_redos('# re.compile(r"(a+)+$")')


def test_ignores_javascript_comment():
    assert not has_redos('// const pattern = /(a+)+$/;', "javascript")


def test_ignores_python_code_when_regex_is_javascript_only():
    assert not has_redos("const pattern = /(a+)+$/;", "python")


def test_finding_has_high_severity_and_recommendation():
    finding = get_redos_finding('re.compile(r"(a+)+$")')
    assert finding["severity"] == "high"
    assert finding["recommendation"]


def test_finding_reports_correct_line_number():
    code = 'value = "safe"\npattern = re.compile(r"(a+)+$")'
    finding = get_redos_finding(code)
    assert finding["line"] == 2


def test_rule_is_not_duplicated_on_same_line():
    findings = scan_security_issues('re.compile(r"(a+)+"); re.compile(r"(b*)*")', "python")
    matches = [finding for finding in findings if finding["rule_id"] == "SECURITY-REGEX-001"]
    assert len(matches) == 1

import pytest

from app.security_analyzer import scan_security_issues


def get_ssti_findings(code, language="python"):
    return [
        finding for finding in scan_security_issues(code, language)
        if finding["rule_id"].startswith("SECURITY-SSTI-")
    ]


def test_detects_python_render_template_string_with_request_input():
    findings = get_ssti_findings("render_template_string(request.args.get('page'))")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-001"


def test_detects_python_render_template_string_with_input_function():
    findings = get_ssti_findings("render_template_string(input())")
    assert len(findings) == 1


def test_detects_python_template_variable_from_request():
    code = "template_text = request.form.get('template')\nrender_template_string(template_text)"
    findings = get_ssti_findings(code)
    assert len(findings) == 1
    assert findings[0]["line"] == 2


def test_detects_python_template_constructor_with_untrusted_variable():
    code = "template_text = request.args\ntemplate = Template(template_text)"
    findings = get_ssti_findings(code)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-002"


def test_detects_jinja_from_string_with_untrusted_variable():
    code = "template_text = request.json\ntemplate = environment.from_string(template_text)"
    findings = get_ssti_findings(code)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-002"


def test_detects_javascript_ejs_render_with_request_input():
    findings = get_ssti_findings("ejs.render(req.query.template)", "javascript")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-001"


def test_detects_javascript_handlebars_compile_with_request_variable():
    code = "const templateText = req.body.template;\nHandlebars.compile(templateText);"
    findings = get_ssti_findings(code, "javascript")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-002"


def test_detects_typescript_nunjucks_render_string():
    findings = get_ssti_findings("nunjucks.renderString(req.query.template)", "typescript")
    assert len(findings) == 1


def test_detects_lodash_template_with_untrusted_variable():
    code = "const templateText = req.body.template;\nconst compiled = _.template(templateText);"
    findings = get_ssti_findings(code, "javascript")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-002"


def test_detects_ejs_compile_with_untrusted_variable():
    code = "const templateText = req.body.template;\nejs.compile(templateText);"
    findings = get_ssti_findings(code, "javascript")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SECURITY-SSTI-002"


def test_ignores_static_python_template():
    assert not get_ssti_findings("render_template_string('<h1>Hello</h1>')")


def test_ignores_static_jinja_template():
    assert not get_ssti_findings("Template('Hello {{ name }}')")


def test_ignores_safe_template_data_variable():
    code = "template_text = '<h1>Hello</h1>'\nrender_template_string(template_text)"
    assert not get_ssti_findings(code)


def test_ignores_untrusted_input_not_used_in_template_sink():
    code = "page = request.args.get('page')\nprint(page)"
    assert not get_ssti_findings(code)


def test_ignores_javascript_static_template():
    assert not get_ssti_findings("Handlebars.compile('<p>Hello</p>')", "javascript")


def test_ignores_comments():
    assert not get_ssti_findings("# render_template_string(request.args.get('x'))")
    assert not get_ssti_findings("// ejs.render(req.query.template)", "javascript")


def test_finding_has_high_severity_and_recommendation():
    finding = get_ssti_findings("render_template_string(request.args)")[0]
    assert finding["severity"] == "high"
    assert finding["recommendation"]


def test_finding_reports_correct_line_number():
    code = "value = 'safe'\nrender_template_string(request.args)"
    finding = get_ssti_findings(code)[0]
    assert finding["line"] == 2


def test_rule_is_not_duplicated_on_same_line():
    code = "render_template_string(request.args); render_template_string(request.form)"
    findings = get_ssti_findings(code)
    assert len(findings) == 1


def test_supports_language_aliases():
    assert get_ssti_findings("ejs.render(req.query.template)", "js")
    assert get_ssti_findings("render_template_string(request.args)", "py")

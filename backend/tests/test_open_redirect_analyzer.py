
from app.security_analyzer import scan_security_issues


def test_detects_python_flask_open_redirect():
    code = """
from flask import request, redirect

next_url = request.args.get("next")
return redirect(next_url)
"""
    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-REDIRECT-001"
        for finding in findings
    )


def test_detects_javascript_express_open_redirect():
    code = """
app.get("/login", (req, res) => {
    const nextUrl = req.query.next;
    res.redirect(nextUrl);
});
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-REDIRECT-001"
        for finding in findings
    )


def test_detects_redirect_using_user_controlled_url():
    code = """
const target = req.body.redirect;
response.redirect(target);
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-REDIRECT-001"
        for finding in findings
    )


def test_does_not_flag_fixed_local_redirect():
    code = """
return redirect("/dashboard")
"""
    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-REDIRECT-001"
        for finding in findings
    )


def test_does_not_flag_fixed_external_redirect():
    code = """
res.redirect("https://example.com/dashboard");
"""
    findings = scan_security_issues(code, "javascript")

    assert not any(
        finding["rule_id"] == "SECURITY-REDIRECT-001"
        for finding in findings
    )

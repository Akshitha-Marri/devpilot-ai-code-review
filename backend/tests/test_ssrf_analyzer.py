
from app.security_analyzer import scan_security_issues


def test_detects_requests_get_with_user_controlled_url():
    code = """
user_url = input("Enter URL: ")
response = requests.get(user_url)
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SSRF-001"
        for finding in findings
    )


def test_detects_requests_post_with_user_controlled_url():
    code = """
user_url = request.args.get("url")
response = requests.post(user_url)
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SSRF-001"
        for finding in findings
    )


def test_detects_javascript_fetch_with_user_controlled_url():
    code = """
const userUrl = req.query.url;
fetch(userUrl);
"""

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-SSRF-001"
        for finding in findings
    )


def test_detects_axios_with_user_controlled_url():
    code = """
const targetUrl = req.body.url;
axios.get(targetUrl);
"""

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-SSRF-001"
        for finding in findings
    )


def test_does_not_flag_fixed_external_url():
    code = """
response = requests.get("https://api.example.com/users")
"""

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-SSRF-001"
        for finding in findings
    )

import pytest

from app.security_analyzer import scan_security_issues


def get_tls_findings(code: str, language: str = "python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-TLS-001"
    ]


def test_python_requests_get_with_verify_false_is_detected():
    code = 'requests.get("https://example.com", verify=False)'

    findings = get_tls_findings(code)

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"


def test_python_requests_post_with_verify_false_is_detected():
    code = 'requests.post(url, data=payload, verify=False)'

    findings = get_tls_findings(code)

    assert len(findings) == 1


def test_python_httpx_with_verify_false_is_detected():
    code = 'httpx.get(url, verify=False)'

    findings = get_tls_findings(code)

    assert len(findings) == 1


def test_multiline_python_request_with_verify_false_is_detected():
    code = (
        'requests.get(\n'
        '    url,\n'
        '    timeout=10,\n'
        '    verify=False\n'
        ')'
    )

    findings = get_tls_findings(code)

    assert len(findings) == 1
    assert findings[0]["line"] == 1


def test_python_unverified_ssl_context_is_detected():
    code = 'context = ssl._create_unverified_context()'

    findings = get_tls_findings(code)

    assert len(findings) == 1


def test_python_urllib3_cert_none_is_detected():
    code = 'manager = urllib3.PoolManager(cert_reqs="CERT_NONE")'

    findings = get_tls_findings(code)

    assert len(findings) == 1


def test_javascript_reject_unauthorized_false_is_detected():
    code = 'const agent = new https.Agent({ rejectUnauthorized: false });'

    findings = get_tls_findings(code, "javascript")

    assert len(findings) == 1


def test_typescript_reject_unauthorized_false_is_detected():
    code = 'const options = { rejectUnauthorized: false };'

    findings = get_tls_findings(code, "typescript")

    assert len(findings) == 1


def test_enabled_python_certificate_verification_is_safe():
    code = 'requests.get("https://example.com", verify=True)'

    assert get_tls_findings(code) == []


def test_enabled_javascript_certificate_verification_is_safe():
    code = 'const agent = new https.Agent({ rejectUnauthorized: true });'

    assert get_tls_findings(code, "javascript") == []


def test_default_certificate_verification_is_not_flagged():
    code = 'requests.get("https://example.com")'

    assert get_tls_findings(code) == []


def test_tls_pattern_in_comment_is_ignored():
    code = '# requests.get(url, verify=False)\nrequests.get(url, verify=True)'

    assert get_tls_findings(code) == []


def test_tls_finding_contains_rule_metadata():
    code = 'client = httpx.get(url, verify=False)'

    finding = get_tls_findings(code)[0]

    assert finding["rule_id"] == "SECURITY-TLS-001"
    assert finding["category"] == "TLS Certificate Verification Disabled"
    assert finding["line"] == 1
    assert finding["recommendation"]

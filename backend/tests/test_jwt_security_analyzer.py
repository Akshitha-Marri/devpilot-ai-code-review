import pytest

from app.security_analyzer import scan_security_issues


def get_jwt_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == "SECURITY-JWT-001"
    ]


@pytest.mark.parametrize(
    "code",
    [
        'payload = jwt.decode(token, options={"verify_signature": False})',
        "payload = jwt.decode(token, options={'verify_signature': False})",
        'payload = jwt.decode(token, key, algorithms=["none"])',
        "payload = jwt.decode(token, key, algorithms=['none'])",
        '''payload = jwt.decode(\n    token,\n    options={"verify_signature": False}\n)''',
    ],
)
def test_detects_insecure_python_jwt_decode(code):
    findings = get_jwt_findings(code, "python")
    assert findings
    assert findings[0]["severity"] == "high"


def test_does_not_flag_secure_python_jwt_decode():
    code = 'payload = jwt.decode(token, key, algorithms=["HS256"])'
    assert get_jwt_findings(code, "python") == []


def test_does_not_flag_unrelated_python_algorithm_setting():
    code = 'algorithms = ["none"]'
    assert get_jwt_findings(code, "python") == []


@pytest.mark.parametrize(
    "code",
    [
        'const payload = jwt.verify(token, secret, { algorithms: ["none"] });',
        "const payload = jwt.verify(token, secret, { algorithms: ['none'] });",
        'const token = jwt.sign(payload, secret, { algorithm: "none" });',
    ],
)
def test_detects_insecure_javascript_jwt_algorithm(code):
    findings = get_jwt_findings(code, "javascript")
    assert findings
    assert findings[0]["severity"] == "high"


def test_does_not_flag_secure_javascript_jwt_verification():
    code = 'const payload = jwt.verify(token, secret, { algorithms: ["HS256"] });'
    assert get_jwt_findings(code, "javascript") == []


def test_detects_insecure_typescript_jwt_algorithm():
    code = 'const payload: object = jwt.verify(token, secret, { algorithms: ["none"] });'
    assert get_jwt_findings(code, "typescript")


def test_ignores_jwt_warning_in_comment():
    code = '# jwt.decode(token, options={"verify_signature": False})\npayload = jwt.decode(token, key, algorithms=["HS256"])'
    assert get_jwt_findings(code, "python") == []


def test_jwt_finding_contains_expected_metadata():
    code = 'payload = jwt.decode(token, options={"verify_signature": False})'
    finding = get_jwt_findings(code, "python")[0]
    assert finding["rule_id"] == "SECURITY-JWT-001"
    assert finding["category"] == "Insecure JWT Configuration"
    assert finding["line"] == 1
    assert "signature verification" in finding["message"].lower()
    assert "algorithms" in finding["recommendation"].lower()

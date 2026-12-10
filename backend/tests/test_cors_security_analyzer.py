
from app.security_analyzer import scan_security_issues


def test_detects_python_cors_wildcard_origin():
    code = """
from flask_cors import CORS

CORS(app, resources={r"/*": {"origins": "*"}})
"""
    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-CORS-001"
        for finding in findings
    )


def test_detects_javascript_cors_wildcard_origin():
    code = """
app.use(cors({
    origin: "*"
}));
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-CORS-001"
        for finding in findings
    )


def test_detects_cors_reflecting_request_origin():
    code = """
app.use(cors({
    origin: (origin, callback) => callback(null, origin),
    credentials: true
}));
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-CORS-001"
        for finding in findings
    )


def test_detects_allow_all_origin_with_credentials_header():
    code = """
response.setHeader("Access-Control-Allow-Origin", "*");
response.setHeader("Access-Control-Allow-Credentials", "true");
"""
    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-CORS-001"
        for finding in findings
    )


def test_does_not_flag_specific_cors_origin():
    code = """
app.use(cors({
    origin: "https://myapp.example.com",
    credentials: true
}));
"""
    findings = scan_security_issues(code, "javascript")

    assert not any(
        finding["rule_id"] == "SECURITY-CORS-001"
        for finding in findings
    )

import pytest

from app.security_analyzer import scan_security_issues


@pytest.mark.parametrize("language,code", [
    ("python", 'AWS_ACCESS_KEY = "AKIA1234567890ABCDEF"'),
    ("javascript", 'const token = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";'),
    ("typescript", 'const slackToken = "xoxb-1234567890-abcdefghij";'),
])
def test_detects_recognizable_service_tokens(language, code):
    findings = scan_security_issues(code, language)
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-001" for item in findings)


def test_detects_rsa_private_key_header():
    findings = scan_security_issues('key = "-----BEGIN RSA PRIVATE KEY-----"', "python")
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-002" for item in findings)


def test_detects_generic_private_key_header():
    findings = scan_security_issues('const key = "-----BEGIN PRIVATE KEY-----";', "javascript")
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-002" for item in findings)


@pytest.mark.parametrize("language,code", [
    ("python", 'DATABASE_URL = "postgresql://admin:secret@db.example.com/app"'),
    ("javascript", 'const uri = "mongodb://root:password@db.example.com:27017/app";'),
    ("typescript", 'const cache = "redis://user:secret@cache.example.com";'),
])
def test_detects_database_uri_with_credentials(language, code):
    findings = scan_security_issues(code, language)
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-003" for item in findings)


def test_detects_sensitive_ssn_logging():
    findings = scan_security_issues("logger.info(user.ssn)", "python")
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-004" for item in findings)


def test_detects_credit_card_logging():
    findings = scan_security_issues("console.log(payment.card_number)", "javascript")
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-004" for item in findings)


def test_detects_date_of_birth_logging():
    findings = scan_security_issues("print(customer.date_of_birth)", "python")
    assert any(item["rule_id"] == "SECURITY-EXPOSURE-004" for item in findings)


def test_ignores_comment_with_service_token():
    findings = scan_security_issues('# token = "AKIA1234567890ABCDEF"', "python")
    assert not any(item["rule_id"] == "SECURITY-EXPOSURE-001" for item in findings)


def test_ignores_comment_with_private_key_header():
    findings = scan_security_issues('// -----BEGIN PRIVATE KEY-----', "javascript")
    assert not any(item["rule_id"] == "SECURITY-EXPOSURE-002" for item in findings)


def test_does_not_flag_database_uri_without_password():
    findings = scan_security_issues('DATABASE_URL = "postgresql://db.example.com/app"', "python")
    assert not any(item["rule_id"] == "SECURITY-EXPOSURE-003" for item in findings)


def test_does_not_flag_normal_log_statement():
    findings = scan_security_issues("logger.info('Request completed successfully')", "python")
    assert not any(item["rule_id"] == "SECURITY-EXPOSURE-004" for item in findings)


def test_exposure_findings_include_recommendations_and_severity():
    findings = scan_security_issues('DATABASE_URL = "postgres://admin:secret@db/app"', "python")
    finding = next(item for item in findings if item["rule_id"] == "SECURITY-EXPOSURE-003")
    assert finding["recommendation"]
    assert finding["severity"] == "critical"

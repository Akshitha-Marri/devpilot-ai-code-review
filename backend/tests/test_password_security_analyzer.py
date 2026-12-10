import pytest

from app.security_analyzer import scan_security_issues


def get_password_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"].startswith("SECURITY-PASSWORD-")
    ]


def test_detects_plaintext_password_hash_assignment():
    findings = get_password_findings("password_hash = password")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-001" for item in findings)


def test_detects_plaintext_model_password_assignment():
    findings = get_password_findings("user.password = password")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-001" for item in findings)


def test_detects_plaintext_dictionary_password_assignment():
    findings = get_password_findings('user["password"] = password')
    assert any(item["rule_id"] == "SECURITY-PASSWORD-001" for item in findings)


def test_detects_plaintext_password_assignment_in_javascript():
    findings = get_password_findings("user.password = req.body.password", "javascript")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-001" for item in findings)


def test_detects_plaintext_password_in_document_insert():
    code = 'collection.insert_one({"password": password})'
    findings = get_password_findings(code)
    assert any(item["rule_id"] == "SECURITY-PASSWORD-001" for item in findings)


def test_detects_sha256_password_hashing():
    findings = get_password_findings("password_hash = hashlib.sha256(password.encode()).hexdigest()")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-002" for item in findings)


def test_detects_sha512_password_hashing():
    findings = get_password_findings("password_hash = hashlib.sha512(password).hexdigest()")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-002" for item in findings)


def test_detects_md5_password_hashing():
    findings = get_password_findings("password_hash = hashlib.md5(password).hexdigest()")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-002" for item in findings)


def test_detects_sha1_password_hashing():
    findings = get_password_findings("password_hash = hashlib.sha1(password).hexdigest()")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-002" for item in findings)


def test_detects_javascript_crypto_password_hashing():
    code = "const hash = crypto.createHash('sha256').update(password).digest('hex');"
    findings = get_password_findings(code, "javascript")
    assert any(item["rule_id"] == "SECURITY-PASSWORD-002" for item in findings)


def test_does_not_flag_bcrypt_password_hashing():
    code = "password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())"
    assert get_password_findings(code) == []


def test_does_not_flag_argon2_password_hashing():
    code = "password_hash = argon2_hasher.hash(password)"
    assert get_password_findings(code) == []


def test_does_not_flag_sha256_for_non_password_data():
    code = "checksum = hashlib.sha256(file_contents).hexdigest()"
    assert get_password_findings(code) == []


def test_ignores_password_security_examples_in_comments():
    code = "# password_hash = hashlib.sha256(password).hexdigest()"
    assert get_password_findings(code) == []

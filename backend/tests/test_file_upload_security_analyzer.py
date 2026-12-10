import pytest

from app.security_analyzer import scan_security_issues


@pytest.mark.parametrize("language,code", [
    ("python", "uploaded_file.save(uploaded_file.filename)"),
    ("python", "open(file.filename, 'wb')"),
])
def test_python_detects_original_filename_usage(language, code):
    findings = scan_security_issues(code, language)
    assert any(item["rule_id"] == "SECURITY-UPLOAD-001" for item in findings)


def test_python_does_not_flag_secure_filename_usage():
    code = "uploaded_file.save(secure_filename(uploaded_file.filename))"
    findings = scan_security_issues(code, "python")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-001" for item in findings)


def test_python_detects_disabled_upload_size_limit():
    findings = scan_security_issues("MAX_CONTENT_LENGTH = None", "python")
    assert any(item["rule_id"] == "SECURITY-UPLOAD-003" for item in findings)


def test_python_ignores_comment_with_unsafe_filename():
    code = "# uploaded_file.save(uploaded_file.filename)"
    findings = scan_security_issues(code, "python")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-001" for item in findings)


def test_python_does_not_flag_normal_upload_size_limit():
    findings = scan_security_issues("MAX_CONTENT_LENGTH = 16 * 1024 * 1024", "python")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-003" for item in findings)


def test_javascript_detects_multer_accept_all_filter():
    code = """const multer = require('multer');
const upload = multer({ fileFilter: (req, file, cb) => {
    cb(null, true);
} });"""
    findings = scan_security_issues(code, "javascript")
    assert any(item["rule_id"] == "SECURITY-UPLOAD-002" for item in findings)


def test_typescript_detects_multer_accept_all_filter():
    code = """import multer from 'multer';
const upload = multer({ fileFilter: (req, file, cb) => cb(null, true) });"""
    findings = scan_security_issues(code, "typescript")
    assert any(item["rule_id"] == "SECURITY-UPLOAD-002" for item in findings)


def test_javascript_detects_unlimited_multer_file_size():
    code = """const multer = require('multer');
const upload = multer({ limits: { fileSize: Infinity } });"""
    findings = scan_security_issues(code, "javascript")
    assert any(item["rule_id"] == "SECURITY-UPLOAD-003" for item in findings)


def test_javascript_detects_raw_original_filename_storage():
    code = """const multer = require('multer');
const storage = multer.diskStorage({ filename: (req, file, cb) => {
    cb(null, file.originalname);
} });"""
    findings = scan_security_issues(code, "javascript")
    assert any(item["rule_id"] == "SECURITY-UPLOAD-001" for item in findings)


def test_javascript_ignores_comment_with_accept_all_filter():
    code = """const multer = require('multer');
// cb(null, true)
const upload = multer({});"""
    findings = scan_security_issues(code, "javascript")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-002" for item in findings)


def test_javascript_does_not_flag_accept_all_without_multer_context():
    findings = scan_security_issues("callback(null, true)", "javascript")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-002" for item in findings)


def test_javascript_does_not_flag_finite_file_size_limit():
    code = "const multer = require('multer');\nconst upload = multer({ limits: { fileSize: 5242880 } });"
    findings = scan_security_issues(code, "javascript")
    assert not any(item["rule_id"] == "SECURITY-UPLOAD-003" for item in findings)


def test_upload_findings_include_recommendations():
    findings = scan_security_issues("uploaded_file.save(uploaded_file.filename)", "python")
    finding = next(item for item in findings if item["rule_id"] == "SECURITY-UPLOAD-001")
    assert finding["recommendation"]
    assert finding["severity"] == "high"


def test_upload_findings_are_not_duplicated():
    code = "const multer = require('multer');\ncb(null, true)"
    findings = scan_security_issues(code, "javascript")
    matches = [item for item in findings if item["rule_id"] == "SECURITY-UPLOAD-002"]
    assert len(matches) == 1

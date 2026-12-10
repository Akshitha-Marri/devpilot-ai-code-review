
import pytest

from app.security_analyzer import scan_security_issues


def test_detects_hardcoded_api_key():
    code = 'api_key = "abc123secret"'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )


def test_ignores_api_key_placeholder():
    code = 'api_key = "your_api_key_here"'

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )


def test_detects_eval_usage():
    code = "result = eval(user_input)"

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-EVAL-001"
        for finding in findings
    )


def test_detects_dynamic_sql_query():
    code = """
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SQL-001"
        for finding in findings
    )


def test_does_not_flag_parameterized_sql():
    code = """
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-SQL-001"
        for finding in findings
    )


def test_detects_inner_html_assignment():
    code = "element.innerHTML = user_input"

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-XSS-001"
        for finding in findings
    )


def test_detects_document_write():
    code = "document.write(user_input)"

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-XSS-003"
        for finding in findings
    )


def test_detects_external_http_url():
    code = 'url = "http://example.com/api"'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-HTTP-001"
        for finding in findings
    )


def test_ignores_localhost_http_url():
    code = 'url = "http://localhost:8000/api"'

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-HTTP-001"
        for finding in findings
    )


def test_detects_sensitive_logging():
    code = 'print("password:", password)'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_python_logging_of_sensitive_variable():
    code = '''
import logging

password = "my_secret_password"
logging.info("User password: %s", password)
'''

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_logger_logging_of_sensitive_variable():
    code = '''
import logging

logger = logging.getLogger(__name__)
api_token = "secret_token"
logger.warning("Authentication token: %s", api_token)
'''

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_javascript_logging_of_password():
    code = '''
const password = "my_secret_password";
console.log("User password:", password);
'''

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_javascript_logging_of_api_token():
    code = '''
const api_token = "secret_token";
console.info("API token:", api_token);
'''

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_typescript_logging_of_password():
    code = '''
const password: string = "my_secret_password";
console.log("User password:", password);
'''

    findings = scan_security_issues(code, "typescript")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_detects_typescript_logging_of_api_token():
    code = '''
const api_token: string = "secret_token";
console.info("API token:", api_token);
'''

    findings = scan_security_issues(code, "typescript")

    assert any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_does_not_flag_safe_python_logging():
    code = '''
import logging

logging.info("Application started successfully")
logging.warning("Retrying database connection")
'''

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_does_not_flag_safe_javascript_logging():
    code = '''
console.log("Application started");
console.info("User successfully logged in");
'''

    findings = scan_security_issues(code, "javascript")

    assert not any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_does_not_flag_safe_typescript_logging():
    code = '''
const message: string = "Application started";
console.log(message);
'''

    findings = scan_security_issues(code, "typescript")

    assert not any(
        finding["rule_id"] == "SECURITY-LOG-001"
        for finding in findings
    )


def test_supports_typescript_alias():
    code = "element.innerHTML = userInput"

    findings = scan_security_issues(code, "ts")

    assert any(
        finding["rule_id"] == "SECURITY-XSS-001"
        for finding in findings
    )


def test_rejects_unsupported_language():
    with pytest.raises(ValueError):
        scan_security_issues("print('hello')", "ruby")


def test_rejects_empty_code():
    with pytest.raises(ValueError):
        scan_security_issues("", "python")


def test_finding_contains_line_and_severity():
    code = "result = eval(user_input)"

    findings = scan_security_issues(code, "python")

    eval_finding = next(
        finding for finding in findings
        if finding["rule_id"] == "SECURITY-EVAL-001"
    )

    assert eval_finding["line"] == 1
    assert eval_finding["severity"] == "high"


# ==========================================
# SECURITY TESTS
# ==========================================


def test_detects_possible_path_traversal():
    code = 'file = open(user_path, "r")'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-PATH-001"
        for finding in findings
    )


def test_detects_command_injection_with_shell_true():
    code = """
subprocess.run(command, shell=True)
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


def test_detects_javascript_command_execution():
    code = """
child_process.exec(command)
"""

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


def test_detects_weak_md5_hashing():
    code = """
hashlib.md5(data).hexdigest()
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-CRYPTO-001"
        for finding in findings
    )


def test_detects_weak_sha1_hashing():
    code = """
hashlib.sha1(data).hexdigest()
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-CRYPTO-001"
        for finding in findings
    )


def test_detects_insecure_pickle_deserialization():
    code = """
pickle.loads(untrusted_data)
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-DESERIAL-001"
        for finding in findings
    )


def test_detects_unsafe_yaml_load():
    code = """
yaml.load(untrusted_data)
"""

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-DESERIAL-002"
        for finding in findings
    )


def test_does_not_flag_yaml_safe_load():
    code = """
yaml.safe_load(untrusted_data)
"""

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-DESERIAL-002"
        for finding in findings
    )


# ==========================================
# COMMAND INJECTION REGRESSION TESTS
# ==========================================


def test_does_not_flag_fixed_command_with_shell_true():
    code = 'subprocess.run("git status", shell=True)'

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


def test_detects_dynamic_f_string_command_with_shell_true():
    code = 'subprocess.run(f"git {user_command}", shell=True)'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


def test_detects_javascript_command_with_string_concatenation():
    code = 'child_process.exec("git " + user_input)'

    findings = scan_security_issues(code, "javascript")

    assert any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


def test_does_not_flag_safe_subprocess_argument_list():
    code = 'subprocess.run(["git", "status"], shell=False)'

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-CMD-001"
        for finding in findings
    )


# ==========================================
# HARDCODED SECRET REGRESSION TESTS
# ==========================================


def test_detects_hardcoded_database_password():
    code = 'DATABASE_PASSWORD = "ProdDB_Pass_987654"'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )


def test_detects_hardcoded_jwt_secret():
    code = 'JWT_SECRET = "jwt_signing_secret_987654"'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )


def test_detects_hardcoded_api_token():
    code = 'API_TOKEN = "tok_live_987654321abcdef"'

    findings = scan_security_issues(code, "python")

    assert any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )


def test_ignores_generic_secret_placeholder():
    code = 'JWT_SECRET = "replace_me_with_your_secret"'

    findings = scan_security_issues(code, "python")

    assert not any(
        finding["rule_id"] == "SECURITY-SECRET-001"
        for finding in findings
    )

import pytest

from app.security_analyzer import scan_security_issues


RULE_ID = "SECURITY-RATELIMIT-001"


def rate_limit_findings(code, language="python"):
    return [
        finding
        for finding in scan_security_issues(code, language)
        if finding["rule_id"] == RULE_ID
    ]


@pytest.mark.parametrize(
    "code",
    [
        "RATELIMIT_ENABLED = False",
        "app.config[\"RATELIMIT_ENABLED\"] = False",
        "@limiter.exempt\ndef login():\n    pass",
        "class UserViewSet:\n    throttle_classes = []",
    ],
)
def test_python_explicit_rate_limit_opt_out_is_detected(code):
    assert len(rate_limit_findings(code)) == 1


def test_python_exempt_decorator_reports_decorator_line():
    code = "from flask_limiter import Limiter\n@limiter.exempt\ndef login():\n    pass"
    finding = rate_limit_findings(code)[0]
    assert finding["line"] == 2


def test_python_detection_has_expected_severity_and_category():
    finding = rate_limit_findings("RATELIMIT_ENABLED = False")[0]
    assert finding["severity"] == "medium"
    assert finding["category"] == "Rate Limiting Disabled or Bypassed"


def test_python_safe_rate_limit_configuration_is_not_flagged():
    code = "RATELIMIT_ENABLED = True\nRATELIMIT_DEFAULT = \"200 per day\""
    assert rate_limit_findings(code) == []


def test_python_comment_is_not_flagged():
    assert rate_limit_findings("# RATELIMIT_ENABLED = False") == []


def test_python_unrelated_empty_list_is_not_flagged():
    assert rate_limit_findings("allowed_hosts = []") == []


def test_javascript_express_rate_limit_infinity_is_detected():
    code = "const rateLimit = require('express-rate-limit');\nconst limiter = rateLimit({\n  limit: Infinity\n});"
    assert len(rate_limit_findings(code, "javascript")) == 1


def test_typescript_express_rate_limit_max_infinity_is_detected():
    code = "import rateLimit from 'express-rate-limit';\nconst limiter = rateLimit({\n  max: Infinity\n});"
    assert len(rate_limit_findings(code, "typescript")) == 1


def test_javascript_always_true_skip_callback_is_detected():
    code = "const rateLimit = require('express-rate-limit');\nconst limiter = rateLimit({\n  skip: (req, res) => true\n});"
    assert len(rate_limit_findings(code, "javascript")) == 1


def test_javascript_safe_finite_limit_is_not_flagged():
    code = "const rateLimit = require('express-rate-limit');\nconst limiter = rateLimit({\n  windowMs: 60000,\n  limit: 100\n});"
    assert rate_limit_findings(code, "javascript") == []


def test_javascript_unrelated_infinity_is_not_flagged():
    code = "const timeout = Infinity;"
    assert rate_limit_findings(code, "javascript") == []


def test_javascript_comment_is_not_flagged():
    code = "// const limiter = rateLimit({ limit: Infinity });"
    assert rate_limit_findings(code, "javascript") == []


def test_duplicate_patterns_on_same_line_create_one_finding():
    code = "RATELIMIT_ENABLED = False  # RATELIMIT_ENABLED = False"
    assert len(rate_limit_findings(code)) == 1

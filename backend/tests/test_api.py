
import pytest

from fastapi.testclient import TestClient

from app import main as main_module
from app.main import app


client = TestClient(app)


# --------------------------------------------------
# SUCCESSFUL API TESTS
# --------------------------------------------------

def test_review_endpoint_exists():
    response = client.post(
        "/api/review",
        json={
            "code": "print('Hello World')",
            "language": "python"
        }
    )

    assert response.status_code == 200


def test_fix_endpoint_exists():
    response = client.post(
        "/api/fix",
        json={
            "code": "print('Hello World')",
            "language": "python"
        }
    )

    assert response.status_code == 200


def test_explain_endpoint_exists():
    response = client.post(
        "/api/explain",
        json={
            "code": "print('Hello World')",
            "language": "python"
        }
    )

    assert response.status_code == 200


# --------------------------------------------------
# EMPTY CODE VALIDATION TESTS
# --------------------------------------------------

def test_review_rejects_empty_code():
    response = client.post(
        "/api/review",
        json={
            "code": "",
            "language": "python"
        }
    )

    assert response.status_code == 422


def test_fix_rejects_empty_code():
    response = client.post(
        "/api/fix",
        json={
            "code": "",
            "language": "python"
        }
    )

    assert response.status_code == 422


def test_explain_rejects_empty_code():
    response = client.post(
        "/api/explain",
        json={
            "code": "",
            "language": "python"
        }
    )

    assert response.status_code == 422


# --------------------------------------------------
# MISSING FIELD VALIDATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize(
    "endpoint",
    ["/api/review", "/api/fix", "/api/explain"]
)
def test_api_rejects_missing_code(endpoint):
    response = client.post(
        endpoint,
        json={"language": "python"}
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "endpoint",
    ["/api/review", "/api/fix", "/api/explain"]
)
def test_api_rejects_missing_language(endpoint):
    response = client.post(
        endpoint,
        json={"code": "print('Hello')"}
    )

    assert response.status_code == 422


# --------------------------------------------------
# INVALID DATA TYPE TESTS
# --------------------------------------------------

@pytest.mark.parametrize(
    "endpoint",
    ["/api/review", "/api/fix", "/api/explain"]
)
def test_api_rejects_invalid_code_type(endpoint):
    response = client.post(
        endpoint,
        json={
            "code": 123,
            "language": "python"
        }
    )

    assert response.status_code == 422


# --------------------------------------------------
# INVALID REQUEST FORMAT TEST
# --------------------------------------------------

@pytest.mark.parametrize(
    "endpoint",
    ["/api/review", "/api/fix", "/api/explain"]
)
def test_api_rejects_invalid_json(endpoint):
    response = client.post(
        endpoint,
        content="{invalid json",
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 422


# --------------------------------------------------
# UNSUPPORTED LANGUAGE VALIDATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize(
    "endpoint",
    ["/api/review", "/api/fix", "/api/explain"]
)
def test_api_rejects_unsupported_language(endpoint):

    response = client.post(
        endpoint,
        json={
            "code": "print('Hello World')",
            "language": "ruby"
        }
    )

    assert response.status_code == 400


# --------------------------------------------------
# AI SERVICE FAILURE TESTS
# --------------------------------------------------

def test_review_handles_ai_failure(monkeypatch):

    def mock_ai_failure(code, language):
        raise RuntimeError("AI service unavailable")

    monkeypatch.setattr(
        main_module,
        "review_code_with_ai",
        mock_ai_failure
    )

    response = client.post(
        "/api/review",
        json={
            "code": "print('Hello')",
            "language": "python"
        }
    )

    assert response.status_code == 502


def test_fix_handles_ai_failure(monkeypatch):

    def mock_ai_failure(code, language):
        raise RuntimeError("AI service unavailable")

    monkeypatch.setattr(
        main_module,
        "generate_fixed_code",
        mock_ai_failure
    )

    response = client.post(
        "/api/fix",
        json={
            "code": "print('Hello')",
            "language": "python"
        }
    )

    assert response.status_code == 502


def test_explain_handles_ai_failure(monkeypatch):

    def mock_ai_failure(code, language):
        raise RuntimeError("AI service unavailable")

    monkeypatch.setattr(
        main_module,
        "explain_code_with_ai",
        mock_ai_failure
    )

    response = client.post(
        "/api/explain",
        json={
            "code": "print('Hello')",
            "language": "python"
        }
    )

    assert response.status_code == 502


# --------------------------------------------------
# VALUE ERROR HANDLING TESTS
# --------------------------------------------------

def test_fix_handles_value_error(monkeypatch):

    def mock_value_error(code, language):
        raise ValueError("Invalid code")

    monkeypatch.setattr(
        main_module,
        "generate_fixed_code",
        mock_value_error
    )

    response = client.post(
        "/api/fix",
        json={
            "code": "print('Hello')",
            "language": "python"
        }
    )

    assert response.status_code == 400


def test_explain_handles_value_error(monkeypatch):

    def mock_value_error(code, language):
        raise ValueError("Invalid code")

    monkeypatch.setattr(
        main_module,
        "explain_code_with_ai",
        mock_value_error
    )

    response = client.post(
        "/api/explain",
        json={
            "code": "print('Hello')",
            "language": "python"
        }
    )

    assert response.status_code == 400

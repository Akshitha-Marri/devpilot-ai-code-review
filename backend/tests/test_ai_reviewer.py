
import pytest

from app.ai_reviewer import (
    detect_python_digit_validation,
    detect_python_numeric_handling,
    detect_javascript_fetch_handling,
    detect_javascript_fetch_parameter_validation,
    detect_javascript_numeric_validation,
    normalize_language,
    validate_code,
)


def test_normalize_javascript_language():
    assert normalize_language("JS") == "javascript"


def test_normalize_python_language():
    assert normalize_language("PY") == "python"


def test_empty_code_is_rejected():
    with pytest.raises(ValueError):
        validate_code("", "python")


def test_missing_language_is_rejected():
    with pytest.raises(ValueError):
        validate_code("print('Hello')", "")


def test_python_digit_validation_detected():
    code = """
age = input("Enter age: ")
if age.isdigit():
    age = int(age)
"""

    result = detect_python_digit_validation(code)

    assert result["detected"] is True
    assert result["variable"] == "age"
    assert result["converted_to_int"] is True


def test_python_numeric_input_without_exception_handler():
    code = """
num = float(input("Enter number: "))
"""

    result = detect_python_numeric_handling(code)

    assert result["has_numeric_input"] is True
    assert result["catches_value_error"] is False


def test_javascript_fetch_response_ok_detected():
    code = """
async function getUser(userId) {
    const response = await fetch(`/users/${userId}`);

    if (!response.ok) {
        throw new Error("Request failed");
    }

    return await response.json();
}
"""

    result = detect_javascript_fetch_handling(code)

    assert result["fetch_present"] is True
    assert result["response_ok_check"] is True


def test_javascript_missing_response_ok_detected():
    code = """
async function getUser(userId) {
    const response = await fetch(`/users/${userId}`);
    return await response.json();
}
"""

    result = detect_javascript_fetch_handling(code)

    assert result["fetch_present"] is True
    assert result["response_ok_check"] is False


def test_javascript_unvalidated_fetch_parameter_detected():
    code = """
async function getUser(userId) {
    const response = await fetch(`/users/${userId}`);
    return await response.json();
}
"""

    result = detect_javascript_fetch_parameter_validation(code)

    assert "userId" in result["unvalidated_parameters"]


def test_javascript_validated_fetch_parameter_detected():
    code = """
async function getUser(userId) {
    if (!Number.isInteger(userId) || userId <= 0) {
        throw new TypeError("Invalid user ID");
    }

    const response = await fetch(`/users/${userId}`);
    return await response.json();
}
"""

    result = detect_javascript_fetch_parameter_validation(code)

    assert "userId" in result["validated_parameters"]
    assert "userId" not in result["unvalidated_parameters"]


def test_javascript_integer_validation_detected():
    code = """
function calculateTotal(quantity) {
    if (!Number.isInteger(quantity)) {
        throw new TypeError("Invalid quantity");
    }
    return quantity;
}
"""

    result = detect_javascript_numeric_validation(code)

    assert result["integer_guard"] is True


def test_javascript_promise_catch_detected():
    code = """
getUser(1).catch(error => console.error(error));
"""

    result = detect_javascript_numeric_validation(code)

    assert result["promise_catch_handler"] is True

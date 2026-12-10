
import subprocess
import sys
import json
import os


def get_python_severity(issue_type):
    """Convert Pylint issue types into consistent severity levels."""

    severity_mapping = {
        "fatal": "Error",
        "error": "Error",
        "warning": "Warning",
        "convention": "Convention",
        "refactor": "Info",
    }

    return severity_mapping.get(issue_type.lower(), "Info")


def analyze_python_code(code: str):
    """Analyze Python code using Pylint."""

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pylint",
                "--from-stdin",
                "submitted_code.py",
                "--output-format",
                "json",
            ],
            input=code,
            capture_output=True,
            text=True,
            timeout=15,
        )

        issues = json.loads(result.stdout or "[]")

        suggestions = []

        for issue in issues:
            suggestions.append({
                "type": get_python_severity(
                    issue.get("type", "info")
                ),
                "message": issue.get("message", ""),
                "line": issue.get("line", 0),
                "symbol": issue.get("symbol", ""),
            })

        return suggestions

    except subprocess.TimeoutExpired:
        return [{
            "type": "Error",
            "message": "Python code analysis timed out.",
            "line": 0,
            "symbol": "timeout",
        }]

    except Exception as error:
        return [{
            "type": "Error",
            "message": str(error),
            "line": 0,
            "symbol": "analysis_error",
        }]


def analyze_javascript_code(code: str):
    """Analyze JavaScript code using ESLint."""

    try:
        result = subprocess.run(
            [
                "npx",
                "--no-install",
                "eslint",
                "--stdin",
                "--stdin-filename",
                "submitted_code.js",
                "--format",
                "json",
            ],
            input=code,
            capture_output=True,
            text=True,
            timeout=30,
            shell=os.name == "nt",
        )

        if result.returncode not in (0, 1):
            raise RuntimeError(
                result.stderr.strip()
                or "ESLint could not analyze the code."
            )

        reports = json.loads(result.stdout or "[]")

        suggestions = []

        for report in reports:
            for issue in report.get("messages", []):

                severity = (
                    "Error"
                    if issue.get("severity") == 2
                    else "Warning"
                )

                suggestions.append({
                    "type": severity,
                    "message": issue.get("message", ""),
                    "line": issue.get("line", 0),
                    "symbol": issue.get("ruleId") or "eslint",
                })

        return suggestions

    except subprocess.TimeoutExpired:
        return [{
            "type": "Error",
            "message": "JavaScript code analysis timed out.",
            "line": 0,
            "symbol": "timeout",
        }]

    except Exception as error:
        return [{
            "type": "Error",
            "message": str(error),
            "line": 0,
            "symbol": "analysis_error",
        }]

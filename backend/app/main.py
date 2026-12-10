
import time

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.schemas import CodeReviewRequest

from app.analyzer import (
    analyze_python_code,
    analyze_javascript_code
)

from app.security_analyzer import (
    scan_security_issues
)

from app.auth_security_analyzer import (
    scan_auth_security_issues
)

from app.ai_reviewer import (
    normalize_language,
    review_code_with_ai,
    generate_fixed_code,
    explain_code_with_ai
)


app = FastAPI(
    title="AI Code Review Platform",
    description="An AI-powered platform for reviewing and fixing source code",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_valid_language(language: str) -> str:
    """Validate and return the canonical programming language."""

    try:
        return normalize_language(language)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.get("/")
def home():
    return {
        "message": "Welcome to AI Code Review Platform!"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "message": "Backend is running successfully"
    }


@app.post("/api/review")
def review_code(request: CodeReviewRequest):

    total_start = time.perf_counter()

    code = request.code
    language = get_valid_language(request.language)

    lines = len(code.splitlines())

    # --------------------------------------
    # 1. STATIC CODE ANALYSIS
    # --------------------------------------

    static_start = time.perf_counter()

    if language == "python":
        suggestions = analyze_python_code(code)

    elif language == "javascript":
        suggestions = analyze_javascript_code(code)

    else:
        suggestions = []

    static_time = time.perf_counter() - static_start

    print(
        f"Static Analysis Time: {static_time:.2f} seconds",
        flush=True
    )

    # --------------------------------------
    # 2. SECURITY ANALYSIS
    # --------------------------------------

    security_start = time.perf_counter()

    if language in {"python", "javascript", "typescript"}:

        security_issues = scan_security_issues(
            code,
            language
        )

        auth_security_issues = scan_auth_security_issues(
            code,
            language
        )

        security_issues.extend(auth_security_issues)

        security_issues.sort(
            key=lambda finding: (
                finding["line"],
                finding["rule_id"]
            )
        )

    else:
        security_issues = []

    security_time = time.perf_counter() - security_start

    print(
        f"Security Analysis Time: {security_time:.2f} seconds",
        flush=True
    )

    # --------------------------------------
    # 3. AI-POWERED CODE REVIEW
    # --------------------------------------

    ai_start = time.perf_counter()

    try:
        ai_review = review_code_with_ai(
            code,
            language,
            static_findings=suggestions,
            security_findings=security_issues
        )

    except Exception as error:

        print(
            f"AI Review Error: {type(error).__name__}: {error}",
            flush=True
        )

        raise HTTPException(
            status_code=502,
            detail="AI review failed. Check the backend terminal for details."
        )

    ai_time = time.perf_counter() - ai_start

    total_time = time.perf_counter() - total_start

    print(
        f"AI Review Time: {ai_time:.2f} seconds",
        flush=True
    )

    print(
        f"Total Backend Time: {total_time:.2f} seconds",
        flush=True
    )

    # --------------------------------------
    # 4. RETURN COMPLETE REVIEW REPORT
    # --------------------------------------

    return {
        "language": language,
        "lines_of_code": lines,
        "message": "Code analysis completed successfully.",

        "total_issues": len(suggestions),
        "suggestions": suggestions,

        "security_issue_count": len(security_issues),
        "security_issues": security_issues,

        "ai_review": ai_review,

        "analysis_time": round(total_time, 2)
    }


@app.post("/api/fix")
def fix_code(request: CodeReviewRequest):

    language = get_valid_language(request.language)

    try:
        fixed_code = generate_fixed_code(
            request.code,
            language
        )

        return {
            "message": "Code correction generated successfully.",
            "language": language,
            "fixed_code": fixed_code
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:

        print(
            f"Code Fix Error: {type(error).__name__}: {error}",
            flush=True
        )

        raise HTTPException(
            status_code=502,
            detail="Code correction failed. Check the backend terminal for details."
        )


@app.post("/api/explain")
def explain_code(request: CodeReviewRequest):

    language = get_valid_language(request.language)

    try:
        explanation = explain_code_with_ai(
            request.code,
            language
        )

        return {
            "message": "Code explanation generated successfully.",
            "language": language,
            "explanation": explanation
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:

        print(
            f"Code Explanation Error: {type(error).__name__}: {error}",
            flush=True
        )

        raise HTTPException(
            status_code=502,
            detail="Code explanation failed. Check the backend terminal for details."
        )

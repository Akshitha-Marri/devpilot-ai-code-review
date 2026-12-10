
import re


def scan_auth_security_issues(code: str, language: str) -> list:
    """
    Detect common authentication and password-storage risks.

    This is a heuristic scanner. Findings should be manually verified.
    """

    if not isinstance(code, str) or not code.strip():
        raise ValueError("Code cannot be empty.")

    if not isinstance(language, str):
        raise ValueError("Programming language must be a string.")

    language = language.strip().lower()

    aliases = {
        "py": "python",
        "js": "javascript",
        "ts": "typescript",
    }

    language = aliases.get(language, language)

    if language not in {"python", "javascript", "typescript"}:
        raise ValueError(
            f"Authentication security analysis does not support: {language}"
        )

    findings = []
    lines = code.splitlines()

    def add_finding(
        line_number,
        rule_id,
        category,
        severity,
        message,
        recommendation
    ):
        findings.append({
            "line": line_number,
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "message": message,
            "recommendation": recommendation,
        })

    jwt_secret_pattern = re.compile(
        r"""(?:jwt[_-]?secret|secret[_-]?key|signing[_-]?key)"""
        r"""\s*[:=]\s*(['"])([^'"]+)\1""",
        re.IGNORECASE,
    )

    jwt_verification_patterns = [
        re.compile(
            r"""["']?verify_signature["']?\s*[:=]\s*False\b""",
            re.IGNORECASE,
        ),
        re.compile(
            r"""\bverify\s*[:=]\s*False\b""",
            re.IGNORECASE,
        ),
        re.compile(
            r"""\bignoreExpiration\s*[:=]\s*True\b""",
            re.IGNORECASE,
        ),
        re.compile(
            r"""\bverify\s*[:=]\s*false\b""",
            re.IGNORECASE,
        ),
    ]

    weak_password_hash_pattern = re.compile(
        r"\b(md5|sha1|sha256)\s*\(",
        re.IGNORECASE,
    )

    password_context_pattern = re.compile(
        r"\b(password|passwd|password_hash|hashed_password)\b",
        re.IGNORECASE,
    )

    password_hash_library_pattern = re.compile(
        r"\b(hashlib\.md5|hashlib\.sha1|hashlib\.sha256|"
        r"createHash\s*\(\s*['\"](?:md5|sha1|sha256)['\"])",
        re.IGNORECASE,
    )

    plaintext_password_pattern = re.compile(
        r"\b(?:password|passwd|user_password)\b"
        r"\s*=\s*[^=]",
        re.IGNORECASE,
    )

    password_storage_context = re.compile(
        r"\b(?:insert|update|save|create|execute|setItem|localStorage)\b",
        re.IGNORECASE,
    )

    placeholders = {
        "",
        "your_secret",
        "your_secret_here",
        "your_jwt_secret",
        "change_me",
        "changeme",
        "placeholder",
        "example",
        "test",
        "dummy",
    }

    for line_number, line in enumerate(lines, start=1):

        stripped = line.strip()

        if not stripped:
            continue

        if language == "python" and stripped.startswith("#"):
            continue

        if language in {"javascript", "typescript"}:
            if stripped.startswith("//"):
                continue

        # --------------------------------------
        # 1. HARDCODED JWT SECRET
        # --------------------------------------

        secret_match = jwt_secret_pattern.search(line)

        if secret_match:
            secret_value = secret_match.group(2).strip().lower()

            if secret_value not in placeholders:
                add_finding(
                    line_number,
                    "SECURITY-JWT-001",
                    "Hardcoded JWT Secret",
                    "high",
                    "A JWT signing secret appears to be hardcoded.",
                    "Store JWT secrets in environment variables or a secure secrets manager. Rotate exposed secrets.",
                )

        # --------------------------------------
        # 2. DISABLED JWT VERIFICATION
        # --------------------------------------

        jwt_context = re.search(
            r"\b(jwt|token|decode|verify|jsonwebtoken)\b",
            line,
            re.IGNORECASE,
        )

        if jwt_context and any(
            pattern.search(line)
            for pattern in jwt_verification_patterns
        ):
            add_finding(
                line_number,
                "SECURITY-JWT-002",
                "JWT Verification Disabled",
                "high",
                "JWT signature verification or expiration validation may be disabled.",
                "Enable signature and expiration verification when validating JWTs.",
            )

        # --------------------------------------
        # 3. WEAK PASSWORD HASHING
        # --------------------------------------

        password_context = password_context_pattern.search(line)

        if password_context and (
            weak_password_hash_pattern.search(line)
            or password_hash_library_pattern.search(line)
        ):
            add_finding(
                line_number,
                "SECURITY-PASSWORD-001",
                "Weak Password Hashing",
                "high",
                "A password may be hashed using a general-purpose hash algorithm.",
                "Use Argon2id, bcrypt, or scrypt with an appropriate work factor for password storage.",
            )

        # --------------------------------------
        # 4. POTENTIAL PLAINTEXT PASSWORD STORAGE
        # --------------------------------------

        password_assignment = plaintext_password_pattern.search(line)

        storage_context = password_storage_context.search(line)

        if password_assignment and storage_context:
            add_finding(
                line_number,
                "SECURITY-PASSWORD-002",
                "Potential Plaintext Password Storage",
                "high",
                "A password variable may be written directly to storage.",
                "Never store plaintext passwords. Store a password hash produced by Argon2id, bcrypt, or scrypt.",
            )

    findings.sort(
        key=lambda finding: (
            finding["line"],
            finding["rule_id"],
        )
    )

    return findings

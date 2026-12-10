
import re


SUPPORTED_LANGUAGES = {
    "python",
    "javascript",
    "typescript"
}


LANGUAGE_ALIASES = {
    "py": "python",
    "js": "javascript",
    "ts": "typescript"
}


PLACEHOLDER_VALUES = {
    "",
    "your_api_key",
    "your_api_key_here",
    "your_secret",
    "your_password",
    "change_me",
    "changeme",
    "placeholder",
    "example",
    "test",
    "dummy",
    "none",
    "null"
}


def normalize_security_language(language: str) -> str:
    """Normalize the programming language for security analysis."""

    if not isinstance(language, str):
        raise ValueError("Programming language must be a string.")

    normalized = language.strip().lower()
    normalized = LANGUAGE_ALIASES.get(normalized, normalized)

    if normalized not in SUPPORTED_LANGUAGES:
        raise ValueError(
            f"Security analysis does not support: {language}"
        )

    return normalized


def add_finding(
    findings: list,
    line_number: int,
    rule_id: str,
    category: str,
    severity: str,
    message: str,
    recommendation: str
):
    """Add a security finding without creating duplicates."""

    finding = {
        "line": line_number,
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "message": message,
        "recommendation": recommendation
    }

    if not any(
        item["line"] == line_number
        and item["rule_id"] == rule_id
        for item in findings
    ):
        findings.append(finding)


def is_comment_line(line: str, language: str) -> bool:
    """Ignore lines that begin with a comment marker."""

    stripped = line.strip()

    if not stripped:
        return True

    if language == "python":
        return stripped.startswith("#")

    return stripped.startswith(("//", "/*", "*"))


def is_placeholder_secret(value: str) -> bool:
    """Return True when a credential value looks like a placeholder."""

    normalized = value.strip().lower()

    if normalized in PLACEHOLDER_VALUES:
        return True

    normalized = re.sub(r"[^a-z0-9]+", "_", normalized)

    placeholder_markers = (
        "your_",
        "replace_me",
        "change_me",
        "changeme",
        "placeholder",
        "example",
        "dummy",
        "sample",
        "insert_",
        "enter_",
        "todo"
    )

    return any(
        marker in normalized
        for marker in placeholder_markers
    )


def scan_cors_issues(code: str, language: str, findings: list):
    """Detect potentially unsafe CORS configurations."""

    lines = code.splitlines()

    active_lines = [
        line for line in lines
        if not is_comment_line(line, language)
    ]

    active_code = "\n".join(active_lines)

    patterns = []

    if language == "python":
        patterns.extend([
            re.compile(
                r"\bCORS\s*\([\s\S]{0,600}?"
                r"(?:\borigins|['\"]origins['\"])\s*[:=]\s*['\"]\*['\"]",
                re.IGNORECASE
            ),
            re.compile(
                r"\ballow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]",
                re.IGNORECASE
            )
        ])

    if language in {"javascript", "typescript"}:
        patterns.extend([
            re.compile(
                r"\bcors\s*\(\s*\{[\s\S]{0,600}?"
                r"\borigin\s*:\s*['\"]\*['\"]",
                re.IGNORECASE
            ),
            re.compile(
                r"\bAccess-Control-Allow-Origin['\"]?\s*,\s*['\"]\*['\"]",
                re.IGNORECASE
            ),
            re.compile(
                r"\borigin\s*:\s*\([^)]*\)\s*=>\s*"
                r"callback\s*\(\s*null\s*,\s*origin\s*\)",
                re.IGNORECASE
            ),
            re.compile(
                r"\borigin\s*:\s*function\s*\([^)]*\)\s*\{"
                r"[\s\S]{0,400}?"
                r"callback\s*\(\s*null\s*,\s*origin\s*\)",
                re.IGNORECASE
            )
        ])

    for pattern in patterns:
        for match in pattern.finditer(active_code):
            line_number = active_code.count(
                "\n", 0, match.start()
            ) + 1

            add_finding(
                findings,
                line_number,
                "SECURITY-CORS-001",
                "CORS Misconfiguration",
                "medium",
                "The CORS configuration appears to allow "
                "all origins or reflect arbitrary request origins.",
                "Restrict allowed origins to explicitly trusted "
                "domains. Avoid wildcard origins and arbitrary "
                "origin reflection, especially when credentials "
                "are enabled."
            )



def scan_tls_issues(code: str, language: str, findings: list):
    """Detect code that explicitly disables TLS certificate verification."""

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    patterns = []

    if language == "python":
        patterns.extend([
            re.compile(
                r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request)"
                r"\s*\([\s\S]{0,1200}?\bverify\s*=\s*False\b",
                re.IGNORECASE
            ),
            re.compile(
                r"\bssl\._create_unverified_context\s*\(",
                re.IGNORECASE
            ),
            re.compile(
                r"\bcert_reqs\s*=\s*(?:['\"]CERT_NONE['\"]|\bCERT_NONE\b)",
                re.IGNORECASE
            )
        ])

    elif language in {"javascript", "typescript"}:
        patterns.extend([
            re.compile(
                r"\brejectUnauthorized\s*:\s*false\b",
                re.IGNORECASE
            ),
            re.compile(
                r"\bcheckServerIdentity\s*:\s*\([^)]*\)\s*=>\s*(?:null|undefined)\b",
                re.IGNORECASE
            )
        ])

    for pattern in patterns:
        for match in pattern.finditer(active_code):
            line_number = active_code.count("\n", 0, match.start()) + 1
            add_finding(
                findings,
                line_number,
                "SECURITY-TLS-001",
                "TLS Certificate Verification Disabled",
                "high",
                "TLS certificate verification appears to be disabled, "
                "which can allow man-in-the-middle attacks.",
                "Keep certificate verification enabled. Remove verify=False "
                "or rejectUnauthorized: false, and configure a trusted CA "
                "certificate when using a private certificate authority."
            )



def scan_jwt_issues(code: str, language: str, findings: list):
    """Detect JWT configurations that disable or bypass signature checks."""

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    patterns = []

    if language == "python":
        patterns.extend([
            re.compile(
                r"\bjwt\.decode\s*\([\s\S]{0,1200}?"
                r"[\'\"]?verify_signature[\'\"]?\s*[:=]\s*False\b",
                re.IGNORECASE
            ),
            re.compile(
                r"\bjwt\.decode\s*\([\s\S]{0,1200}?"
                r"[\'\"]?verify[\'\"]?\s*[:=]\s*False\b",
                re.IGNORECASE
            ),
            re.compile(
                r"\bjwt\.decode\s*\([\s\S]{0,1200}?"
                r"\balgorithms?\s*=\s*(?:\[\s*)?['\"]none['\"]",
                re.IGNORECASE
            )
        ])

    elif language in {"javascript", "typescript"}:
        patterns.extend([
            re.compile(
                r"\bjwt\.(?:verify|sign)\s*\([\s\S]{0,1200}?"
                r"\balgorithms?\s*:\s*\[\s*['\"]none['\"]",
                re.IGNORECASE
            ),
            re.compile(
                r"\bjwt\.sign\s*\([\s\S]{0,1200}?"
                r"\balgorithm\s*:\s*['\"]none['\"]",
                re.IGNORECASE
            )
        ])

    for pattern in patterns:
        for match in pattern.finditer(active_code):
            line_number = active_code.count("\n", 0, match.start()) + 1
            add_finding(
                findings,
                line_number,
                "SECURITY-JWT-001",
                "Insecure JWT Configuration",
                "high",
                "JWT signature verification appears to be disabled or the "
                "'none' algorithm is allowed. This can let attackers forge "
                "tokens or bypass authentication.",
                "Require JWT signature verification and explicitly allow "
                "only strong, expected algorithms such as HS256 or RS256. "
                "Never accept the 'none' algorithm for authentication."
            )


def scan_password_storage_issues(code: str, language: str, findings: list):
    """Detect plaintext password storage and fast password hashing."""

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    plaintext_patterns = [
        re.compile(
            r"(?:\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*password\s*=|"
            r"\b[A-Za-z_][A-Za-z0-9_]*\s*\[\s*['\"]password['\"]\s*\]\s*=|"
            r"\bpassword_hash\s*=)\s*"
            r"(?:password|passwd|req\.body\.password|request\.form\.get\s*\(\s*['\"]password)",
            re.IGNORECASE
        ),
        re.compile(
            r"\b(?:insert_one|create|save)\s*\([\s\S]{0,300}?"
            r"['\"]password['\"]\s*:\s*(?:password|passwd|req\.body\.password)",
            re.IGNORECASE
        )
    ]

    weak_password_hash_patterns = [
        re.compile(
            r"\b(?:hashlib\.)?(?:md5|sha1|sha256|sha512)\s*\([^)]*"
            r"(?:password|passwd)",
            re.IGNORECASE
        ),
        re.compile(
            r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*\)"
            r"[\s\S]{0,180}?(?:password|passwd)",
            re.IGNORECASE
        ),
        re.compile(
            r"\b(?:sha256|sha512|sha1|md5)\s*\(\s*(?:password|passwd)",
            re.IGNORECASE
        )
    ]

    for pattern in plaintext_patterns:
        for match in pattern.finditer(active_code):
            line_number = active_code.count("\n", 0, match.start()) + 1
            add_finding(
                findings,
                line_number,
                "SECURITY-PASSWORD-001",
                "Insecure Password Storage",
                "high",
                "A password appears to be assigned to a stored password field "
                "without being securely hashed.",
                "Never store plaintext passwords. Hash passwords with a "
                "dedicated password-hashing algorithm such as Argon2id, "
                "bcrypt, scrypt, or PBKDF2 using a unique salt."
            )

    for pattern in weak_password_hash_patterns:
        for match in pattern.finditer(active_code):
            line_number = active_code.count("\n", 0, match.start()) + 1
            add_finding(
                findings,
                line_number,
                "SECURITY-PASSWORD-002",
                "Weak Password Hashing",
                "high",
                "A fast general-purpose hash appears to be used for a password. "
                "Fast hashes are unsuitable for password storage because they "
                "make offline password guessing easier.",
                "Use Argon2id, bcrypt, scrypt, or PBKDF2 with a unique salt "
                "and an appropriate work factor instead of MD5, SHA-1, SHA-256, "
                "or SHA-512."
            )


def scan_authorization_issues(code: str, language: str, findings: list):
    """Detect direct object lookups that use request IDs without ownership scope.

    This is a conservative heuristic: it flags common ORM/document lookups where
    a client-controlled identifier is used directly and the same lookup does not
    include an owner/user constraint. It cannot prove whether authorization is
    enforced elsewhere in the application.
    """

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    request_id = (
        r"(?:req\.(?:params|query|body)|request\.(?:args|GET|POST|query_params|data))"
        r"(?:\s*\.\s*(?:[A-Za-z_][A-Za-z0-9_]*|get\s*\([^)]*\))|"
        r"\s*\[\s*['\"][^'\"]+['\"]\s*\])"
    )
    owner_terms = re.compile(
        r"\b(?:owner|owner_id|user|user_id|created_by|tenant_id)\b",
        re.IGNORECASE
    )

    candidates = []

    if language in {"javascript", "typescript"}:
        patterns = [
            re.compile(
                r"\b(?:findById|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete)"
                r"\s*\(\s*" + request_id + r"[^)]{0,180}\)",
                re.IGNORECASE
            ),
            re.compile(
                r"\bfindOne\s*\(\s*\{[^}]{0,300}" + request_id + r"[^}]{0,300}\}",
                re.IGNORECASE
            )
        ]
        for pattern in patterns:
            candidates.extend(pattern.finditer(active_code))

    elif language == "python":
        patterns = [
            re.compile(
                r"\.objects\.get\s*\([^\n]{0,600}",
                re.IGNORECASE
            ),
            re.compile(
                r"\.query\.get\s*\([^\n]{0,600}",
                re.IGNORECASE
            ),
            re.compile(
                r"\b(?:db\.session|session)\.get\s*\([^,]+,\s*" + request_id + r"[^)]{0,100}\)",
                re.IGNORECASE
            )
        ]
        for pattern in patterns:
            candidates.extend(pattern.finditer(active_code))

    seen = set()
    for match in candidates:
        snippet = match.group(0)
        if language == "python" and not re.search(request_id, snippet, re.IGNORECASE):
            continue
        if owner_terms.search(snippet):
            continue
        line_number = active_code.count("\n", 0, match.start()) + 1
        if line_number in seen:
            continue
        seen.add(line_number)
        add_finding(
            findings,
            line_number,
            "SECURITY-AUTHZ-001",
            "Potential Insecure Direct Object Reference (IDOR)",
            "high",
            "A database or document lookup appears to use a client-controlled "
            "record identifier without an ownership or tenant constraint in "
            "the lookup itself. This may allow users to access another user's data.",
            "Enforce authorization on every object access. Scope database queries "
            "to the authenticated user or tenant (for example, include owner_id "
            "or user_id in the query) and verify permissions before reading or modifying records."
        )



def scan_authentication_session_issues(code: str, language: str, findings: list):
    """Detect explicitly disabled protections for authentication session cookies.

    These checks target clear insecure settings rather than assuming that every
    route without a visible login decorator is unauthenticated.
    """
    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]

    patterns = []
    if language == "python":
        patterns.extend([
            re.compile(r"\bSESSION_COOKIE_SECURE\s*['\"]?\s*\]?\s*=\s*False\b", re.I),
            re.compile(r"\bSESSION_COOKIE_HTTPONLY\s*['\"]?\s*\]?\s*=\s*False\b", re.I),
            re.compile(r"\bSESSION_COOKIE_SAMESITE\s*['\"]?\s*\]?\s*=\s*None\b", re.I),
            re.compile(r"\bSESSION_COOKIE_SAMESITE\s*['\"]?\s*\]?\s*=\s*['\"]?none['\"]?", re.I),
        ])
    else:
        patterns.extend([
            re.compile(r"\bsecure\s*:\s*false\b", re.I),
            re.compile(r"\bhttpOnly\s*:\s*false\b", re.I),
            re.compile(r"\bsameSite\s*:\s*['\"]?none['\"]?", re.I),
        ])

    for line_number, line in enumerate(active_lines, start=1):
        if not line.strip():
            continue
        # Restrict JavaScript options to session middleware/cookie context so
        # unrelated HTTP cookies or options are not reported indiscriminately.
        if language in {"javascript", "typescript"} and not re.search(
            r"\b(?:session|cookie)\b", line, re.I
        ):
            continue
        for pattern in patterns:
            if pattern.search(line):
                add_finding(
                    findings,
                    line_number,
                    "SECURITY-AUTH-SESSION-001",
                    "Insecure Authentication Session Configuration",
                    "high",
                    "An authentication session cookie setting explicitly disables "
                    "a recommended protection (Secure, HttpOnly, or SameSite).",
                    "For authentication session cookies, enable Secure and HttpOnly, "
                    "and choose an appropriate SameSite policy such as Lax or Strict. "
                    "Use HTTPS in production."
                )
                break


def scan_csrf_issues(code: str, language: str, findings: list):
    """Detect explicit disabling or bypassing of CSRF protections.

    This deliberately checks explicit opt-outs (such as Django's
    @csrf_exempt and Flask-WTF's disabled settings). It does not assume that
    CSRF protection is missing merely because middleware is not visible in a
    single source file.
    """

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]

    patterns = []
    if language == "python":
        patterns.extend([
            re.compile(r"^\s*@\s*(?:django\.views\.decorators\.csrf\.)?csrf_exempt\b", re.I),
            re.compile(r"\bWTF_CSRF_ENABLED\s*=\s*False\b", re.I),
            re.compile(r"\bWTF_CSRF_CHECK_DEFAULT\s*=\s*False\b", re.I),
        ])
    elif language in {"javascript", "typescript"}:
        patterns.extend([
            re.compile(r"\bcsrfProtection\s*:\s*false\b", re.I),
            re.compile(r"\bcsrf\s*:\s*false\b", re.I),
        ])

    for line_number, line in enumerate(active_lines, start=1):
        if not line.strip():
            continue
        if any(pattern.search(line) for pattern in patterns):
            add_finding(
                findings,
                line_number,
                "SECURITY-CSRF-001",
                "Cross-Site Request Forgery (CSRF) Protection Disabled",
                "high",
                "The code appears to explicitly disable or bypass CSRF "
                "protection. State-changing requests may become vulnerable "
                "to forged requests from another site.",
                "Keep CSRF protection enabled for state-changing requests. "
                "Remove the CSRF exemption or disabled setting, and use "
                "framework-provided CSRF tokens and appropriate SameSite "
                "cookie settings."
            )


def scan_security_headers_issues(code: str, language: str, findings: list):
    """Detect explicit disabling of common HTTP security-header protections.

    The scanner reports only clear opt-outs. It does not infer that a header is
    missing merely because its configuration is not visible in this file.
    """

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    patterns = []
    if language == "python":
        patterns.extend([
            re.compile(r"\bSECURE_HSTS_SECONDS\s*=\s*0\b", re.I),
            re.compile(r"\bSECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False\b", re.I),
            re.compile(r"\bcontent_security_policy\s*=\s*None\b", re.I),
        ])
    elif language in {"javascript", "typescript"}:
        # Helmet-specific options are only considered when Helmet is used in
        # the source, avoiding matches on unrelated objects with similar keys.
        if re.search(r"\bhelmet\b", active_code, re.I):
            patterns.extend([
                re.compile(r"\bcontentSecurityPolicy\s*:\s*false\b", re.I),
                re.compile(r"\bhsts\s*:\s*false\b", re.I),
                re.compile(r"\bframeguard\s*:\s*false\b", re.I),
            ])

    for line_number, line in enumerate(active_lines, start=1):
        if not line.strip():
            continue
        if any(pattern.search(line) for pattern in patterns):
            add_finding(
                findings,
                line_number,
                "SECURITY-HEADERS-001",
                "Insecure HTTP Security Headers Configuration",
                "medium",
                "The code appears to explicitly disable an HTTP security "
                "header protection such as HSTS, Content Security Policy, "
                "X-Content-Type-Options, or frame protection.",
                "Keep security headers enabled. Configure HSTS for HTTPS, "
                "a restrictive Content Security Policy, X-Content-Type-Options: "
                "nosniff, and appropriate frame protection. Review framework "
                "defaults before disabling any header."
            )


def scan_rate_limiting_issues(code: str, language: str, findings: list):
    """Detect explicit disabling or bypassing of common rate-limit controls.

    This deliberately reports only clear opt-outs. It does not infer that
    rate limiting is absent because middleware or configuration is not visible
    in a single source file.
    """

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]
    active_code = "\n".join(active_lines)

    matches = []

    if language == "python":
        patterns = [
            re.compile(r"\bRATELIMIT_ENABLED[\'\"]?\s*\]?\s*=\s*False\b", re.I),
            re.compile(r"^\s*@\s*(?:\w+\.)?limiter\.exempt\b", re.I),
            re.compile(r"^\s*throttle_classes\s*=\s*\[\s*\]\s*$", re.I),
        ]
        for line_number, line in enumerate(active_lines, start=1):
            if not line.strip():
                continue
            if any(pattern.search(line) for pattern in patterns):
                matches.append(line_number)

    elif language in {"javascript", "typescript"}:
        # `limit: Infinity` is an explicit unlimited setting in
        # express-rate-limit. Require a recognizable rate-limit context.
        if re.search(r"express-rate-limit|expressRateLimit|rateLimit\s*\(", active_code, re.I):
            unlimited_pattern = re.compile(
                r"\b(?:limit|max)\s*:\s*(?:Infinity|Number\.POSITIVE_INFINITY)\b",
                re.I
            )
            for line_number, line in enumerate(active_lines, start=1):
                if unlimited_pattern.search(line):
                    matches.append(line_number)

            # A skip callback that always returns true bypasses the limiter
            # for every request. Only inspect it in a rate-limiter file.
            skip_pattern = re.compile(
                r"\bskip\s*:\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*true\b",
                re.I
            )
            for line_number, line in enumerate(active_lines, start=1):
                if skip_pattern.search(line):
                    matches.append(line_number)

    for line_number in sorted(set(matches)):
        add_finding(
            findings,
            line_number,
            "SECURITY-RATELIMIT-001",
            "Rate Limiting Disabled or Bypassed",
            "medium",
            "The code appears to explicitly disable or bypass rate limiting. "
            "Unrestricted requests can increase the risk of brute-force attacks "
            "and resource exhaustion.",
            "Keep rate limiting enabled for public and authentication-sensitive "
            "endpoints. Apply sensible per-user and per-IP limits, and avoid "
            "global exemptions or unlimited request settings."
        )


def scan_file_upload_issues(code: str, language: str, findings: list):
    """Detect explicit unsafe file-upload handling patterns."""
    active_lines = ["" if is_comment_line(line, language) else line for line in code.splitlines()]
    active_code = "\n".join(active_lines)
    matches = []

    if language == "python":
        unsafe_filename = re.compile(
            r"\b(?:\w+\.)?save\s*\(\s*(?:\w+\.)?filename\b|"
            r"\bopen\s*\(\s*(?:\w+\.)?filename\b", re.I
        )
        for number, line in enumerate(active_lines, 1):
            if line.strip() and "secure_filename" not in line and unsafe_filename.search(line):
                matches.append((number, "SECURITY-UPLOAD-001"))
        for number, line in enumerate(active_lines, 1):
            if re.search(r"\bMAX_CONTENT_LENGTH\s*=\s*None\b", line, re.I):
                matches.append((number, "SECURITY-UPLOAD-003"))

    elif language in {"javascript", "typescript"}:
        if re.search(r"\bmulter\s*\(|require\s*\(\s*['\"]multer['\"]", active_code, re.I):
            patterns = [
                (re.compile(r"\bcb\s*\(\s*null\s*,\s*true\s*\)", re.I), "SECURITY-UPLOAD-002"),
                (re.compile(r"\bfileSize\s*:\s*(?:Infinity|Number\.POSITIVE_INFINITY)\b", re.I), "SECURITY-UPLOAD-003"),
                (re.compile(r"\bcb\s*\(\s*null\s*,\s*file\.originalname\s*\)", re.I), "SECURITY-UPLOAD-001"),
            ]
            for number, line in enumerate(active_lines, 1):
                for pattern, rule_id in patterns:
                    if pattern.search(line):
                        matches.append((number, rule_id))

    descriptions = {
        "SECURITY-UPLOAD-001": ("Unsafe File Upload Filename Handling", "high",
            "An uploaded file appears to be saved using its original, client-controlled filename.",
            "Generate a server-side filename. Never trust a client-supplied filename, and ensure the resolved destination remains inside the upload directory."),
        "SECURITY-UPLOAD-002": ("File Upload Type Validation Bypassed", "high",
            "The upload filter appears to accept every file without checking its type.",
            "Allow only required file types and verify actual file content or MIME signatures. Do not rely solely on the client-provided Content-Type header."),
        "SECURITY-UPLOAD-003": ("File Upload Size Limit Disabled", "medium",
            "The upload configuration appears to disable the maximum file-size limit.",
            "Set a reasonable server-side upload-size limit and enforce it at both the web-server and application layers."),
    }
    for number, rule_id in sorted(set(matches)):
        category, severity, message, recommendation = descriptions[rule_id]
        add_finding(findings, number, rule_id, category, severity, message, recommendation)



def scan_sensitive_information_issues(code: str, language: str, findings: list):
    """Detect exposed service tokens, private keys, database credentials, and PII logs."""
    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]

    exposed_patterns = [
        (
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            "SECURITY-EXPOSURE-001",
            "Exposed Cloud or Service Credential",
            "high",
            "A value matching a recognizable cloud or service access-token format appears in source code.",
            "Remove the exposed credential, rotate or revoke it immediately, and load replacement secrets from a secure environment or secrets manager."
        ),
        (
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
            "SECURITY-EXPOSURE-001",
            "Exposed Cloud or Service Credential",
            "high",
            "A value matching a GitHub access-token format appears in source code.",
            "Remove the exposed credential, rotate or revoke it immediately, and load replacement secrets from a secure environment or secrets manager."
        ),
        (
            re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            "SECURITY-EXPOSURE-001",
            "Exposed Cloud or Service Credential",
            "high",
            "A value matching a Slack access-token format appears in source code.",
            "Remove the exposed credential, rotate or revoke it immediately, and load replacement secrets from a secure environment or secrets manager."
        ),
    ]

    private_key_pattern = re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        re.IGNORECASE
    )
    database_uri_pattern = re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
        r"[^\s:'\"]+:[^\s@'\"]+@",
        re.IGNORECASE
    )
    pii_logging_pattern = re.compile(
        r"\b(?:print|console\.(?:log|info|warn|error|debug)|"
        r"logging\.(?:debug|info|warning|error|critical)|"
        r"logger\.(?:debug|info|warning|error|critical))\s*\([^)]*"
        r"\b(?:ssn|social_security_number|credit_card|card_number|"
        r"date_of_birth|dob|passport_number)\b",
        re.IGNORECASE
    )

    for line_number, line in enumerate(active_lines, 1):
        if not line.strip():
            continue

        for pattern, rule_id, category, severity, message, recommendation in exposed_patterns:
            if pattern.search(line):
                add_finding(findings, line_number, rule_id, category, severity, message, recommendation)

        if private_key_pattern.search(line):
            add_finding(
                findings, line_number, "SECURITY-EXPOSURE-002",
                "Private Key Embedded in Source Code", "critical",
                "A private-key PEM header appears directly in the source code.",
                "Remove the private key from source control, revoke or replace the key pair, and store private keys in a protected secrets manager or key vault."
            )

        if database_uri_pattern.search(line):
            add_finding(
                findings, line_number, "SECURITY-EXPOSURE-003",
                "Database Connection Credentials Exposed", "critical",
                "A database connection URI appears to contain a username and password.",
                "Remove credentials from the connection string, rotate exposed database passwords, and inject credentials securely at runtime."
            )

        if pii_logging_pattern.search(line):
            add_finding(
                findings, line_number, "SECURITY-EXPOSURE-004",
                "Sensitive Personal Information in Logs", "high",
                "A logging statement appears to include sensitive personal information such as an SSN, payment-card number, or date of birth.",
                "Do not log sensitive personal or payment information. Redact or tokenize values and restrict access and retention for logs."
            )


def scan_api_misconfiguration_issues(code: str, language: str, findings: list):
    """Detect explicit API deployment and error-response misconfigurations."""
    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]

    for line_number, line in enumerate(active_lines, 1):
        if not line.strip():
            continue

        # Debug settings can disclose detailed diagnostics when deployed.
        debug_patterns = []
        if language == "python":
            debug_patterns = [
                re.compile(r"^\s*DEBUG\s*=\s*True\s*(?:#.*)?$", re.I),
                re.compile(r"\b(?:app|application)\.debug\s*=\s*True\b", re.I),
                re.compile(r"\b(?:app|application)\.run\s*\([^\n]*\bdebug\s*=\s*True\b", re.I),
            ]
        elif language in {"javascript", "typescript"}:
            debug_patterns = [
                re.compile(r"\bapp\.set\s*\(\s*['\"]env['\"]\s*,\s*['\"]development['\"]\s*\)", re.I),
                re.compile(r"\bdebug\s*:\s*true\b", re.I),
            ]

        if any(pattern.search(line) for pattern in debug_patterns):
            add_finding(
                findings, line_number, "SECURITY-API-001",
                "API Debug Mode Enabled", "medium",
                "The API configuration explicitly enables debug or development mode. If deployed, detailed diagnostics may expose internal implementation information.",
                "Disable debug mode in production. Set runtime configuration from a deployment environment variable and ensure production error responses do not expose stack traces."
            )

        # Returning exception stack details to a client exposes internals.
        stack_trace_response = False
        if language == "python":
            returns_trace = bool(re.search(
                r"\breturn\b.*\b(?:traceback\.format_exc\s*\(|exc_info\s*=\s*True)",
                line, re.I
            ))
            response_trace = bool(re.search(
                r"\b(?:JSONResponse|jsonify|Response)\s*\([^\n]*\btraceback\.format_exc\s*\(",
                line, re.I
            ))
            stack_trace_response = returns_trace or response_trace
        else:
            stack_trace_response = bool(re.search(
                r"\b(?:res|response)\b[^\n]*\.(?:send|json|write)\s*\([^\n]*(?:\berr|error|exception)\.stack\b",
                line, re.I
            ))

        if stack_trace_response:
            add_finding(
                findings, line_number, "SECURITY-API-002",
                "API Error Stack Trace Exposure", "high",
                "An API response appears to include an exception stack trace or detailed traceback.",
                "Return a generic client-facing error and log diagnostic details securely on the server. Do not send stack traces, filesystem paths, or internal exception details to API clients."
            )

        # Django REST Framework global permission policy set to AllowAny.
        if language == "python" and re.search(
            r"['\"]DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*\[[^\]]*\bAllowAny\b",
            line, re.I
        ):
            add_finding(
                findings, line_number, "SECURITY-API-003",
                "API Default Permissions Allow Unauthenticated Access", "high",
                "The API default permission configuration appears to allow access without authentication.",
                "Require authentication and explicit permissions by default. Mark only intentionally public endpoints as unauthenticated and test access controls for every sensitive route."
            )


def scan_prototype_pollution_issues(code: str, language: str, findings: list):
    """Detect explicit JavaScript/TypeScript prototype-pollution patterns."""
    if language not in {"javascript", "typescript"}:
        return

    direct_prototype_assignment = re.compile(
        r"(?:\.\s*__proto__|\[\s*['\"]__proto__['\"]\s*\])"
        r"\s*(?:=|\+=)" ,
        re.IGNORECASE
    )
    constructor_prototype_assignment = re.compile(
        r"(?:\.\s*constructor\s*\.\s*prototype|"
        r"\[\s*['\"]constructor['\"]\s*\]\s*"
        r"\[\s*['\"]prototype['\"]\s*\])"
        r"(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*|"
        r"\s*\[\s*['\"][^'\"]+['\"]\s*\])?"
        r"\s*(?:=|\+=)",
        re.IGNORECASE
    )
    untrusted_source = (
        r"(?:req\.(?:body|query|params)|request\.(?:body|query|data|json)|"
        r"JSON\.parse\s*\([^)]*\))"
    )
    unsafe_merge_patterns = [
        re.compile(
            r"\bObject\.assign\s*\(\s*[^,]+,\s*" + untrusted_source,
            re.IGNORECASE
        ),
        re.compile(
            r"\b(?:merge|defaultsDeep)\s*\(\s*[^,]+,\s*" + untrusted_source,
            re.IGNORECASE
        ),
        re.compile(
            r"\b_\.(?:merge|defaultsDeep)\s*\(\s*[^,]+,\s*" + untrusted_source,
            re.IGNORECASE
        )
    ]

    for line_number, line in enumerate(code.splitlines(), 1):
        if is_comment_line(line, language):
            continue

        if (
            direct_prototype_assignment.search(line)
            or constructor_prototype_assignment.search(line)
            or any(pattern.search(line) for pattern in unsafe_merge_patterns)
        ):
            add_finding(
                findings, line_number, "SECURITY-PROTO-001",
                "Potential JavaScript Prototype Pollution", "high",
                "The code appears to modify an object's prototype or merge untrusted request data into an object in a way that may permit prototype pollution.",
                "Reject __proto__, constructor, and prototype keys in untrusted input. Use safe object construction, validate allowed properties, and update merge dependencies. Avoid merging request data directly into ordinary objects."
            )



def scan_regex_dos_issues(code: str, language: str, findings: list):
    """Detect common catastrophic-backtracking regex patterns."""
    if language not in {"python", "javascript", "typescript"}:
        return

    nested_quantifier = re.compile(
        r"\((?:\\.|[^()])*(?:[+*]|\{\d+(?:,\d*)?\})"
        r"(?:\\.|[^()])*\)(?:[+*]|\{\d+(?:,\d*)?\})"
    )

    python_regex_call = re.compile(
        r"\bre\.(?:compile|search|match|fullmatch|findall|finditer|sub)"
        r"\s*\(\s*(?:r|f|u|b|rf|fr)?(['\"])(.*?)\1",
        re.IGNORECASE
    )
    js_regex_constructor = re.compile(
        r"\b(?:new\s+)?RegExp\s*\(\s*(['\"])(.*?)\1",
        re.IGNORECASE
    )
    js_regex_literal = re.compile(r"/((?:\\.|[^/\\]){1,300})/[dgimsuvy]*")

    for line_number, line in enumerate(code.splitlines(), 1):
        if is_comment_line(line, language):
            continue

        candidates = []
        if language == "python":
            candidates.extend(match.group(2) for match in python_regex_call.finditer(line))
        else:
            candidates.extend(match.group(2) for match in js_regex_constructor.finditer(line))
            candidates.extend(match.group(1) for match in js_regex_literal.finditer(line))

        if any(nested_quantifier.search(pattern) for pattern in candidates):
            add_finding(
                findings, line_number, "SECURITY-REGEX-001",
                "Potential Regular Expression Denial of Service (ReDoS)",
                "high",
                "A regular expression contains nested repetition that may cause catastrophic backtracking on specially crafted input.",
                "Rewrite the expression to avoid nested ambiguous quantifiers. Bound input length, prefer predictable matching patterns, and test worst-case inputs with a timeout."
            )


def scan_xxe_issues(code: str, language: str, findings: list):
    """Detect XML parser options that enable external entity processing."""
    if language not in {"python", "javascript", "typescript"}:
        return

    active_lines = [
        "" if is_comment_line(line, language) else line
        for line in code.splitlines()
    ]

    if language == "python":
        unsafe_options = re.compile(
            r"\b(?:resolve_entities\s*=\s*True|"
            r"load_dtd\s*=\s*True|"
            r"no_network\s*=\s*False)(?:\b|$)",
            re.IGNORECASE,
        )
        parser_context = re.compile(
            r"\b(?:XMLParser|etree\.XMLParser|lxml\.etree\.XMLParser)\s*\(",
            re.IGNORECASE,
        )
        for line_number, line in enumerate(active_lines, 1):
            if not line.strip() or not unsafe_options.search(line):
                continue
            if parser_context.search(line):
                add_finding(
                    findings, line_number, "SECURITY-XXE-001",
                    "XML External Entity (XXE) Processing Enabled", "high",
                    "The XML parser appears to enable external entity resolution, DTD loading, or network access.",
                    "Disable entity resolution and DTD loading, keep network access disabled, and use a hardened XML parser configuration."
                )
    else:
        unsafe_option = re.compile(
            r"\b(?:resolveEntities|externalEntities|processEntities|noent)\s*:\s*true\b",
            re.IGNORECASE,
        )
        for line_number, line in enumerate(active_lines, 1):
            if not line.strip() or not unsafe_option.search(line):
                continue
            add_finding(
                findings, line_number, "SECURITY-XXE-001",
                "XML External Entity (XXE) Processing Enabled", "high",
                "The XML parser options appear to enable external entity processing.",
                "Disable external entity processing and DTD support. Use a hardened XML parser and prevent untrusted XML from resolving external resources."
            )

def scan_ssti_issues(code: str, language: str, findings: list):
    """Detect likely server-side template injection patterns."""
    if language not in {"python", "javascript", "typescript"}:
        return

    if language == "python":
        source_pattern = re.compile(
            r"\b([A-Za-z_]\w*)\s*=\s*(?:"
            r"input\s*\(|"
            r"request\.(?:args|form|values|json|data)"
            r"(?:\.get\s*\([^)]*\))?"
            r")",
            re.IGNORECASE
        )
        direct_source_pattern = re.compile(
            r"(?:input\s*\(|request\.(?:args|form|values|json|data))",
            re.IGNORECASE
        )
        render_sinks = re.compile(
            r"\b(?:render_template_string|"
            r"jinja2?\.Template|Template|"
            r"Environment\s*\([^)]*\)\.from_string)\s*\("
            r"|\.from_string\s*\(",
            re.IGNORECASE
        )
        compile_sinks = re.compile(
            r"\b(?:Template|jinja2\.Template|"
            r"Environment\s*\([^)]*\)\.from_string|"
            r"\.from_string)\s*\(",
            re.IGNORECASE
        )
    else:
        source_pattern = re.compile(
            r"\b(?:const|let|var)?\s*([A-Za-z_]\w*)\s*=\s*(?:"
            r"req\.(?:query|body|params)|request\.(?:query|body|params)"
            r"|ctx\.(?:query|body|params))",
            re.IGNORECASE
        )
        direct_source_pattern = re.compile(
            r"(?:req\.(?:query|body|params)|"
            r"request\.(?:query|body|params)|ctx\.(?:query|body|params))",
            re.IGNORECASE
        )
        render_sinks = re.compile(
            r"\b(?:ejs\.render|nunjucks\.renderString|"
            r"Handlebars\.compile|handlebars\.compile|"
            r"_.template|lodash\.template|ejs\.compile|pug\.render)\s*\(",
            re.IGNORECASE
        )
        compile_sinks = re.compile(
            r"\b(?:Handlebars\.compile|handlebars\.compile|"
            r"_.template|lodash\.template|ejs\.compile)\s*\(",
            re.IGNORECASE
        )

    untrusted_variables = set()
    for line in code.splitlines():
        if is_comment_line(line, language):
            continue
        source_match = source_pattern.search(line)
        if source_match:
            untrusted_variables.add(source_match.group(1))

    for line_number, line in enumerate(code.splitlines(), 1):
        if is_comment_line(line, language):
            continue

        sink_match = render_sinks.search(line)
        if not sink_match:
            continue

        sink_arguments = line[sink_match.end():]
        first_argument = sink_arguments.split(",", 1)[0]
        uses_untrusted_input = bool(direct_source_pattern.search(first_argument))
        uses_untrusted_variable = any(
            re.search(r"\b" + re.escape(variable) + r"\b", first_argument)
            for variable in untrusted_variables
        )

        if not (uses_untrusted_input or uses_untrusted_variable):
            continue

        is_dynamic_compile = bool(compile_sinks.search(line))
        rule_id = "SECURITY-SSTI-002" if is_dynamic_compile else "SECURITY-SSTI-001"
        category = (
            "Unsafe Dynamic Template Compilation"
            if is_dynamic_compile else "Server-Side Template Injection (SSTI)"
        )
        message = (
            "A template compilation function appears to receive template text "
            "derived from untrusted user input."
            if is_dynamic_compile else
            "A server-side template rendering function appears to receive "
            "template content derived from untrusted user input."
        )
        add_finding(
            findings, line_number, rule_id, category, "high", message,
            "Do not compile or render user-controlled template strings. Use "
            "predefined templates, pass untrusted values as escaped template "
            "data, and restrict template features and execution privileges."
        )


def scan_security_issues(code: str, language: str) -> list:
    """
    Detect common security risks using source-code patterns.

    This is a heuristic scanner. Findings should be verified
    before being treated as confirmed vulnerabilities.
    """

    if not isinstance(code, str) or not code.strip():
        raise ValueError("Code cannot be empty.")

    normalized_language = normalize_security_language(language)

    findings = []
    lines = code.splitlines()

    # --------------------------------------------------
    # PATTERNS
    # --------------------------------------------------

    secret_pattern = re.compile(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(['\"])([^'\"]+)\2"
    )

    sensitive_word_pattern = re.compile(
        r"\b(password|passwd|secret|token|api[_-]?key)\b",
        re.IGNORECASE
    )

    sensitive_variable_pattern = re.compile(
        r"(password|passwd|secret|token|api[_-]?key|"
        r"auth[_-]?token|private[_-]?key)",
        re.IGNORECASE
    )

    assignment_pattern = re.compile(
        r"^\s*(?:(?:const|let|var)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+=|=(?!=))\s*(.*)$"
    )

    sensitive_logging_pattern = re.compile(
        r"\b(?:"
        r"print|"
        r"logging\.(?:debug|info|warning|error|critical|exception)|"
        r"logger\.(?:debug|info|warning|error|critical|exception)|"
        r"console\.(?:log|info|warn|error|debug)"
        r")\s*\(",
        re.IGNORECASE
    )

    eval_pattern = re.compile(r"\beval\s*\(")

    sql_execution_pattern = re.compile(
        r"\b(execute|executemany|query)\s*\(",
        re.IGNORECASE
    )

    sql_keyword_pattern = re.compile(
        r"\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b",
        re.IGNORECASE
    )

    sql_assignment_pattern = re.compile(
        r"^\s*(?:(?:const|let|var)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+=|=(?!=))\s*(.*)$"
    )

    dynamic_sql_expression_pattern = re.compile(
        r"""f["']|`[^`]*\$\{|["']\s*\+|\+\s*[A-Za-z_]"""
        r"""|\.format\s*\(""",
        re.IGNORECASE
    )

    xss_patterns = [
        (
            re.compile(r"\.innerHTML\s*="),
            "SECURITY-XSS-001",
            "Potential unsafe HTML assignment through innerHTML."
        ),
        (
            re.compile(r"\.insertAdjacentHTML\s*\("),
            "SECURITY-XSS-002",
            "Potential unsafe HTML insertion through insertAdjacentHTML()."
        ),
        (
            re.compile(r"\bdocument\.write\s*\("),
            "SECURITY-XSS-003",
            "Potential unsafe HTML output through document.write()."
        )
    ]

    insecure_http_pattern = re.compile(
        r"""https?://[^\s"'<>]+""",
        re.IGNORECASE
    )

    file_access_pattern = re.compile(
        r"\b(open|readFile|readFileSync|"
        r"createReadStream|writeFile|writeFileSync)\s*\("
    )

    path_variable_pattern = re.compile(
        r"\b(user_input|user_path|user_file|"
        r"filename|file_path|filepath|request_path|"
        r"input_path|user_filename)\b",
        re.IGNORECASE
    )

    path_join_pattern = re.compile(
        r"\b(os\.path\.join|path\.join)\s*\("
    )

    traversal_pattern = re.compile(
        r"""(\.\./|\.\.\\|%2e%2e%2f|%2e%2e%5c)""",
        re.IGNORECASE
    )

    python_command_pattern = re.compile(
        r"\b(os\.system|os\.popen|subprocess\."
        r"(?:run|Popen|call|check_call|check_output))\s*\("
    )

    javascript_command_pattern = re.compile(
        r"\b(?:child_process\.)?"
        r"(?:exec|execSync)\s*\("
    )

    shell_true_pattern = re.compile(
        r"\bshell\s*=\s*True\b"
    )

    dynamic_command_pattern = re.compile(
        r"\b(user_input|user_command|command|cmd|"
        r"input|request|query|params|payload)\b"
        r"""|f["']|`[^`]*\$\{|"""
        r"""["']\s*\+|\+\s*\w+|\.format\s*\(""",
        re.IGNORECASE
    )

    weak_crypto_pattern = re.compile(
        r"\b(?:hashlib\.)?(?:md5|sha1)\s*\("
        r"""|\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]""",
        re.IGNORECASE
    )

    pickle_pattern = re.compile(
        r"\bpickle\.(?:load|loads)\s*\("
    )

    yaml_load_pattern = re.compile(
        r"\byaml\.load\s*\("
    )

    yaml_safe_loader_pattern = re.compile(
        r"\bLoader\s*=\s*yaml\.SafeLoader\b"
    )

    # --------------------------------------------------
    # SSRF PATTERNS
    # --------------------------------------------------

    ssrf_source_pattern = re.compile(
        r"\b(?:"
        r"input\s*\(|"
        r"request\.(?:args|form|json|values|data|get_json)|"
        r"req\.(?:query|body|params)|"
        r"request\.(?:query|body|params)"
        r")",
        re.IGNORECASE
    )

    ssrf_request_pattern = re.compile(
        r"\b(?:"
        r"requests\.(?:get|post|put|patch|delete|head|options)|"
        r"httpx\.(?:get|post|put|patch|delete|head|options)|"
        r"urllib\.request\.urlopen|"
        r"fetch|"
        r"axios(?:\.(?:get|post|put|patch|delete|head|options|request))?"
        r")\s*\(",
        re.IGNORECASE
    )

    ssrf_argument_pattern = re.compile(
        r"\b(?:"
        r"requests\.(?:get|post|put|patch|delete|head|options)|"
        r"httpx\.(?:get|post|put|patch|delete|head|options)|"
        r"urllib\.request\.urlopen|"
        r"fetch|"
        r"axios(?:\.(?:get|post|put|patch|delete|head|options|request))?"
        r")\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)",
        re.IGNORECASE
    )

    # --------------------------------------------------
    # OPEN REDIRECT PATTERNS
    # --------------------------------------------------

    redirect_source_pattern = re.compile(
        r"\b(?:"
        r"request\.(?:args|form|values|json|GET|POST)|"
        r"req\.(?:query|body|params)"
        r")",
        re.IGNORECASE
    )

    redirect_call_pattern = re.compile(
        r"\b(?:redirect|res\.redirect|response\.redirect)\s*\(",
        re.IGNORECASE
    )

    direct_redirect_source_pattern = re.compile(
        r"\b(?:"
        r"request\.(?:args|form|values|json|GET|POST)|"
        r"req\.(?:query|body|params)"
        r")",
        re.IGNORECASE
    )

    # --------------------------------------------------
    # COOKIE SECURITY PATTERNS
    # --------------------------------------------------

    python_cookie_pattern = re.compile(
        r"\b(?:response|resp)\.set_cookie\s*\(",
        re.IGNORECASE
    )

    express_cookie_pattern = re.compile(
        r"\b(?:res|response)\.cookie\s*\(",
        re.IGNORECASE
    )

    document_cookie_pattern = re.compile(
        r"\bdocument\.cookie\s*=\s*"
        r"""(?P<value>["'][^"']*["'])""",
        re.IGNORECASE
    )

    cookie_secure_option = re.compile(
        r"\bsecure\s*=\s*True\b",
        re.IGNORECASE
    )

    cookie_httponly_option = re.compile(
        r"\bhttponly\s*=\s*True\b",
        re.IGNORECASE
    )

    cookie_samesite_option = re.compile(
        r"\bsamesite\s*=\s*['\"]?(?:strict|lax|none)['\"]?",
        re.IGNORECASE
    )

    cookie_js_secure = re.compile(
        r"(?:^|;)\s*secure\s*(?:;|$)",
        re.IGNORECASE
    )

    cookie_js_samesite = re.compile(
        r"(?:^|;)\s*samesite\s*=\s*(?:strict|lax|none)(?:;|$)",
        re.IGNORECASE
    )

    # --------------------------------------------------
    # TRACKING VARIABLES
    # --------------------------------------------------

    dynamic_sql_variables = set()
    sensitive_variables = set()
    untrusted_url_variables = set()
    untrusted_redirect_variables = set()

    pending_sql_variable = None
    pending_sql_parts = []
    pending_sql_depth = 0
    pending_sql_start_line = None
    sql_assignment_candidates = {}
    executed_dynamic_sql_variables = set()

    # --------------------------------------------------
    # CORS SCANNING
    # --------------------------------------------------

    scan_cors_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # TLS CERTIFICATE VERIFICATION SCANNING
    # --------------------------------------------------

    scan_tls_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # JWT SECURITY SCANNING
    # --------------------------------------------------

    scan_jwt_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # PASSWORD STORAGE SECURITY SCANNING
    # --------------------------------------------------

    scan_password_storage_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # AUTHORIZATION / IDOR SCANNING
    # --------------------------------------------------

    scan_authorization_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # AUTHENTICATION SESSION SECURITY SCANNING
    # --------------------------------------------------

    scan_authentication_session_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # CSRF PROTECTION SCANNING
    # --------------------------------------------------

    scan_csrf_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # HTTP SECURITY HEADERS SCANNING
    # --------------------------------------------------

    scan_security_headers_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # RATE LIMITING SECURITY SCANNING
    # --------------------------------------------------

    scan_rate_limiting_issues(code, normalized_language, findings)

    # FILE UPLOAD SECURITY SCANNING
    scan_file_upload_issues(code, normalized_language, findings)

    # SENSITIVE INFORMATION EXPOSURE SCANNING
    scan_sensitive_information_issues(code, normalized_language, findings)

    # API SECURITY MISCONFIGURATION SCANNING
    scan_api_misconfiguration_issues(code, normalized_language, findings)
    scan_prototype_pollution_issues(code, normalized_language, findings)
    scan_regex_dos_issues(code, normalized_language, findings)

    # --------------------------------------------------
    # COOKIE CALL SCANNING
    # --------------------------------------------------

    if normalized_language == "python":
        for match in python_cookie_pattern.finditer(code):
            opening_position = match.end()
            closing_position = code.find(")", opening_position)

            if closing_position == -1:
                continue

            cookie_arguments = code[opening_position:closing_position]

            has_secure = bool(
                cookie_secure_option.search(cookie_arguments)
            )
            has_httponly = bool(
                cookie_httponly_option.search(cookie_arguments)
            )
            has_samesite = bool(
                cookie_samesite_option.search(cookie_arguments)
            )

            if not (has_secure and has_httponly and has_samesite):
                line_number = code.count("\n", 0, match.start()) + 1

                add_finding(
                    findings,
                    line_number,
                    "SECURITY-COOKIE-001",
                    "Insecure Cookie Configuration",
                    "medium",
                    "A cookie is configured without all recommended "
                    "security attributes.",
                    "Set secure=True, httponly=True, and an appropriate "
                    "samesite value such as 'Lax' or 'Strict'."
                )

    if normalized_language in {"javascript", "typescript"}:
        for match in express_cookie_pattern.finditer(code):
            opening_position = match.end()
            closing_position = code.find(")", opening_position)

            if closing_position == -1:
                continue

            cookie_arguments = code[opening_position:closing_position]

            has_http_only = bool(
                re.search(
                    r"\bhttpOnly\s*:\s*true\b",
                    cookie_arguments,
                    re.I
                )
            )
            has_secure = bool(
                re.search(
                    r"\bsecure\s*:\s*true\b",
                    cookie_arguments,
                    re.I
                )
            )
            has_samesite = bool(
                re.search(
                    r"\bsameSite\s*:\s*['\"]?(?:strict|lax|none)",
                    cookie_arguments,
                    re.I
                )
            )

            if not (has_http_only and has_secure and has_samesite):
                line_number = code.count("\n", 0, match.start()) + 1

                add_finding(
                    findings,
                    line_number,
                    "SECURITY-COOKIE-001",
                    "Insecure Cookie Configuration",
                    "medium",
                    "An Express cookie is configured without all "
                    "recommended security attributes.",
                    "Set httpOnly: true, secure: true, and an appropriate "
                    "sameSite value such as 'lax' or 'strict'."
                )

        for match in document_cookie_pattern.finditer(code):
            cookie_value = match.group("value")[1:-1]

            has_secure = bool(cookie_js_secure.search(cookie_value))
            has_samesite = bool(cookie_js_samesite.search(cookie_value))

            if not (has_secure and has_samesite):
                line_number = code.count("\n", 0, match.start()) + 1

                add_finding(
                    findings,
                    line_number,
                    "SECURITY-COOKIE-001",
                    "Insecure Cookie Configuration",
                    "medium",
                    "A browser cookie assignment appears to omit "
                    "the Secure or SameSite attribute.",
                    "Set the Secure and SameSite attributes. For sensitive "
                    "session cookies, create the cookie on the server with "
                    "HttpOnly enabled."
                )

    # --------------------------------------------------
    # MAIN SCANNER
    # --------------------------------------------------

    for line_number, line in enumerate(lines, start=1):

        if is_comment_line(line, normalized_language):
            continue

        # ----------------------------------------------
        # TRACK VARIABLE ASSIGNMENTS
        # ----------------------------------------------

        assignment_match = assignment_pattern.search(line)

        if assignment_match:
            variable_name = assignment_match.group(1)
            assigned_value = assignment_match.group(2)

            if sensitive_variable_pattern.search(variable_name):
                sensitive_variables.add(variable_name)

            elif variable_name in sensitive_variables:
                sensitive_variables.discard(variable_name)

            if ssrf_source_pattern.search(assigned_value):
                untrusted_url_variables.add(variable_name)

            elif variable_name in untrusted_url_variables:
                untrusted_url_variables.discard(variable_name)

            if redirect_source_pattern.search(assigned_value):
                untrusted_redirect_variables.add(variable_name)

            elif variable_name in untrusted_redirect_variables:
                untrusted_redirect_variables.discard(variable_name)

        # ----------------------------------------------
        # MULTILINE SQL ASSIGNMENT TRACKING
        # ----------------------------------------------

        sql_assignment_match = sql_assignment_pattern.search(line)

        if pending_sql_variable is not None:
            pending_sql_parts.append(line)

            pending_sql_depth += (
                line.count("(") - line.count(")")
            )

            if pending_sql_depth <= 0:
                complete_sql_expression = " ".join(
                    pending_sql_parts
                )

                if (
                    sql_keyword_pattern.search(complete_sql_expression)
                    and dynamic_sql_expression_pattern.search(
                        complete_sql_expression
                    )
                ):
                    dynamic_sql_variables.add(
                        pending_sql_variable
                    )
                    sql_assignment_candidates[pending_sql_variable] = (
                        pending_sql_start_line or line_number
                    )
                else:
                    dynamic_sql_variables.discard(
                        pending_sql_variable
                    )
                    sql_assignment_candidates.pop(
                        pending_sql_variable, None
                    )

                pending_sql_variable = None
                pending_sql_parts = []
                pending_sql_depth = 0
                pending_sql_start_line = None

        elif sql_assignment_match:
            variable_name = sql_assignment_match.group(1)
            assigned_value = sql_assignment_match.group(2)

            if (
                assigned_value.strip().startswith("(")
                and assigned_value.count("(")
                > assigned_value.count(")")
            ):
                pending_sql_variable = variable_name
                pending_sql_parts = [assigned_value]
                pending_sql_start_line = line_number

                pending_sql_depth = (
                    assigned_value.count("(")
                    - assigned_value.count(")")
                )

            elif (
                sql_keyword_pattern.search(assigned_value)
                and dynamic_sql_expression_pattern.search(
                    assigned_value
                )
            ):
                dynamic_sql_variables.add(variable_name)
                sql_assignment_candidates[variable_name] = line_number

            else:
                dynamic_sql_variables.discard(variable_name)
                sql_assignment_candidates.pop(variable_name, None)

        # ----------------------------------------------
        # 1. HARDCODED CREDENTIALS
        # ----------------------------------------------

        secret_match = secret_pattern.search(line)

        if secret_match:
            variable_name = secret_match.group(1)
            secret_value = secret_match.group(3).strip()

            if (
                sensitive_variable_pattern.search(variable_name)
                and not is_placeholder_secret(secret_value)
            ):
                add_finding(
                    findings,
                    line_number,
                    "SECURITY-SECRET-001",
                    "Hardcoded Credentials",
                    "high",
                    "A password, secret, API key, or token appears "
                    "to be hardcoded in the source code.",
                    "Move credentials into environment variables "
                    "or a secure secrets manager. Rotate exposed credentials."
                )

        # ----------------------------------------------
        # 2. UNSAFE EVAL
        # ----------------------------------------------

        if eval_pattern.search(line):
            add_finding(
                findings,
                line_number,
                "SECURITY-EVAL-001",
                "Code Injection",
                "high",
                "The code uses eval(), which can execute dynamically "
                "provided code.",
                "Avoid eval(). Use safe parsing or explicitly "
                "supported operations instead."
            )

        # ----------------------------------------------
        # 3. POSSIBLE SQL INJECTION
        # ----------------------------------------------

        if sql_execution_pattern.search(line):

            has_inline_sql_statement = bool(
                sql_keyword_pattern.search(line)
            )

            has_inline_dynamic_sql = bool(
                dynamic_sql_expression_pattern.search(line)
            )

            executed_variable_match = re.search(
                r"\b(?:execute|executemany|query)\s*"
                r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\b",
                line,
                re.IGNORECASE
            )

            executes_dynamic_sql_variable = bool(
                executed_variable_match
                and executed_variable_match.group(1)
                in dynamic_sql_variables
            )

            if executes_dynamic_sql_variable:
                executed_dynamic_sql_variables.add(
                    executed_variable_match.group(1)
                )

            if (
                has_inline_sql_statement and has_inline_dynamic_sql
            ) or executes_dynamic_sql_variable:

                add_finding(
                    findings,
                    line_number,
                    "SECURITY-SQL-001",
                    "SQL Injection",
                    "high",
                    "A SQL execution call appears to combine "
                    "a SQL statement with dynamically constructed input.",
                    "Use parameterized queries or prepared statements. "
                    "Do not concatenate untrusted input into SQL."
                )

        # ----------------------------------------------
        # 4. CROSS-SITE SCRIPTING
        # ----------------------------------------------

        for pattern, rule_id, message in xss_patterns:
            if pattern.search(line):
                add_finding(
                    findings,
                    line_number,
                    rule_id,
                    "Cross-Site Scripting (XSS)",
                    "high",
                    message,
                    "Avoid inserting untrusted content as HTML. "
                    "Use textContent or properly sanitize and validate HTML."
                )

        # ----------------------------------------------
        # 5. INSECURE HTTP URLS
        # ----------------------------------------------

        for url_match in insecure_http_pattern.finditer(line):
            url = url_match.group(0).lower()

            if url.startswith("http://"):
                if not re.search(
                    r"http://(?:localhost|127\.0\.0\.1)(?::|/|$)",
                    url
                ):
                    add_finding(
                        findings,
                        line_number,
                        "SECURITY-HTTP-001",
                        "Insecure Communication",
                        "medium",
                        "An external HTTP URL is present. "
                        "HTTP does not encrypt communication.",
                        "Use HTTPS for external services and APIs."
                    )
                    break

        # ----------------------------------------------
        # 6. SENSITIVE INFORMATION IN LOGS
        # ----------------------------------------------

        is_logging_statement = bool(
            sensitive_logging_pattern.search(line)
        )

        contains_sensitive_word = bool(
            sensitive_word_pattern.search(line)
        )

        references_sensitive_variable = any(
            re.search(
                r"\b" + re.escape(variable) + r"\b",
                line
            )
            for variable in sensitive_variables
        )

        if (
            is_logging_statement
            and (
                contains_sensitive_word
                or references_sensitive_variable
            )
        ):
            add_finding(
                findings,
                line_number,
                "SECURITY-LOG-001",
                "Sensitive Information Exposure",
                "medium",
                "A logging or printing statement appears to "
                "expose a password, token, secret, or API key.",
                "Do not log credentials or authentication tokens. "
                "Remove sensitive values from application logs."
            )

        # ----------------------------------------------
        # 7. POSSIBLE PATH TRAVERSAL
        # ----------------------------------------------

        has_file_access = bool(
            file_access_pattern.search(line)
        )

        has_path_join = bool(
            path_join_pattern.search(line)
        )

        has_user_path = bool(
            path_variable_pattern.search(line)
        )

        has_traversal = bool(
            traversal_pattern.search(line)
        )

        if (
            (has_file_access or has_path_join)
            and (has_user_path or has_traversal)
        ):
            add_finding(
                findings,
                line_number,
                "SECURITY-PATH-001",
                "Path Traversal",
                "high",
                "A file operation or path construction may use "
                "a user-controlled file path.",
                "Validate file paths, resolve them against an "
                "approved base directory, and prevent access outside it."
            )

        # ----------------------------------------------
        # 8. POSSIBLE COMMAND INJECTION
        # ----------------------------------------------

        has_dynamic_command = bool(
            dynamic_command_pattern.search(line)
        )

        is_python_command = bool(
            python_command_pattern.search(line)
        )

        is_javascript_command = bool(
            javascript_command_pattern.search(line)
        )

        uses_shell_true = bool(
            shell_true_pattern.search(line)
        )

        uses_python_shell_api = bool(
            re.search(
                r"\b(?:os\.system|os\.popen)\s*\(",
                line
            )
        )

        risky_python_command = (
            is_python_command
            and has_dynamic_command
            and (
                uses_shell_true
                or uses_python_shell_api
            )
        )

        risky_javascript_command = (
            is_javascript_command
            and has_dynamic_command
        )

        if risky_python_command or risky_javascript_command:
            add_finding(
                findings,
                line_number,
                "SECURITY-CMD-001",
                "Command Injection",
                "high",
                "A shell command appears to use dynamically "
                "constructed or potentially untrusted input.",
                "Avoid passing untrusted input to shell commands. "
                "Prefer argument arrays with shell=False in Python "
                "and safer process APIs in JavaScript."
            )

        # ----------------------------------------------
        # 9. WEAK CRYPTOGRAPHY
        # ----------------------------------------------

        if weak_crypto_pattern.search(line):
            add_finding(
                findings,
                line_number,
                "SECURITY-CRYPTO-001",
                "Weak Cryptography",
                "medium",
                "MD5 or SHA-1 appears to be used for hashing. "
                "These algorithms are unsuitable for security-sensitive "
                "hashing.",
                "Use SHA-256 or a stronger modern hash for general "
                "integrity needs. Use Argon2, bcrypt, or scrypt "
                "for password storage."
            )

        # ----------------------------------------------
        # 10. INSECURE DESERIALIZATION
        # ----------------------------------------------

        if pickle_pattern.search(line):
            add_finding(
                findings,
                line_number,
                "SECURITY-DESERIAL-001",
                "Insecure Deserialization",
                "high",
                "Python pickle deserialization can execute code "
                "when processing untrusted data.",
                "Do not deserialize untrusted pickle data. "
                "Use a safer data format such as JSON."
            )

        if yaml_load_pattern.search(line):
            has_safe_loader = bool(
                yaml_safe_loader_pattern.search(line)
            )

            if not has_safe_loader:
                add_finding(
                    findings,
                    line_number,
                    "SECURITY-DESERIAL-002",
                    "Insecure Deserialization",
                    "high",
                    "yaml.load() may be unsafe when processing "
                    "untrusted YAML data.",
                    "Use yaml.safe_load() or explicitly configure "
                    "a safe YAML loader."
                )

        # ----------------------------------------------
        # 11. SERVER-SIDE REQUEST FORGERY (SSRF)
        # ----------------------------------------------

        ssrf_request_match = ssrf_request_pattern.search(line)

        if ssrf_request_match:
            ssrf_argument_match = ssrf_argument_pattern.search(line)

            if ssrf_argument_match:
                url_variable = ssrf_argument_match.group(1)

                if url_variable in untrusted_url_variables:
                    add_finding(
                        findings,
                        line_number,
                        "SECURITY-SSRF-001",
                        "Server-Side Request Forgery (SSRF)",
                        "high",
                        "An HTTP request appears to use a URL "
                        "obtained from untrusted user input.",
                        "Validate URLs against an allowlist of trusted "
                        "hosts. Block private, loopback, and link-local "
                        "IP addresses, and validate resolved IP addresses "
                        "before making outbound requests."
                    )

        # ----------------------------------------------
        # 12. OPEN REDIRECT
        # ----------------------------------------------

        if redirect_call_pattern.search(line):
            direct_untrusted_redirect = bool(
                direct_redirect_source_pattern.search(line)
            )

            redirect_variable_match = re.search(
                r"\b(?:redirect|res\.redirect|response\.redirect)"
                r"\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)",
                line,
                re.IGNORECASE
            )

            uses_untrusted_redirect_variable = bool(
                redirect_variable_match
                and redirect_variable_match.group(1)
                in untrusted_redirect_variables
            )

            if (
                direct_untrusted_redirect
                or uses_untrusted_redirect_variable
            ):
                add_finding(
                    findings,
                    line_number,
                    "SECURITY-REDIRECT-001",
                    "Open Redirect",
                    "medium",
                    "A redirect appears to use a destination "
                    "obtained from untrusted user input.",
                    "Validate redirect destinations against an allowlist "
                    "of trusted paths or hosts. Prefer fixed relative "
                    "redirect destinations."
                )

    # Report dynamically constructed SQL even when the current function
    # returns the query instead of executing it in the same source file.
    # When the query is executed in this file, the execution-site finding
    # above is more useful, so avoid reporting the same flow twice.
    for variable_name, assignment_line in sql_assignment_candidates.items():
        if variable_name in executed_dynamic_sql_variables:
            continue

        add_finding(
            findings,
            assignment_line,
            "SECURITY-SQL-001",
            "SQL Injection",
            "high",
            "A SQL statement appears to be dynamically constructed using "
            "string concatenation, formatting, or interpolation.",
            "Use parameterized queries or prepared statements. "
            "Do not concatenate untrusted input into SQL."
        )

    scan_xxe_issues(code, normalized_language, findings)
    scan_ssti_issues(code, normalized_language, findings)

    findings.sort(
        key=lambda finding: (
            finding["line"],
            finding["rule_id"]
        )
    )

    return findings

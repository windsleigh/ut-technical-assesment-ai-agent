"""Pure analysis logic for HTTP security headers.

This module has no web-framework dependencies so the scoring rules can be unit
tested directly. Each check returns ``(status, points, detail)`` and the
weights are chosen to sum to 100, so the final score reads as a percentage.
"""

from __future__ import annotations

from collections.abc import Callable

from .models import AnalysisResult, HeaderFinding

# A check evaluates a header value (or None when absent) into status/points/detail.
Check = Callable[[str | None], tuple[str, float, str]]

# Minimum HSTS lifetime we consider "strong" (180 days), a common baseline.
HSTS_MIN_MAX_AGE = 15_552_000

# Referrer-Policy values that avoid leaking full URLs cross-origin.
STRONG_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}

# Headers whose mere presence leaks implementation detail to attackers.
INFO_DISCLOSURE_HEADERS = ("Server", "X-Powered-By")
INFO_DISCLOSURE_PENALTY = 5.0


def _eval_csp(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return ("missing", 0.0, "No Content-Security-Policy; relies on browser defaults against XSS/injection.")
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
        return ("warning", 18.0, "Present but allows unsafe-inline/unsafe-eval, which weakens XSS protection.")
    return ("ok", 25.0, "Policy present with no obvious unsafe-* directives.")


def _eval_hsts(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return ("missing", 0.0, "Not set; browsers will not force HTTPS for this host.")
    lowered = value.lower()
    max_age: int | None = None
    for directive in lowered.split(";"):
        directive = directive.strip()
        if directive.startswith("max-age="):
            try:
                max_age = int(directive.split("=", 1)[1])
            except ValueError:
                max_age = None
    if max_age is None:
        return ("warning", 10.0, "Present but missing a valid max-age directive.")
    if max_age < HSTS_MIN_MAX_AGE:
        return ("warning", 12.0, f"max-age={max_age} is below the recommended {HSTS_MIN_MAX_AGE} (180 days).")
    if "includesubdomains" not in lowered:
        return ("warning", 16.0, f"max-age={max_age} is strong; consider adding includeSubDomains.")
    return ("ok", 20.0, f"max-age={max_age} with includeSubDomains.")


def _eval_x_content_type_options(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return ("missing", 0.0, "Missing; browsers may MIME-sniff responses.")
    if value.strip().lower() == "nosniff":
        return ("ok", 15.0, "nosniff is set.")
    return ("warning", 5.0, f"Unexpected value '{value}'; expected 'nosniff'.")


def _eval_x_frame_options(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return (
            "missing",
            0.0,
            "Missing; page may be framed (clickjacking). CSP frame-ancestors is the modern equivalent.",
        )
    if value.strip().lower() in {"deny", "sameorigin"}:
        return ("ok", 15.0, f"{value} is set.")
    return ("warning", 7.0, f"Unexpected value '{value}'; expected DENY or SAMEORIGIN.")


def _eval_referrer_policy(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return ("missing", 0.0, "Missing; default behavior may leak full URLs in the Referer header.")
    if value.strip().lower() in STRONG_REFERRER_POLICIES:
        return ("ok", 15.0, f"{value} is a privacy-preserving policy.")
    return ("warning", 7.0, f"'{value}' is weak or unrecognized.")


def _eval_permissions_policy(value: str | None) -> tuple[str, float, str]:
    if value is None:
        return ("missing", 0.0, "Missing; powerful browser features (camera, geolocation, ...) are not restricted.")
    return ("ok", 10.0, "Policy present.")


# Header name, weight (max points), and evaluator. Weights sum to 100.
CHECKS: list[tuple[str, float, Check]] = [
    ("Content-Security-Policy", 25.0, _eval_csp),
    ("Strict-Transport-Security", 20.0, _eval_hsts),
    ("X-Content-Type-Options", 15.0, _eval_x_content_type_options),
    ("X-Frame-Options", 15.0, _eval_x_frame_options),
    ("Referrer-Policy", 15.0, _eval_referrer_policy),
    ("Permissions-Policy", 10.0, _eval_permissions_policy),
]


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def analyze_headers(headers: dict[str, str]) -> AnalysisResult:
    """Score a set of HTTP response headers against security best practices.

    Header names are matched case-insensitively, per RFC 9110.
    """
    normalized = {name.lower(): value for name, value in headers.items()}

    findings: list[HeaderFinding] = []
    total = 0.0
    max_total = 0.0
    for name, weight, check in CHECKS:
        value = normalized.get(name.lower())
        status, points, detail = check(value)
        findings.append(
            HeaderFinding(
                header=name,
                present=value is not None,
                status=status,
                points=points,
                max_points=weight,
                detail=detail,
            )
        )
        total += points
        max_total += weight

    notes: list[str] = []
    for header in INFO_DISCLOSURE_HEADERS:
        value = normalized.get(header.lower())
        if value is not None:
            total = max(0.0, total - INFO_DISCLOSURE_PENALTY)
            notes.append(
                f"{header} header ('{value}') discloses implementation details; "
                f"consider removing it. (-{INFO_DISCLOSURE_PENALTY:g})"
            )

    score = round(total, 1)
    return AnalysisResult(
        score=score,
        max_score=round(max_total, 1),
        grade=_grade(score),
        findings=findings,
        notes=notes,
    )


def parse_raw_headers(raw: str) -> dict[str, str]:
    """Parse a raw header block (e.g. ``curl -sI`` output) into a name->value map.

    The HTTP status line and blank/malformed lines are ignored.
    """
    headers: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.upper().startswith("HTTP/") or ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip()
        if name:
            headers[name] = value.strip()
    return headers

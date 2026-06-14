"""Unit tests for the pure analyzer logic."""

from __future__ import annotations

from headers_analyzer.analyzer import analyze_headers, parse_raw_headers

# A header set that satisfies every check at full marks.
STRONG_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=()",
}


def test_strong_headers_score_full_marks() -> None:
    result = analyze_headers(STRONG_HEADERS)
    assert result.score == 100.0
    assert result.max_score == 100.0
    assert result.grade == "A"
    assert all(finding.status == "ok" for finding in result.findings)
    assert result.notes == []


def test_no_headers_scores_zero() -> None:
    result = analyze_headers({})
    assert result.score == 0.0
    assert result.grade == "F"
    assert all(finding.status == "missing" for finding in result.findings)
    assert all(finding.present is False for finding in result.findings)


def test_header_matching_is_case_insensitive() -> None:
    lower_cased = {name.lower(): value for name, value in STRONG_HEADERS.items()}
    result = analyze_headers(lower_cased)
    assert result.score == 100.0
    assert result.grade == "A"


def test_hsts_short_max_age_is_warning() -> None:
    result = analyze_headers({"Strict-Transport-Security": "max-age=100"})
    hsts = next(f for f in result.findings if f.header == "Strict-Transport-Security")
    assert hsts.status == "warning"
    assert hsts.points < hsts.max_points


def test_hsts_missing_includesubdomains_is_partial() -> None:
    result = analyze_headers({"Strict-Transport-Security": "max-age=63072000"})
    hsts = next(f for f in result.findings if f.header == "Strict-Transport-Security")
    assert hsts.status == "warning"
    assert hsts.points == 16.0


def test_csp_with_unsafe_inline_is_penalized() -> None:
    result = analyze_headers({"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"})
    csp = next(f for f in result.findings if f.header == "Content-Security-Policy")
    assert csp.status == "warning"
    assert csp.points == 18.0


def test_x_content_type_options_must_be_nosniff() -> None:
    result = analyze_headers({"X-Content-Type-Options": "wrong"})
    finding = next(f for f in result.findings if f.header == "X-Content-Type-Options")
    assert finding.status == "warning"
    assert finding.present is True


def test_info_disclosure_header_applies_penalty() -> None:
    headers = dict(STRONG_HEADERS)
    headers["Server"] = "nginx/1.21.0"
    result = analyze_headers(headers)
    assert result.score == 95.0  # 100 - 5 penalty
    assert any("Server" in note for note in result.notes)


def test_score_never_goes_negative() -> None:
    result = analyze_headers({"Server": "nginx", "X-Powered-By": "PHP/8.0"})
    assert result.score == 0.0
    assert result.grade == "F"


def test_grade_boundaries() -> None:
    # Drop only Permissions-Policy (10 pts) -> 90 -> grade A boundary.
    headers = {k: v for k, v in STRONG_HEADERS.items() if k != "Permissions-Policy"}
    result = analyze_headers(headers)
    assert result.score == 90.0
    assert result.grade == "A"


def test_parse_raw_headers_skips_status_and_blank_lines() -> None:
    raw = """HTTP/2 200
content-type: text/html
strict-transport-security: max-age=63072000

invalid-line-without-colon
x-frame-options: DENY
"""
    parsed = parse_raw_headers(raw)
    assert parsed == {
        "content-type": "text/html",
        "strict-transport-security": "max-age=63072000",
        "x-frame-options": "DENY",
    }

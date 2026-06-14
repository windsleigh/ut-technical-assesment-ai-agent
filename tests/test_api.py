"""API-level tests using FastAPI's TestClient."""

from __future__ import annotations

from fastapi.testclient import TestClient

from headers_analyzer.main import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_root_reports_version() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["service"] == "HTTP Security Headers Analyzer"


def test_analyze_endpoint_returns_grade() -> None:
    payload = {
        "headers": {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
    }
    response = client.post("/analyze", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["score"] == 100.0
    assert body["grade"] == "A"
    assert len(body["findings"]) == 6


def test_analyze_empty_headers_is_grade_f() -> None:
    response = client.post("/analyze", json={"headers": {}})
    assert response.status_code == 200
    assert response.json()["grade"] == "F"


def test_analyze_raw_endpoint() -> None:
    raw = "HTTP/2 200\nx-content-type-options: nosniff\nx-frame-options: SAMEORIGIN\n"
    response = client.post("/analyze/raw", json={"raw": raw})
    assert response.status_code == 200
    body = response.json()
    present = {f["header"] for f in body["findings"] if f["present"]}
    assert present == {"X-Content-Type-Options", "X-Frame-Options"}


def test_analyze_rejects_malformed_body() -> None:
    response = client.post("/analyze", json={"headers": "not-an-object"})
    assert response.status_code == 422

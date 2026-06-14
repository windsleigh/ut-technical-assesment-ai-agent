"""FastAPI application exposing the security-headers analyzer."""

from __future__ import annotations

from fastapi import FastAPI

from . import __version__
from .analyzer import analyze_headers, parse_raw_headers
from .models import AnalysisResult, AnalyzeRequest, RawAnalyzeRequest

app = FastAPI(
    title="HTTP Security Headers Analyzer",
    version=__version__,
    description=(
        "Grades a set of HTTP response headers against common security best "
        "practices (CSP, HSTS, X-Content-Type-Options, and more)."
    ),
)


@app.get("/health", tags=["meta"], summary="Liveness probe")
def health() -> dict[str, str]:
    """Return a simple OK payload for health checks and load balancers."""
    return {"status": "ok"}


@app.get("/", tags=["meta"], summary="Service information")
def root() -> dict[str, str]:
    """Return basic service metadata and pointers to the docs."""
    return {
        "service": "HTTP Security Headers Analyzer",
        "version": __version__,
        "docs": "/docs",
        "analyze": "POST /analyze or POST /analyze/raw",
    }


@app.post("/analyze", response_model=AnalysisResult, tags=["analyze"], summary="Analyze a header map")
def analyze(request: AnalyzeRequest) -> AnalysisResult:
    """Analyze headers provided as a JSON name -> value object."""
    return analyze_headers(request.headers)


@app.post(
    "/analyze/raw",
    response_model=AnalysisResult,
    tags=["analyze"],
    summary="Analyze a raw header block",
)
def analyze_raw(request: RawAnalyzeRequest) -> AnalysisResult:
    """Analyze headers pasted as raw text (e.g. ``curl -sI`` output)."""
    return analyze_headers(parse_raw_headers(request.raw))

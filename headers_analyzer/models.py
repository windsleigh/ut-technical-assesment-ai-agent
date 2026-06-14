"""Pydantic models for requests and analysis results.

Keeping the schema in one module lets the pure analyzer and the API layer
share the same typed contract.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    """Request body for ``POST /analyze`` (header name -> value)."""

    headers: dict[str, str] = Field(
        default_factory=dict,
        description="HTTP response headers to evaluate, as a name -> value map.",
        examples=[{"Strict-Transport-Security": "max-age=63072000; includeSubDomains"}],
    )


class RawAnalyzeRequest(BaseModel):
    """Request body for ``POST /analyze/raw``.

    Accepts a raw header block, e.g. the output of ``curl -sI https://example.com``.
    """

    raw: str = Field(
        ...,
        description="Raw response headers, one 'Name: Value' per line.",
        examples=["HTTP/2 200\nstrict-transport-security: max-age=63072000\n"],
    )


class HeaderFinding(BaseModel):
    """Result of evaluating a single security header."""

    header: str
    present: bool
    status: str = Field(description="One of: ok, warning, missing.")
    points: float
    max_points: float
    detail: str


class AnalysisResult(BaseModel):
    """Overall analysis: a 0-100 score, a letter grade, and per-header findings."""

    score: float = Field(description="Weighted score from 0 to 100.")
    max_score: float
    grade: str = Field(description="Letter grade A-F derived from the score.")
    findings: list[HeaderFinding]
    notes: list[str] = Field(
        default_factory=list,
        description="Additional observations, e.g. information-disclosure headers.",
    )

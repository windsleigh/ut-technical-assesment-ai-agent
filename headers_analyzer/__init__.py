"""HTTP Security Headers Analyzer.

A small, self-contained FastAPI service that grades a set of HTTP response
headers against common security best practices. It performs no outbound
network calls, which keeps it easy to test deterministically in CI.
"""

__version__ = "0.1.0"

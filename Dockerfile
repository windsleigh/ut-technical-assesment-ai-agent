# syntax=docker/dockerfile:1

# ---- Build stage -----------------------------------------------------------
# Install dependencies into an isolated virtualenv so the final image carries
# only what it needs to run (no build tooling, no caches).
FROM python:3.14-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Copy only what is needed to build the package, then install it.
COPY pyproject.toml README.md ./
COPY headers_analyzer ./headers_analyzer
RUN pip install .

# ---- Runtime stage ---------------------------------------------------------
# A minimal runtime that runs as an unprivileged user.
FROM python:3.14-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Create a non-root user to run the application.
RUN useradd --create-home --uid 10001 appuser

COPY --from=builder /opt/venv /opt/venv

USER appuser
WORKDIR /home/appuser

EXPOSE 8000

# Lightweight container healthcheck against the liveness endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"

CMD ["uvicorn", "headers_analyzer.main:app", "--host", "0.0.0.0", "--port", "8000"]

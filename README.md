# HTTP Security Headers Analyzer

[![CI](https://github.com/windsleigh/ut-technical-assesment/actions/workflows/ci.yml/badge.svg)](https://github.com/windsleigh/ut-technical-assesment/actions/workflows/ci.yml)
[![CD](https://github.com/windsleigh/ut-technical-assesment/actions/workflows/cd.yml/badge.svg)](https://github.com/windsleigh/ut-technical-assesment/actions/workflows/cd.yml)

A small FastAPI service that grades a set of HTTP response headers against
common security best practices and returns a 0–100 score, a letter grade, and
per-header findings. It exists mainly to give a **security-focused CI/CD
pipeline** something real to test, build, scan, and deploy.

> **Why this app?** It is intentionally small but genuinely useful for an
> Information Security team, and it does **no outbound network calls** — you
> hand it headers, it scores them. That makes its behavior deterministic and
> trivial to test in CI, which keeps the focus on the pipeline.

---

## Contents

- [What it does](#what-it-does)
- [Quick start (local)](#quick-start-local)
- [API](#api)
- [Run with Docker](#run-with-docker)
- [The CI/CD pipeline](#the-cicd-pipeline)
- [Security choices & reasoning](#security-choices--reasoning)
- [Repository hardening (what I'd configure beyond the workflows)](#repository-hardening-what-id-configure-beyond-the-workflows)
- [Looking ahead / deliberately out of scope](#looking-ahead--deliberately-out-of-scope)
- [Project layout](#project-layout)

---

## What it does

Given a map of HTTP response headers, the analyzer scores six headers that
materially affect a site's security posture, with weights that sum to 100:

| Header | Weight | What it mitigates |
| --- | --- | --- |
| `Content-Security-Policy` | 25 | XSS / content injection |
| `Strict-Transport-Security` | 20 | Protocol downgrade / SSL stripping |
| `X-Content-Type-Options` | 15 | MIME sniffing |
| `X-Frame-Options` | 15 | Clickjacking |
| `Referrer-Policy` | 15 | URL / referrer leakage |
| `Permissions-Policy` | 10 | Abuse of powerful browser features |

It also flags **information-disclosure** headers (`Server`, `X-Powered-By`)
and applies a small penalty for each, since advertising your stack helps
attackers. Header names are matched case-insensitively (per RFC 9110), and a
few values get partial credit (e.g. an HSTS header with a short `max-age` or
without `includeSubDomains`).

## Quick start (local)

Requires Python 3.11+.

```bash
# 1. Create a virtual environment and install (runtime + dev tools)
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 2. Run the quality gate exactly as CI does
ruff check .
ruff format --check .
pytest

# 3. Serve the API (interactive docs at http://127.0.0.1:8000/docs)
uvicorn headers_analyzer.main:app --reload
```

## API

| Method & path | Purpose |
| --- | --- |
| `GET /health` | Liveness probe (`{"status": "ok"}`) |
| `GET /` | Service metadata |
| `POST /analyze` | Analyze a JSON map of headers |
| `POST /analyze/raw` | Analyze a raw header block (e.g. `curl -sI` output) |
| `GET /docs` | Auto-generated OpenAPI / Swagger UI |

```bash
# Analyze a header map
curl -s localhost:8000/analyze -H 'content-type: application/json' -d '{
  "headers": {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff"
  }
}' | python -m json.tool

# Or pipe raw headers straight from curl (jq builds the JSON body)
curl -sI https://example.com | jq -Rs '{raw: .}' | \
  curl -s localhost:8000/analyze/raw -H 'content-type: application/json' --data-binary @-
```

## Run with Docker

The published image is multi-stage, runs as a **non-root user**, and ships only
a virtualenv on top of `python:3.12-slim` (no build tooling in the final layer).

```bash
# Build locally
docker build -t headers-analyzer:local .
docker run --rm -p 8000:8000 headers-analyzer:local

# …or pull the image published by the pipeline (once the package is public)
docker pull ghcr.io/windsleigh/ut-technical-assesment:latest
```

## The CI/CD pipeline

Two workflows, each scoped to least-privilege permissions. You can see real
runs in the [**Actions** tab](https://github.com/windsleigh/ut-technical-assesment/actions).

### `ci.yml` — fast feedback (test)

Runs on every push and pull request:

1. **Lint** — `ruff check` catches bugs and style issues.
2. **Format check** — `ruff format --check` keeps the diff clean.
3. **Test** — `pytest` runs the unit + API tests.

Permissions are `contents: read` only, and pip downloads are cached.

### `cd.yml` — build, **secure**, deploy

Runs on branch pushes (except Dependabot branches, which lack registry-write
access), version tags (`v*.*.*`), and manual dispatch:

1. **Log in** to GHCR using the short-lived `GITHUB_TOKEN`.
2. **Derive tags/labels** with `docker/metadata-action` (`latest` is applied
   only on the default branch; every build also gets a commit-SHA tag).
3. **Build** the image and load it into the local Docker daemon.
4. **Scan** the built image with **Trivy** — the pipeline **fails on fixable
   HIGH/CRITICAL vulnerabilities** before anything is published.
5. **Publish** to `ghcr.io/windsleigh/ut-technical-assesment` (the rebuild is
   layer-cached, so it is effectively instant).

```
push ──► build image ──► Trivy scan ──► (pass) ──► publish to GHCR
                              └────────► (fail) ──► stop, nothing published
```

The key property is ordering: **scan before publish**, so a vulnerable image
never reaches the registry.

## Security choices & reasoning

This challenge asked for *a small, clean pipeline with sound choices* rather
than a sprawling one, so I deliberately chose **one strong, well-placed
security gate** instead of stacking every available scanner:

- **Container image scanning with Trivy.** The deliverable is a container, so
  the highest-signal single control is scanning that exact artifact for known
  OS and library CVEs *before* it is published. I use `ignore-unfixed: true`
  so the gate blocks on vulnerabilities I can actually act on (a fix exists),
  which keeps it meaningful rather than noisy. This gate earned its keep during
  development: it caught **CVE-2024-47874** (a HIGH-severity DoS in `starlette`,
  a transitive FastAPI dependency) and blocked the publish until I pinned the
  patched version — the feedback loop working end to end.
- **Least-privilege `GITHUB_TOKEN`.** Each workflow declares the minimum
  `permissions` it needs (`contents: read` for CI; `contents: read` +
  `packages: write` for CD). This is free and limits blast radius if a step or
  a dependency is compromised.
- **A minimal, non-root container.** Multi-stage build, `python:3.12-slim`
  base, a dedicated unprivileged user, and a small `.dockerignore` to keep the
  build context (and the attack surface) small.
- **Pinned dependencies + Dependabot.** Runtime/dev dependencies are pinned to
  exact versions for reproducible, auditable builds, and `.github/dependabot.yml`
  opens weekly PRs for `pip`, GitHub Actions, and the Docker base image so the
  pins stay current instead of going stale.
- **Deterministic app = trustworthy tests.** Because the app makes no network
  calls, the test suite is a reliable gate rather than a flaky one.

## Repository hardening (what I'd configure beyond the workflows)

The pipeline is only half the story; several of these are **repository
settings**, not workflow code:

- **Branch protection on `main`:** require the CI checks to pass, require PR
  review, and disallow force-pushes.
- **GitHub-native scanning** (free on public repos): enable **CodeQL** code
  scanning, **secret scanning** + push protection, and **Dependabot security
  alerts**. I'd surface Trivy results in the Security tab by uploading SARIF
  (`security-events: write`).
- **Pin third-party actions to a commit SHA** rather than a tag, so a hijacked
  tag can't change what runs (I used readable major-version tags here for
  clarity and let Dependabot manage them — see the trade-off below).
- **Restrict who can publish:** in production, scope CD publishing to `main`
  and tags only, run build+scan on PRs *without* publishing, and require
  approval for deployment environments.
- **Restrict the default `GITHUB_TOKEN`** at the org/repo level to read-only,
  granting elevated scopes per-workflow as done here.

## Looking ahead / deliberately out of scope

Things I would add with more time or before calling this production-ready:

- **Supply-chain attestation:** generate an **SBOM** (Syft/Trivy), sign the
  image with **Cosign** (keyless via OIDC), and emit **SLSA build provenance**
  so consumers can verify what they pull.
- **Broaden the scanners:** add SAST (CodeQL), secret scanning (Gitleaks), and
  dependency review on PRs — uploading SARIF so findings land in the Security
  tab. I scoped to a single Trivy gate on purpose for this exercise.
- **Tighter trigger model:** publish only from `main`/tags; PRs build + scan
  but never push (the current "build/scan/publish on any branch" is convenient
  for demonstrating the pipeline, not what I'd ship).
- **Hash-pinned, reproducible installs:** `pip-tools`/`uv` lockfiles with
  `--require-hashes`, and a digest-pinned base image.
- **Multi-arch images** (`linux/amd64` + `linux/arm64`) and a real deployment
  target with health-gated rollout.
- **Runtime hardening:** read-only root filesystem, dropped Linux capabilities,
  and resource limits in whatever orchestrator runs it.

## Project layout

```
.
├── headers_analyzer/        # application package
│   ├── analyzer.py          # pure scoring logic (no web deps → easy to test)
│   ├── main.py              # FastAPI app and endpoints
│   └── models.py            # pydantic request/response models
├── tests/                   # pytest unit + API tests
├── .github/
│   ├── workflows/ci.yml     # lint + format + test
│   ├── workflows/cd.yml     # build → Trivy scan → publish to GHCR
│   └── dependabot.yml       # weekly dependency/action/base-image updates
├── Dockerfile               # multi-stage, non-root runtime image
├── pyproject.toml           # deps (pinned), ruff + pytest config
└── README.md
```

## License

[MIT](./LICENSE)

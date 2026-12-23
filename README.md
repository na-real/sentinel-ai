# Sentinel AI (`sec-review`)

A modular AI Security & Code Review Platform built with a **Core Engine + Thin Adapters** architecture.

## Project Structure

- `src/sec_review/schemas/` — Canonical Pydantic data contracts (`Finding`, `ScanReport`)
- `src/sec_review/ingestion/` — Safe file discovery and untrusted-code boundary guards
- `src/sec_review/parsing/` — AST parsing layer (parse once, analyze with many rules)
- `src/sec_review/rules/` — Deterministic security detectors (secrets & Python sinks)
- `src/sec_review/engine/` — Orchestration pipeline (`ingest -> parse -> rules -> report`)
- `src/sec_review/api/` — FastAPI thin adapter (fail-closed auth, rate limiting, size caps)
- `src/sec_review/cli/` — CLI thin adapter (`sec-review`)
- `src/sec_review/reporting/` — Text, versioned JSON (`1.0.0`), and SARIF 2.1.0 formatters
- `tests/` — Automated unit & integration tests

## DevSecOps CI/CD & Supply Chain

- **CI (`.github/workflows/ci.yml`):** Runs Ruff, `pytest`, wheel/sdist build, and isolated CLI SARIF smoke tests across Python `3.11`–`3.13` (Ubuntu) and `3.13` (Windows).
- **Security & Supply Chain (`.github/workflows/security.yml`):**
  - Runs Gitleaks secret scanning, Bandit SAST, `pip-audit` on runtime dependencies, CycloneDX runtime SBOM generation (`sentinel-ai-runtime-sbom.cdx.json`), and Sentinel AI self-scanning (`--format sarif --fail-on high`).
  - **Exit-code handling:** Codes `2` and `3` fail immediately as execution errors; code `1` preserves and validates `sentinel-self.sarif` for artifact/Code Scanning visibility while enforcing the security gate.
  - **Fork PR isolation:** Uses `pull_request` (never `pull_request_target`) with read-only permissions and zero secret/SARIF-upload access on PRs.
  - **Immutable pinning:** All GitHub Actions are pinned to verified 40-character commit SHAs and maintained via `.github/dependabot.yml`.

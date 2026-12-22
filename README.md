# Sentinel AI (`sec-review`)

A modular AI Security & Code Review Platform built with a **Core Engine + Thin Adapters** architecture.

## Project Structure

- `src/sec_review/schemas/` — Canonical Pydantic data contracts (`Finding`, `ScanReport`)
- `src/sec_review/ingestion/` — Safe file discovery and untrusted-code boundary guards
- `src/sec_review/parsing/` — AST parsing layer (parse once, analyze with many rules)
- `src/sec_review/rules/` — Deterministic security detectors (secrets & Python sinks)
- `src/sec_review/engine/` — Orchestration pipeline (`ingest -> parse -> rules -> report`)
- `src/sec_review/api/` — FastAPI thin adapter
- `src/sec_review/cli/` — CLI thin adapter
- `tests/` — Automated unit & integration tests

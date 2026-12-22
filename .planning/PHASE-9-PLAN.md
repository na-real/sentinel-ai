# Phase 9: DevSecOps CI/CD & Supply Chain — Implementation Plan (Amended)

- **Status:** Planning amended with resolved decisions — **awaiting explicit approval before implementation**.
- **Dependencies:** Phase 6 (`api/`), Phase 7 (`cli/`), Phase 8 (`reporting/` & SARIF).
- **Requirements Covered:** `REQ-SEC-08`, `REQ-CICD-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Resolved Design Decisions

1. **GitHub Code Scanning (Native SARIF Upload):**
   - `na-real/sentinel-ai` is a public GitHub.com repository, so native GitHub Code Scanning is eligible.
   - `upload-sarif` (`github/codeql-action/upload-sarif`) runs **only** on `push` to `main` and `schedule` (never on `pull_request` / fork PRs), using `category: sentinel-ai-security` and job-scoped `permissions: { contents: read, security-events: write }`.
   - SARIF artifacts are uploaded (`actions/upload-artifact`) even if SARIF upload fails; **`continue-on-error: true` is never used** to hide scanner or upload failures.
2. **CI Tooling Dependencies (Isolated & Pinned):**
   - All CI-only tools (`bandit`, `pip-audit`, `build`, `cyclonedx-bom`, `gitleaks`) stay **out of `pyproject.toml`** in Phase 9.
   - Installed in isolated CI virtualenvs/steps with explicitly pinned versions so runtime dependency auditing and SBOMs remain uncontaminated.

---

## 2. Updated Workflow Architecture & Fork PR Isolation

- **No `pull_request_target`:** All PR checks use `pull_request`, ensuring fork PRs run with read-only `GITHUB_TOKEN`, zero repository secrets, and no SARIF upload.
- **Top-Level Least Privilege:** `ci.yml` sets `permissions: contents: read`; `security.yml` sets `permissions: {}` and grants `contents: read` (and `security-events: write` only on `upload-sarif`) per job.
- **Reliability Controls:** `concurrency` (`cancel-in-progress: true`), `timeout-minutes: 15`, `retention-days: 14`, pinned tool versions, and zero release publishing without a verified release process.

---

## 3. Sentinel AI CLI Exit-Code Handling in CI

In `security.yml`, the self-scan (`sec-review scan src --format sarif --output sentinel-self.sarif --fail-on high`) handles exit codes explicitly:
- **`0` (clean / below `--fail-on high`):** Proceed; verify `sentinel-self.sarif` exists and is valid JSON.
- **`1` (findings ≥ `--fail-on high`):** Preserve `sentinel-self.sarif` for artifact/SARIF upload, then fail the security scan gate after preserving the SARIF artifact (or fail after upload on `main` so findings remain visible in Code Scanning and CI).
- **`2` (invalid input/config) or `3` (engine/runtime crash):** Fail the job **immediately**; never mask `2` or `3` as success and never upload a missing/invalid SARIF file.

---

## 4. SBOM & Dependency Audit Strategy
- **Runtime SBOM (Default):** Built inside a clean, isolated virtualenv installing **only** runtime dependencies (`pip install .`), excluding `[dev]` and CI tools, and exported via pinned `cyclonedx-bom` (`sentinel-ai-runtime-sbom.cdx.json`, retained 14 days).
- **Development Tooling Inventory:** Kept separate from the runtime SBOM and audited independently if needed.
- **Vulnerability Audit:** `pip-audit` runs inside the isolated runtime virtualenv (retaining `pip-audit-report.json` as an artifact) so CI utilities are never misreported as application dependencies.

---

## 5. GitHub Actions Supply-Chain Security
- All external Actions (`actions/checkout`, `actions/setup-python`, `actions/upload-artifact`, `actions/download-artifact`, `github/codeql-action/upload-sarif`, `gitleaks/gitleaks-action`) must reference official upstream repositories pinned to **verified full 40-character commit SHAs** with release version comments (zero floating `@v*` tags).
- `.github/dependabot.yml` manages weekly updates for both `pip` and `github-actions` without extra workflow lockfile complexity.

---

## 6. Incremental Milestones

### Milestone 9.1 — Core CI & Packaging
- **Files:** `.github/workflows/ci.yml`
- **Triggers:** `push` (`main`, `feat/*`, `security/*`, `architecture/*`), `pull_request` (`main`), `workflow_dispatch`
- **Permissions:** `contents: read`
- **Tools:** Pinned `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`, `build==1.2.2.post1`
- **Threats Mitigated:** Untrusted fork PRs (read-only), compromised Actions (SHA pinning), broken packaging
- **Verification:** `ruff check src tests`, `pytest -v`, `python -m build`, wheel install + `sec-review --version` + `sec-review scan . --format sarif`
- **Acceptance Criteria:** Passes on Python `3.11`–`3.13` (Ubuntu) and `3.13` (Windows); wheel installs cleanly and CLI smoke SARIF is valid.

### Milestone 9.2 — Security, SAST, Secrets & Supply Chain
- **Files:** `.github/workflows/security.yml`
- **Triggers:** `push` (`main`), `pull_request` (`main`), weekly `schedule`, `workflow_dispatch`
- **Permissions:** Top-level `{}`; `sast-and-secrets` (`contents: read`); `supply-chain` (`contents: read`); `upload-sarif` (`contents: read`, `security-events: write`, `if: github.event_name != 'pull_request'`)
- **Tools:** Pinned `bandit==1.8.3`, `pip-audit==2.9.0`, `cyclonedx-bom==5.1.0`, SHA-pinned `gitleaks/gitleaks-action` and `github/codeql-action/upload-sarif`
- **Threats Mitigated:** Fork PR SARIF spoofing/secret access, vulnerable deps, hardcoded secrets, unpinned Actions
- **Verification:** Exit codes `0`/`1`/`2`/`3` handled properly, SARIF validated before upload, runtime SBOM & `pip-audit` artifacts produced
- **Acceptance Criteria:** Zero `continue-on-error: true` masking failures; PRs never run `upload-sarif`; runtime SBOM excludes CI tools.

### Milestone 9.3 — Dependabot & Documentation
- **Files:** `.github/dependabot.yml`, `README.md` (CI/CD & supply-chain section)
- **Acceptance Criteria:** Valid Dependabot config for `pip` and `github-actions`; docs accurately describe CI, SARIF, SBOM, and exit-code policy.

## 7. Implementation Evidence (`feat/phase-9-devsecops-cicd`)
- Created `.github/workflows/ci.yml`, `.github/workflows/security.yml`, and `.github/dependabot.yml`.
- All 6 external GitHub Actions verified and pinned to live 40-character commit SHAs via `git ls-remote`:
  - `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4`)
  - `actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065` (`v5`)
  - `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4`)
  - `actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093` (`v4`)
  - `github/codeql-action/upload-sarif@6c5e0c29fc5fd9142d11e4ec66d615dd8aeeb0fc` (`v3`)
  - `gitleaks/gitleaks-action@dcedce43c6f43de0b836d1fe38946645c9c638dc` (`v2`)
- CI-only tools (`bandit==1.8.3`, `pip-audit==2.9.0`, `build==1.2.2.post1`, `cyclonedx-bom==5.1.0`) kept out of `pyproject.toml` and installed in isolated CI virtualenvs.
- Updated `README.md` with CI/CD, SARIF, SBOM, and exit-code policy documentation.
- Added narrowly scoped `.gitleaksignore` for the 10 historical synthetic test-fixture fingerprints from PR #1 alongside runtime-concatenated test fixtures in `tests/` (no broad allowlists or history rewrites).

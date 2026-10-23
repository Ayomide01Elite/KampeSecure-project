# Phase 0 Security Review

**Phase:** Milestone 0 (M0)  
**Review Target:** Code created in `app_build/benchmark/`  
**Reviewer:** @security  
**Date:** 2026-10-21  

---

## 1. Executive Summary
In Milestone 0, intentionally vulnerable benchmark applications (`flask_app` and `express_app`) and an evaluation scorer were added to `app_build/benchmark/`.
The security review confirms:
1. **Intended Insecurity:** All security flaws are deliberate benchmark test cases planted to test scanners.
2. **Containment & Marking:** Every benchmark file contains warning headers explicitly declaring that the code is intentionally insecure and intended only for scanner benchmarking.
3. **No Product Pipeline Vulnerabilities:** The scoring script (`score.py`) contains no network calls, no eval/exec statements, and handles JSON parsing safely using standard library `json.loads`.
4. **Local Isolation:** Target apps run locally against SQLite in-memory databases with no network exposure to production credentials.

---

## 2. Inventory of Planted Vulnerabilities (Awaiting Scanner / Remediation Testing)

The following vulnerabilities are deliberately present in the benchmark apps and cataloged in `ground_truth.json`:

| File | Line | Severity | Class | Planted Pattern & Future Remediation |
|---|---|---|---|---|
| `flask_app/app.py` | 28 | Critical | `exposed_credentials` | Hardcoded Stripe secret key. *Fix in M1: Move to env var, add to `.env.example`, update `.gitignore`.* |
| `flask_app/app.py` | 35 | Critical | `exposed_credentials` | Hardcoded AWS secret key. *Fix in M1: Move to env var, add to `.env.example`.* |
| `flask_app/.github/workflows/ci.yml` | 15 | High | `cicd_misconfiguration` | `pull_request_target` with PR head checkout. *Fix in M1: Switch to `pull_request` or isolate untrusted actions.* |
| `flask_app/.github/workflows/ci.yml` | 21 | High | `cicd_misconfiguration` | `permissions: write-all`. *Fix in M1: Set minimal required permissions (`contents: read`).* |
| `flask_app/.github/workflows/ci.yml` | 47 | High | `cicd_misconfiguration` | Script injection via `${{ github.event.pull_request.title }}`. *Fix in M1: Pass PR title via environment variable.* |
| `flask_app/requirements.txt` | 11 | Medium | `vulnerable_dependencies` | `requests==2.25.0` (CVE-2023-32681). *Fix in M2: Bump to `>=2.31.0`.* |
| `flask_app/requirements.txt` | 16 | Medium | `vulnerable_dependencies` | `jinja2==3.0.1` (CVE-2024-22195). *Fix in M2: Bump to `>=3.1.3`.* |
| `flask_app/app.py` | 87 | High | `sql_injection` | f-string in SQL query. *Fix in M3: Parameterize query with `?` placeholder.* |
| `flask_app/app.py` | 104 | High | `sql_injection` | f-string in LIKE clause. *Fix in M3: Parameterize query with `?`.* |
| `flask_app/app.py` | 119 | High | `xss` | Unescaped name parameter in HTML. *Fix in M4: Apply `html.escape` or Jinja auto-escaping.* |
| `flask_app/app.py` | 130 | High | `xss` | Unescaped search parameter in HTML. *Fix in M4: Apply `html.escape`.* |
| `express_app/server.js` | 28 | Critical | `exposed_credentials` | Hardcoded JWT secret key. *Fix in M1: Move to `process.env.JWT_SECRET`.* |
| `express_app/server.js` | 35 | Critical | `exposed_credentials` | Hardcoded SendGrid key. *Fix in M1: Move to `process.env.SENDGRID_API_KEY`.* |
| `express_app/.github/workflows/deploy.yml` | 19 | High | `cicd_misconfiguration` | `permissions: write-all`. *Fix in M1: Scope permissions down to minimum.* |
| `express_app/.github/workflows/deploy.yml` | 29 | Medium | `cicd_misconfiguration` | Unpinned action (`@main`). *Fix in M1: Pin to full 40-character commit SHA.* |
| `express_app/.github/workflows/deploy.yml` | 44 | High | `cicd_misconfiguration` | Script injection via `${{ github.head_ref }}`. *Fix in M1: Pass via env variable.* |
| `express_app/package.json` | 12 | High | `vulnerable_dependencies` | `lodash: 4.17.15` (CVE-2019-10744). *Fix in M2: Bump to `>=4.17.21`.* |
| `express_app/package.json` | 13 | Medium | `vulnerable_dependencies` | `minimist: 1.2.0` (CVE-2020-7598). *Fix in M2: Bump to `>=1.2.6`.* |
| `express_app/server.js` | 72 | High | `sql_injection` | Template literal in SQL query. *Fix in M3: Use parameterized query binding.* |
| `express_app/server.js` | 85 | High | `sql_injection` | String concatenation in DELETE query. *Fix in M3: Use parameterized binding.* |
| `express_app/server.js` | 97 | High | `xss` | Direct string concatenation in HTML response. *Fix in M4: HTML-encode user input.* |
| `express_app/server.js` | 107 | High | `xss` | Search query rendered directly into DOM. *Fix in M4: HTML-encode user input.* |

---

## 3. Operational Safety Checks
- [x] No live credentials or real secrets used (synthetic dummy keys only).
- [x] Intentionally insecure code is isolated to `app_build/benchmark/`.
- [x] Workflows in benchmark subdirectories are decoupled from root repo CI.
- [x] Zero network or subprocess execution inside `score.py`.

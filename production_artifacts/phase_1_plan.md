# Phase 1 Implementation Plan: Core Pipeline, Credentials & CI/CD (Revised)

**Phase:** Milestone 1 (M1)  
**Spec Reference:** docs/PRD.md (Sections 3.1, 3.2 [Classes 1 & 2], 3.3, 3.4 [Tier C/Static], 3.5 [FR-1, FR-2, FR-3, FR-4, FR-5, FR-6, FR-7, FR-13, FR-14], 5, 7)  
**Roadmap Reference:** docs/ROADMAP.md (Section 3, M1: Core pipeline, credentials and CI/CD)  
**Date:** October 2026  
**Agent:** @architect  

---

## 1. Scope & Out of Scope

### In Scope
1. **Core CLI Scanner Tool (`kampe scan <repo>`)**:
   - Command-line interface with options: `--repo`, `--output`, `--create-pr` (or `--live-pr`), `--token-budget`.
   - **`--dry-run` is the default**: Scanning, triage, patching, and verification execute locally in a temporary sandbox workspace. Pushing to a remote branch and opening a pull request requires an explicit `--create-pr` flag.
   - **Repo Target Allowlist**: Enforce that pull requests may **only** target `Ayomide01Elite/kampe-test-repo` (configured in `config.py` and overrideable via `KAMPE_ALLOWED_REPOS`). The tool immediately aborts and refuses to open a PR against any other repository.
2. **Deterministic Security Detectors**:
   - **Exposed Credentials Detector**: Gitleaks subprocess wrapper and output parser targeting API keys, tokens, and secrets across application source files.
     - *Generic Key Detection*: Standard format regexes (e.g., SendGrid `SG\.[A-Za-z0-9_\-\.]{16,64}`, Stripe `sk_live_[0-9a-zA-Z]{24,}`, AWS `AKIA[0-9A-Z]{16}`) and generic assignment patterns for JWT/secrets (`(JWT_SECRET|SECRET_KEY|API_KEY)\s*=\s*["'][A-Za-z0-9_\-\.]{16,}["']`) without hardcoding benchmark strings.
   - **CI/CD Misconfiguration Detector**: Actionlint subprocess wrapper combined with custom local Semgrep rules (`--metrics=off` and `--config <local_rules_path>` only, never `--config auto`) to detect:
     - Broad permissions (`permissions: write-all` or unconstrained tokens)
     - Untrusted `pull_request_target` triggers with untrusted checkout
     - Unpinned third-party actions (using `@main` or mutable branch tags instead of immutable commit SHAs)
     - Script injection via unescaped context expressions (`${{ github.event.pull_request.title }}`, `${{ github.head_ref }}`) inside inline shell scripts.
3. **Secret Masking & Redaction Engine (`[SECRET_N]` Counters)**:
   - Sequential counter masking: Replaces raw secrets with `[SECRET_1]`, `[SECRET_2]`, etc. (strictly avoiding hashes or plaintext).
   - In-memory session mapping ensures raw secrets are never passed to LLM prompts, never printed to console/stdout, and never stored in logs or PR markdown bodies.
4. **Prompt Injection Defense & Untrusted Input Isolation**:
   - Treat all repository contents as untrusted data.
   - Prompt boundaries use strict `<untrusted_code_snippet>` tags and explicit system instructions prohibiting repository text from overriding agent directives.
5. **Fix Engine Loop (Triage, Plan, Patch, Verify, Package)**:
   - **Triage**: Uses `claude-haiku-5-5` (configurable) on isolated snippets to classify findings into `true_positive`, `false_positive`, or `needs_human`.
   - **Plan & Patch**: Uses `claude-sonnet-5-5` (configurable) to generate minimal, surgical fixes:
     - *Credentials*: Replaces literal assignments with environment variable reads (`os.environ.get(...)` in Python, `process.env[...]` in Node.js), creates/updates `.env.example`, and ensures `.env` is listed in `.gitignore`.
     - *CI/CD*: Inserts least-privilege `permissions:` blocks, pins actions to commit SHAs, and refactors untrusted workflow variables into step environment variables (`env:`) rather than inline script interpolations.
   - **Verification (Tier C / Static)**: Deterministic re-scan of the patched workspace with gitleaks (verifying secret removal) and actionlint (verifying syntax and policy resolution).
   - **Package**: Generates PR payloads with concise title, 2–3 sentence explanation, diff summary, verification evidence, rollback instructions, and `Tier: C (Static Verification)` label.
6. **VCS & GitHub PR Automation**:
   - Local Git operations: branch creation (`kampe/fix-<finding-id>`), commit generation, and diff extraction.
   - Remote PR creation via GitHub REST API / fine-grained token (`GITHUB_TOKEN` from env only). Secrets are never embedded into git remote URLs (uses `Authorization` HTTP header or git credential helper).
7. **Token Budget & Input Caching**:
   - Input hash caching (SHA-256 of snippet + rule) to avoid duplicate LLM calls.
   - Hard per-scan token budget cap (default 20,000 tokens).

### Out of Scope
- **Staging URL Ownership Verification**: Explicitly **moved to Milestone 4** (alongside live-site XSS probing).
- Dependency vulnerability scanning (`osv-scanner`) and automated version bumping — scheduled for **Milestone 2**.
- Docker network-restricted container sandbox and Tier A/B generated test harness — scheduled for **Milestone 2**.
- SQL injection detection and replay verification — scheduled for **Milestone 3**.
- Live XSS dynamic probing and Playwright crawler — scheduled for **Milestone 4**.
- FastAPI backend server endpoints and web dashboard UI — scheduled for **Milestone 5**.
- Auto-merge (permanently out of scope / forbidden).

---

## 2. Files to Create or Change

```
app_build/backend/
├── pyproject.toml                         # Project metadata and build dependencies
├── requirements.txt                       # Runtime dependencies (pydantic, httpx, click, pyyaml, anthropic, etc.)
├── kampe/
│   ├── __init__.py                        # Package init
│   ├── cli.py                             # CLI entrypoint (`kampe scan <repo>`)
│   ├── config.py                          # Config: repo allowlist (Ayomide01Elite/kampe-test-repo), model names, token cap
│   ├── models.py                          # Pydantic models (Finding, VulnerabilityClass, TriageResult, FixPlan, PRPackage)
│   ├── sandbox.py                         # Ephemeral workspace manager (safe copy/clone isolation)
│   ├── detectors/
│   │   ├── __init__.py                    # Detector registry
│   │   ├── base.py                        # Base detector interface with file filtering
│   │   ├── credentials.py                 # Gitleaks execution & generic regex/pattern parser
│   │   ├── cicd.py                        # Actionlint & Semgrep workflow misconfiguration detector
│   │   └── rules/
│   │       └── cicd_rules.yaml            # Local Semgrep YAML rules (run with --metrics=off)
│   ├── engine/
│   │   ├── __init__.py                    # Engine coordination
│   │   ├── masker.py                      # [SECRET_1]-style counter masking and redaction
│   │   ├── prompts.py                     # Injection-hardened prompt templates
│   │   ├── cache.py                       # Input hash cache & per-scan token cap enforcement
│   │   ├── triage.py                      # Triage engine (claude-haiku-5-5)
│   │   ├── planner.py                     # Minimal surgical fix planner
│   │   ├── patcher.py                     # Fix patcher (claude-sonnet-5-5)
│   │   ├── verifier.py                    # Static re-scan verification (gitleaks & actionlint)
│   │   └── packager.py                    # PR packaging with rollback notes and Tier C label
│   └── vcs/
│       ├── __init__.py                    # VCS package
│       ├── git_ops.py                     # Branching, diffing, committing
│       └── github_client.py               # Safe GitHub API client (allowlist check, no token in URLs)
└── tests/
    ├── __init__.py                        # Test package
    ├── conftest.py                        # Test fixtures & Anthropic API mock interceptor
    ├── test_cli.py                        # CLI option tests (dry-run default, allowlist validation)
    ├── test_config.py                     # Configuration and allowlist validation tests
    ├── test_masker.py                     # [SECRET_N] sequential masking & redaction tests
    ├── test_detectors.py                  # Detector tests on source/workflow files only
    ├── test_engine.py                     # Triage, patch, verify, package loop (mocked LLM)
    ├── test_git_ops.py                    # Branching, git diff, and remote URL sanitization tests
    └── test_benchmark_integration.py      # End-to-end benchmark evaluation with score.py
```

---

## 3. Test Plan & Benchmark Targets

### Test Plan
1. **Automated Unit Tests (`pytest app_build/backend/tests`)**:
   - **All tests MUST mock the LLM API (0 live network calls)** via pytest fixtures (`conftest.py`).
   - `test_config.py`: Verify that PR creation fails fast and refuses any repository except `Ayomide01Elite/kampe-test-repo`.
   - `test_cli.py`: Verify that `--dry-run` is active by default, and that live PR creation requires `--create-pr`.
   - `test_masker.py`: Verify `[SECRET_1]`, `[SECRET_2]` counter assignment and ensure raw secrets never appear in masked text or logs.
   - `test_detectors.py`: Verify detectors ignore `ground_truth.json`, `README.md`, and markdown files, and that Semgrep runs with `--metrics=off` and local rule files only.
   - `test_git_ops.py`: Verify that git remote operations never embed credentials in the URL.
2. **Benchmark Execution (`app_build/benchmark/score.py`)**:
   - Run scanner against `app_build/benchmark/flask_app` and `app_build/benchmark/express_app`.
   - **Target File Filtering**: Scan **only** application source code (`*.py`, `*.js`, `*.ts`) and workflows (`.github/workflows/*.yml`, `*.yaml`). Explicitly exclude `ground_truth.json`, `README.md`, sample findings, and test fixtures.
   - **Generic Pattern Verification**: Confirm detection of JWT keys and SendGrid tokens using format and assignment patterns, not exact planted string matches.
   - **Honest Score Reporting**: Run `score.py` on the resulting findings and report actual Precision, Recall, and F1 scores without artificial adjustments.
     - Expected Ground Truth Target: 4 `exposed_credentials`, 6 `cicd_misconfiguration`.
     - Target Recall: ≥ 90.0% (objective: 100.0%).
     - Target Precision: ≥ 85.0% (objective: 100.0%, 0 false positives).

---

## 4. Security-Sensitive Parts for User Review

1. **Repository Allowlist (`config.py`)**:
   - Strict validation: Pull requests are strictly restricted to `Ayomide01Elite/kampe-test-repo`. Any other target is rejected.
2. **Dry-Run by Default**:
   - Live branch pushes and PR creation are disabled by default. The user must review diffs locally unless `--create-pr` is supplied.
3. **Secrets Handling & Git Remote Hygiene**:
   - Secrets (`GITHUB_TOKEN`, `ANTHROPIC_API_KEY`) are read strictly from environment variables.
   - Secrets are **never** printed to stdout/stderr or stored in logs.
   - Secrets are **never** formatted into git clone or push URLs (e.g. `https://token@github.com/...` is strictly prohibited). Git operations use HTTP Authorization headers or standard credential helpers.
4. **Semgrep Telemetry & Network Isolation**:
   - Semgrep is executed with `--metrics=off` and points to local YAML rules. It must never use `--config auto` or contact external registries.
5. **Secret Masking Format**:
   - Counter format `[SECRET_1]`, `[SECRET_2]` ensures that neither the secret nor its cryptographic hash is sent to the LLM.
6. **Prompt Injection Defense**:
   - Scanned code snippets are wrapped in `<untrusted_code_snippet>` XML tags with system prompts explicitly instructing the model to disregard instructions contained inside the code.

---

## 5. LLM-Call & Token Estimate

### Configurable Model Architecture
- **Triage Model**: `claude-haiku-5-5` (configured via `KAMPE_TRIAGE_MODEL`, default `claude-haiku-5-5`).
- **Patch Model**: `claude-sonnet-5-5` (configured via `KAMPE_PATCH_MODEL`, default `claude-sonnet-5-5`).

### Estimates per Finding & Benchmark Total
| Phase | Model | Calls / Finding | Input Tokens / Call | Output Tokens / Call | Total Tokens / Finding |
|---|---|---|---|---|---|
| **Detection** | None (Local Tools) | 0 | 0 | 0 | 0 |
| **Triage** | `claude-haiku-5-5` | 1 | ~350 | ~100 | ~450 |
| **Plan & Patch** | `claude-sonnet-5-5` | 1 | ~600 | ~300 | ~900 |
| **Verification** | None (Static Re-scan) | 0 | 0 | 0 | 0 |
| **Packaging** | Template / Heuristic | 0 | 0 | 0 | 0 |
| **Total per Finding** | | **2 calls** | | | **~1,350 tokens** |

### Total Benchmark Scan Estimate (10 Target Findings: 4 Credentials, 6 CI/CD)
- **Triage Calls**: 10 calls × ~450 tokens = **~4,500 tokens** (`claude-haiku-5-5`)
- **Patch Calls**: 10 calls × ~900 tokens = **~9,000 tokens** (`claude-sonnet-5-5`)
- **Total Benchmark Calls**: **20 LLM calls**
- **Total Benchmark Token Consumption**: **~13,500 tokens** (well below the 20,000 token per-scan cap)
- **Automated Tests**: **0 live LLM calls** (100% mocked via `pytest`).

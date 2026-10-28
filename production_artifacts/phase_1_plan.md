# Phase 1 Implementation Plan: Core Pipeline, Credentials & CI/CD (Revised)

**Phase:** Milestone 1 (M1)  
**Spec Reference:** docs/PRD.md (Sections 3.1, 3.2 [Classes 1 & 2], 3.3, 3.4 [Tier C/Static], 3.5 [FR-1, FR-2, FR-3, FR-4, FR-5, FR-6, FR-7, FR-13, FR-14], 5, 7)  
**Roadmap Reference:** docs/ROADMAP.md (Section 3, M1: Core pipeline, credentials and CI/CD)  
**Date:** October 2026  
**Status:** Pending Review & Approval  

---

## 1. Scope & Architectural Decisions

### In Scope
1. **Core CLI Scanner Tool (`kampe scan <repo>`)**:
   - Command-line interface with options: `--repo`, `--output`, `--create-pr`, `--live-llm`, `--token-budget`.
   - **`--dry-run` is the Default**: Scanning, triage, patching, and verification execute locally in a temporary sandbox workspace. Pushing to a remote branch and opening a pull request requires an explicit `--create-pr` flag.
   - **Repo Target Allowlist**: Enforce that pull requests may **only** target `Ayomide01Elite/kampe-test-repo` (set in `config.py` and validated at runtime). The tool immediately aborts and refuses to open a PR against any other repository.
2. **Deterministic Security Detectors (Milestone 1 Classes)**:
   - **Target File Filtering**: Detectors scan **only** application source code (`*.py`, `*.js`, `*.ts`, `*.json`) and CI/CD workflows (`.github/workflows/*.yml`, `*.yaml`).
   - **Strict Exclusions**: Excludes `ground_truth.json`, `README.md`, documentation (`*.md`), sample findings files, and test fixtures.
   - **Class 1: Exposed Credentials Detector**:
     - Subprocess wrapper for Gitleaks and generic regex/entropy parsers.
     - **Non-Planted Generic Detection**: Detects JWT and SendGrid-style keys without rules matching exact planted strings:
       - *SendGrid keys*: Standard prefix format `SG\.[A-Za-z0-9_\-\.]{16,64}` and generic assignment patterns `(?i)(?:sendgrid|sg)[_-]?(?:api)?[_-]?(?:key|token)\s*[:=]\s*["']([A-Za-z0-9_\-\.]{16,})["']`.
       - *JWT / Generic Secrets*: Standard format prefixes (e.g. `sk_live_[0-9a-zA-Z]{24,}`, `AKIA[0-9A-Z]{16}`) and generic assignment patterns `(?i)(?:jwt_secret|jwt_key|secret_key|signing_key|api_secret)\s*[:=]\s*["']([A-Za-z0-9_\-\.+=/]{16,})["']` evaluated with Shannon entropy thresholding (entropy > 3.5 bits/char).
       - Zero exact planted literal matching (e.g., no rules matching benchmark-specific strings like `sk_live_supersecret_jwt_signing_token_987654321` or `SG.deliberately_vulnerable_benchmark_token_abcdef1234567890`).
   - **Class 2: CI/CD Misconfiguration Detector**:
     - Actionlint subprocess wrapper combined with local Semgrep rules (`--metrics=off` and `--config <local_rules_path>` only, **never `--config auto`**).
     - Detects:
       - Overly broad permissions (`permissions: write-all` or unconstrained tokens).
       - Untrusted `pull_request_target` triggers combined with head commit checkout.
       - Unpinned third-party actions (using `@main` or mutable branch tags instead of immutable commit SHAs).
       - Script injection via unescaped context expressions (`${{ github.event.pull_request.title }}`, `${{ github.head_ref }}`) inside inline shell scripts.
3. **Secret Masking & Redaction Engine (`[SECRET_N]` Counters)**:
   - Uses sequential counter masking: `[SECRET_1]`, `[SECRET_2]`, etc.
   - **Hashes are strictly prohibited**: Hashes (SHA-256) leak length, entropy, equality across locations, and are vulnerable to precomputed dictionary attacks. Sequential counters leak zero secret information.
   - In-memory session bidirectional mapping ensures raw secrets are never passed to LLMs, never logged, never printed to stdout/stderr, and never included in PR descriptions.
4. **Prompt Injection Defense & Untrusted Code Isolation**:
   - Treats scanned repository contents as untrusted data.
   - Encloses code snippets in `<untrusted_code_snippet>` tags with system instructions forbidding overrides.
5. **Unified LLM Provider Abstraction & Execution Controls**:
   - Single unified `LLMProvider` interface with implementations:
     - `AnthropicProvider` (uses `ANTHROPIC_API_KEY` from env)
     - `GeminiProvider` (uses `GEMINI_API_KEY` from env)
     - `MockLLMProvider` (deterministic canned responses; **default mode**)
   - **Default to Mocked Responses**: Real LLM API calls execute **only** when the `--live-llm` flag is explicitly provided.
   - **Dynamic Model Configuration**: Model names must come from configuration/environment (`KAMPE_TRIAGE_MODEL`, `KAMPE_PATCH_MODEL`, `KAMPE_LLM_PROVIDER`). Zero hardcoded model strings that may be retired.
   - **Secret Safety**: API keys are read strictly from environment variables, never logged, printed, or exported.
   - **README Policy Requirement**: The README must explicitly state: *"The Gemini free tier is only for synthetic benchmark data, never real code."*
6. **Fix Engine Loop (Triage, Plan, Patch, Verify, Package)**:
   - **Triage**: Classifies findings into `true_positive`, `false_positive`, or `needs_human`.
   - **Plan & Patch**:
     - *Credentials*: Replaces literal assignments with environment variable lookups (`os.environ.get(...)` in Python, `process.env[...]` in Node.js), creates/updates `.env.example`, and ensures `.env` is listed in `.gitignore`.
     - *CI/CD*: Inserts least-privilege `permissions:` blocks, pins actions to commit SHAs, and refactors untrusted workflow variables into step environment variables (`env:`).
   - **Verification (Tier C / Static)**: Deterministic re-scan of the patched sandbox with Gitleaks (ensuring secret removal) and Actionlint (ensuring valid syntax and rule resolution).
   - **Package**: Generates PR payloads with title, 2–3 sentence explanation, diff summary, verification evidence, rollback instructions, and `Tier: C (Static Verification)` label.
7. **VCS & GitHub PR Automation**:
   - Git operations: branch creation (`kampe/fix-<finding-id>`), commit generation, diff extraction.
   - Remote PR creation via GitHub REST API with fine-grained token (`GITHUB_TOKEN` from env).
   - **Git URL Hygiene**: Secrets are **never** embedded into git remote URLs (e.g., `https://token@github.com/...` is strictly prohibited). Operations use HTTP Authorization headers or standard credential helpers.
8. **Token Budget & Input Caching**:
   - Input hash caching (SHA-256 of snippet + rule) to avoid duplicate LLM calls.
   - Hard per-scan token budget cap (default 20,000 tokens).

### Out of Scope & Key Architectural Decisions
- **Ownership Verification Module: MOVED TO MILESTONE 4**:
  - *Decision:* The ownership verification module is **explicitly moved to Milestone 4**.
  - *Rationale:* Milestone 1 deals exclusively with static repository scanning, credentials, and CI/CD workflow security using Tier C (static verification). Staging URL ownership verification is only required when performing live HTTP probing against running web applications, which is scheduled for Milestone 4 (dynamic XSS and replay probing). Milestone 1 contains zero live network probing or DNS verification.
- **Dependency Vulnerability Scanning (`osv-scanner`)**: Scheduled for **Milestone 2**.
- **Container Sandbox & Dynamic Tier A/B Tests**: Scheduled for **Milestone 2**.
- **SQL Injection Detection & Replay**: Scheduled for **Milestone 3**.
- **Live XSS Probing & Crawler**: Scheduled for **Milestone 4**.
- **FastAPI Backend Endpoints & Dashboard UI**: Scheduled for **Milestone 5**.
- **Auto-Merge**: Permanently out of scope / forbidden.

---

## 2. Files to Create or Change

```
app_build/backend/
├── pyproject.toml                         # Project metadata, CLI entry point, and build configuration
├── requirements.txt                       # Runtime dependencies (pydantic, httpx, click, pyyaml, etc.)
├── requirements-dev.txt                   # Dev/test dependencies (pytest, pytest-mock, pytest-asyncio)
├── kampe/
│   ├── __init__.py                        # Package init
│   ├── cli.py                             # CLI entrypoint (`kampe scan <repo>`) with --dry-run default
│   ├── config.py                          # Config: repo allowlist (Ayomide01Elite/kampe-test-repo), model names, caps
│   ├── models.py                          # Pydantic models (Finding, VulnerabilityClass, TriageResult, FixPlan, PRPackage)
│   ├── sandbox.py                         # Ephemeral workspace manager (safe copy/clone isolation)
│   ├── detectors/
│   │   ├── __init__.py                    # Detector registry and file filtering logic
│   │   ├── base.py                        # Base detector interface with file filtering (skips ground_truth/READMEs)
│   │   ├── credentials.py                 # Gitleaks execution & generic regex/entropy key parser
│   │   ├── cicd.py                        # Actionlint & Semgrep workflow misconfiguration detector
│   │   └── rules/
│   │       └── cicd_rules.yaml            # Local Semgrep YAML rules (executed with --metrics=off)
│   ├── engine/
│   │   ├── __init__.py                    # Engine coordination
│   │   ├── masker.py                      # [SECRET_1]-style sequential counter masking & redaction
│   │   ├── prompts.py                     # Injection-hardened prompt templates (<untrusted_code_snippet>)
│   │   ├── cache.py                       # Input hash cache & per-scan token cap enforcement
│   │   ├── llm/
│   │   │   ├── __init__.py                # LLM package init
│   │   │   ├── base.py                    # LLMProvider abstract base class
│   │   │   ├── anthropic.py               # Anthropic provider implementation (reads ANTHROPIC_API_KEY)
│   │   │   ├── gemini.py                  # Gemini provider implementation (reads GEMINI_API_KEY)
│   │   │   ├── mock.py                    # MockLLMProvider (default deterministic offline responses)
│   │   │   └── factory.py                 # Provider factory (respects --live-llm flag and config)
│   │   ├── triage.py                      # Triage engine using unified LLM provider
│   │   ├── planner.py                     # Minimal surgical fix planner
│   │   ├── patcher.py                     # Fix patcher using unified LLM provider
│   │   ├── verifier.py                    # Static re-scan verification (gitleaks & actionlint)
│   │   └── packager.py                    # PR packaging with rollback notes and Tier C label
│   └── vcs/
│       ├── __init__.py                    # VCS package
│       ├── git_ops.py                     # Branching, diffing, committing (no secrets in remote URLs)
│       └── github_client.py               # Safe GitHub API client (allowlist check, no token in URLs)
└── tests/
    ├── __init__.py                        # Test package
    ├── conftest.py                        # Pytest fixtures & 100% mocked LLM provider
    ├── test_cli.py                        # CLI option tests (dry-run default, allowlist validation)
    ├── test_config.py                     # Configuration, model name resolution, allowlist validation
    ├── test_masker.py                     # [SECRET_N] sequential masking & redaction tests
    ├── test_detectors.py                  # Detector tests on source/workflow files only (ignoring docs/ground_truth)
    ├── test_llm_providers.py              # Provider interface, Anthropic, Gemini, and Mock provider tests
    ├── test_engine.py                     # Triage, patch, verify, package loop (100% mocked LLM)
    ├── test_git_ops.py                    # Branching, git diff, and remote URL sanitization tests
    └── test_benchmark_integration.py      # End-to-end benchmark evaluation with score.py
```

---

## 3. Test Plan & Benchmark Targets

### Test Plan
1. **Automated Unit & Integration Tests (`pytest app_build/backend/tests`)**:
   - **100% Mocked LLM Calls**: All tests mock the LLM API via `MockLLMProvider` or pytest mock fixtures (`conftest.py`). Zero live network calls are made during test execution.
   - `test_config.py`:
     - Verify that repository validation rejects any repository other than `Ayomide01Elite/kampe-test-repo`.
     - Verify that model names and provider names are loaded from configuration without hardcoded retireable values.
   - `test_cli.py`:
     - Verify that `--dry-run` is active by default.
     - Verify that PR creation requires explicit `--create-pr` flag.
     - Verify that live LLM execution requires explicit `--live-llm` flag.
   - `test_masker.py`:
     - Verify sequential masking assigns `[SECRET_1]`, `[SECRET_2]`, etc.
     - Verify that hashes (SHA-256) are never used as masks.
     - Verify bidirectional de-masking works accurately and that raw secrets never leak into logs or stdout.
   - `test_detectors.py`:
     - Verify detectors scan only source code and workflow files.
     - Verify that `ground_truth.json`, `README.md`, markdown files, and test fixtures are strictly ignored.
     - Verify that Semgrep is invoked with `--metrics=off` and `--config <local_path>`, never `--config auto`.
     - Verify that SendGrid and JWT secrets are detected via generic structure/assignment, not hardcoded strings.
   - `test_llm_providers.py`:
     - Verify provider factory instantiates `MockLLMProvider` when `--live-llm` is not set.
     - Verify that `AnthropicProvider` and `GeminiProvider` pull keys from environment and never log them.
   - `test_git_ops.py`:
     - Verify that git remote operations use HTTP Authorization headers or credential helpers.
     - Verify that tokens are never embedded into git URLs (e.g. `https://<token>@github.com/...`).

2. **Benchmark Execution (`app_build/benchmark/score.py`)**:
   - Execute scanner against `app_build/benchmark/flask_app` and `app_build/benchmark/express_app`.
   - **Target File Filtering**: Scan **only** application source code (`*.py`, `*.js`, `*.ts`) and workflows (`.github/workflows/*.yml`, `*.yaml`). Explicitly exclude `ground_truth.json`, `README.md`, and non-source files.
   - **Generic Pattern Verification**:
     - Flask app: Stripe key (`sk_live_...`), AWS key (`AKIA...`), and CI/CD workflow issues.
     - Express app: JWT secret assignment (`const JWT_SECRET = ...`), SendGrid key (`const SENDGRID_API_KEY = "SG...."`), and CI/CD workflow issues.
   - **Honest Score Reporting**:
     - Run `score.py` directly on scanner output.
     - **Report real Precision, Recall, and F1 scores**, even if below 100%. Never adjust ground truth or fudge rules to artificially inflate scores.
     - Target Ground Truth (Milestone 1 Scope): 4 `exposed_credentials`, 6 `cicd_misconfiguration` (10 total vulnerabilities across Flask and Express benchmark apps).

---

## 4. Security-Sensitive Parts for Personal User Review

The following components represent high-sensitivity boundaries that must be reviewed personally:

1. **Repository Target Allowlist Enforcement (`config.py` & `vcs/github_client.py`)**:
   - Pull requests are strictly restricted to `Ayomide01Elite/kampe-test-repo`.
   - Any attempt to target an unapproved repository immediately halts execution with an error.
2. **Default Dry-Run Mode & Live PR Gating (`cli.py`)**:
   - `--dry-run` is the default. Branch pushing and PR creation are impossible unless the user explicitly provides `--create-pr`.
3. **Secrets Handling & Git Remote URL Hygiene (`vcs/git_ops.py` & `config.py`)**:
   - Secrets (`GITHUB_TOKEN`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) are read strictly from environment variables.
   - Secrets are **never** logged, printed to console/stdout, or exported.
   - Secrets are **never** formatted into git clone or push URLs (e.g., `git push https://token@github.com/...` is strictly prohibited). Git operations use HTTP Authorization headers or standard credential helpers.
4. **Semgrep Telemetry & Local Execution (`detectors/cicd.py`)**:
   - Semgrep subprocess calls are hardcoded with `--metrics=off` and `--config <local_path>`.
   - The `--config auto` flag is strictly prohibited to prevent outbound network telemetry and external registry queries.
5. **Sequential Counter Masking (`engine/masker.py`)**:
   - Masking strictly uses sequential counters `[SECRET_1]`, `[SECRET_2]` rather than hashes.
   - Reversible mapping is held in volatile memory only and never written to disk or sent across networks.
6. **Prompt Injection Defense (`engine/prompts.py`)**:
   - Untrusted repository code is isolated within `<untrusted_code_snippet>` delimiters with explicit system instructions prohibiting instruction override.
7. **Gemini Free Tier Usage Restriction (Documentation & `engine/llm/gemini.py`)**:
   - The README and documentation must explicitly state: *"The Gemini free tier is only for synthetic benchmark data, never real code."*

---

## 5. LLM-Call & Token Estimate

### Unified Provider Architecture
- Single `LLMProvider` interface powering both triage and patch generation.
- Implementations for Anthropic (`anthropic`) and Gemini (`gemini`), plus offline mock (`mock`).
- **Configurable Models**: Model names are loaded from configuration (e.g. `KAMPE_TRIAGE_MODEL`, `KAMPE_PATCH_MODEL`). No hardcoded model identifiers that may be deprecated or retired.
- **Default Mode**: Default execution uses `MockLLMProvider` (0 external calls, 0 cost). Live calls require the `--live-llm` flag.

### Estimates per Finding & Benchmark Total
| Phase | Provider / Model | Calls / Finding | Input Tokens / Call | Output Tokens / Call | Total Tokens / Finding |
|---|---|---|---|---|---|
| **Detection** | None (Local Tools) | 0 | 0 | 0 | 0 |
| **Triage** | Configured Triage Model | 1 | ~350 | ~100 | ~450 |
| **Plan & Patch** | Configured Patch Model | 1 | ~600 | ~300 | ~900 |
| **Verification** | None (Static Re-scan) | 0 | 0 | 0 | 0 |
| **Packaging** | Template / Heuristic | 0 | 0 | 0 | 0 |
| **Total per Finding** | | **2 calls** | | | **~1,350 tokens** |

### Total Benchmark Suite Consumption (10 Target Findings: 4 Credentials, 6 CI/CD)
- **Triage LLM Calls**: 10 calls × ~450 tokens = **~4,500 tokens**
- **Patch LLM Calls**: 10 calls × ~900 tokens = **~9,000 tokens**
- **Total Benchmark Calls**: **20 LLM calls**
- **Total Benchmark Token Consumption**: **~13,500 tokens** (comfortably under the 20,000 per-scan budget cap)
- **Automated Pytest Suite**: **0 live LLM calls** (100% mocked responses).

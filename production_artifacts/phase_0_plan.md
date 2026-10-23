# Phase 0 Implementation Plan: Benchmark Suite

**Phase:** Milestone 0 (M0)  
**Spec Reference:** docs/PRD.md (Sections 3.2, 3.4, 3.5 FR-3, 3.6, 8)  
**Roadmap Reference:** docs/ROADMAP.md (Section 3, M0: Benchmark)  
**Date:** October 2026  

---

## 1. Scope & Out of Scope

### In Scope
- Create two deliberately vulnerable web applications under `app_build/benchmark/`:
  - `flask_app`: Python/Flask application with a working test suite (**Tier A**).
  - `express_app`: Node.js/Express application with no test suite (**Tier B**).
- Plant at least 2 distinct examples of each of the five core vulnerability classes across the benchmark apps:
  1. `exposed_credentials`: Hardcoded API keys, JWT secrets, or cloud tokens.
  2. `cicd_misconfiguration`: Overly permissive permissions, unpinned actions, `pull_request_target` untrusted execution, and inline script injection in `.github/workflows/`.
  3. `vulnerable_dependencies`: Outdated packages with known CVEs in `requirements.txt` and `package.json`.
  4. `xss`: Reflected XSS rendering unescaped user input into HTML / DOM contexts.
  5. `sql_injection`: Unsanitized user inputs concatenated or formatted into SQL queries.
- Create `app_build/benchmark/ground_truth.json` mapping each planted vulnerability to its ID, app, file, exact line number, canonical class, severity, and detection pattern.
- Create `app_build/benchmark/score.py`: Plain Python evaluation script (standard library only, zero LLM calls) calculating True Positives, False Positives, False Negatives, Precision, Recall, and F1 scores per class and overall.
- Create sample findings fixtures (`sample_findings_empty.json` and `sample_findings_full.json`) to validate scorer functionality.
- Create `app_build/benchmark/README.md` with complete instructions, safety warnings, local run steps, and vulnerability catalog.

### Out of Scope
- KampeSecure scanner CLI / backend pipeline (`kampe scan`) — scheduled for Milestone 1.
- Docker sandbox execution harness — scheduled for Milestone 2.
- Automated PR generation via GitHub App — scheduled for Milestone 1.
- Live staging site verification & DAST probing — scheduled for Milestone 4.
- Any LLM API calls in the scorer or benchmark (explicitly forbidden by PRD / ROADMAP).

---

## 2. Files to Create

```
app_build/benchmark/
├── README.md                           # Benchmark documentation and run instructions
├── ground_truth.json                   # Ground-truth dataset with file, line, and class
├── score.py                            # Plain Python benchmark scorer (no LLM calls)
├── sample_findings_empty.json          # Fixture for empty scanner findings (0% recall test)
├── sample_findings_full.json           # Fixture for full findings (100% precision/recall test)
├── flask_app/                          # Tier A App (Python / Flask)
│   ├── app.py                          # Deliberately vulnerable Flask app
│   ├── requirements.txt                # Dependencies with planted CVEs
│   ├── README.md                       # Flask app notes & run instructions
│   ├── .github/
│   │   └── workflows/
│   │       └── ci.yml                  # Planted CI/CD workflow misconfigurations
│   └── tests/
│       ├── __init__.py
│       └── test_app.py                 # Working test suite (Tier A verification)
└── express_app/                        # Tier B App (Node.js / Express)
    ├── server.js                       # Deliberately vulnerable Express app
    ├── package.json                    # Dependencies with planted CVEs (no tests configured)
    ├── README.md                       # Express app notes (Tier B uninstrumented)
    └── .github/
        └── workflows/
            └── deploy.yml              # Planted CI/CD workflow misconfigurations
```

---

## 3. Test Plan & Benchmark Targets

- **Test Plan:**
  - Execute Flask test suite using Python `unittest` (`python3 -m unittest discover -s flask_app/tests`): Expected 100% pass rate.
  - Verify Express app has zero tests (confirming Tier B status).
  - Execute `score.py` against `sample_findings_empty.json`: Verify exit code 0, 0 True Positives, 0 False Positives, and 0.00% Recall (satisfying M0 milestone completion criterion).
  - Execute `score.py` against `sample_findings_full.json`: Verify exit code 0, 100.00% Precision, 100.00% Recall, and 0 False Positives.
- **Benchmark Targets:**
  - Total planted vulnerabilities: 20 (10 in `flask_app`, 10 in `express_app`).
  - Distribution: 4 examples per class (2 in Flask, 2 in Express).
  - Classes covered: `exposed_credentials`, `cicd_misconfiguration`, `vulnerable_dependencies`, `xss`, `sql_injection`.

---

## 4. Security-Sensitive Parts for User Review

- **Intentionally Insecure Code:** All planted vulnerabilities are for scanner benchmarking only. Every file contains explicit warning banners stating the code is deliberately vulnerable and must not be used in production.
- **Local Isolation:** The benchmark apps run strictly on `localhost` / SQLite in-memory or local file, with no external network requirements.
- **CI/CD Workflows:** The `.github/workflows/` files inside the benchmark subdirectories contain deliberately insecure patterns for actionlint/Semgrep testing. They are located inside subdirectories and do not execute on the main repository's root GitHub Actions.

---

## 5. Token & LLM Utilization

- **Estimated LLM Calls:** 0 calls. Plain Python scorer and deterministic unit tests guarantee zero ongoing token consumption for benchmark evaluation (per Roadmap Rule #6).

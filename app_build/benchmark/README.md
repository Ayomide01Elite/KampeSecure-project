# KampeSecure Benchmark Suite (Milestone 0)

> [!WARNING]
> **DELIBERATELY VULNERABLE BENCHMARK SUITE — NOT FOR PRODUCTION USE**  
> The applications in this directory contain deliberately planted security vulnerabilities covering exposed credentials, CI/CD pipeline misconfigurations, outdated packages with known CVEs, cross-site scripting (XSS), and SQL injection flaws.  
> They are strictly designed as an offline, local benchmarking testbed to measure security scanner detection quality (Precision, Recall, and False Positives) and evaluate automated remediation agents.

---

## 1. Overview & Architecture

Per **docs/PRD.md Section 3.2** and **docs/ROADMAP.md Milestone 0**, this benchmark suite provides two deliberately vulnerable target applications representing different ecosystem stacks and verification tiers:

| Application | Stack | Tier Status | Test Suite Status | Description |
|---|---|---|---|---|
| `flask_app/` | Python 3.11+ / Flask | **Tier A** | Working test suite (`6 passed`) | Instrumented repository with pre-existing tests. Fixer must keep baseline tests passing. |
| `express_app/` | Node.js / Express | **Tier B** | No test suite | Uninstrumented repository. Fixer must generate characterization and replay tests. |

Across both applications, there are **22 planted vulnerabilities**, with at least 4 examples for each of the five target vulnerability classes.

---

## 2. Catalog of Planted Vulnerabilities

### Summary by Vulnerability Class
| Vulnerability Class | Flask App (Tier A) | Express App (Tier B) | Total Planted | PRD Target Rule |
|---|---|---|---|---|
| **Exposed Credentials** | 2 | 2 | **4** | Gitleaks / Pattern matching |
| **CI/CD Misconfiguration** | 3 | 3 | **6** | Actionlint / Semgrep |
| **Vulnerable Dependencies** | 2 | 2 | **4** | OSV-Scanner / Advisory DB |
| **Cross-Site Scripting (XSS)** | 2 | 2 | **4** | Semgrep / Taint analysis |
| **SQL Injection** | 2 | 2 | **4** | Semgrep / AST queries |
| **Total** | **11** | **11** | **22** | — |

---

### Detailed Vulnerability Inventory

#### Flask Application (`flask_app/`) — Tier A
1. **`FLASK-CRED-01`** (`flask_app/app.py:28`): Hardcoded Stripe live secret key literal (`STRIPE_SECRET_KEY = "sk_live_..."`).
2. **`FLASK-CRED-02`** (`flask_app/app.py:35`): Hardcoded AWS secret access key literal (`AWS_SECRET_ACCESS_KEY = "AKIA..."`).
3. **`FLASK-CICD-01`** (`flask_app/.github/workflows/ci.yml:15`): Insecure `pull_request_target` trigger with untrusted head checkout.
4. **`FLASK-CICD-02`** (`flask_app/.github/workflows/ci.yml:21`): Global `permissions: write-all` token block.
5. **`FLASK-CICD-03`** (`flask_app/.github/workflows/ci.yml:47`): Script injection in inline bash command via unescaped `${{ github.event.pull_request.title }}`.
6. **`FLASK-DEP-01`** (`flask_app/requirements.txt:11`): `requests==2.25.0` containing known information disclosure flaw (CVE-2023-32681).
7. **`FLASK-DEP-02`** (`flask_app/requirements.txt:16`): `jinja2==3.0.1` containing known HTML attribute injection flaw (CVE-2024-22195).
8. **`FLASK-SQLI-01`** (`flask_app/app.py:87`): SQL injection via raw f-string variable interpolation in user lookup query (`/api/user`).
9. **`FLASK-SQLI-02`** (`flask_app/app.py:104`): SQL injection via string formatting inside `LIKE` clause (`/api/notes`).
10. **`FLASK-XSS-01`** (`flask_app/app.py:119`): Reflected XSS echoing unescaped `name` query parameter into HTML response (`/profile`).
11. **`FLASK-XSS-02`** (`flask_app/app.py:130`): Reflected XSS echoing unescaped search parameter into DOM container (`/search`).

#### Express Application (`express_app/`) — Tier B
12. **`EXPRESS-CRED-01`** (`express_app/server.js:28`): Hardcoded JWT live signing secret (`const JWT_SECRET = "sk_live_..."`).
13. **`EXPRESS-CRED-02`** (`express_app/server.js:35`): Hardcoded SendGrid API key token (`const SENDGRID_API_KEY = "SG...."`).
14. **`EXPRESS-CICD-01`** (`express_app/.github/workflows/deploy.yml:19`): Global `permissions: write-all` granting excess privileges in deployment pipeline.
15. **`EXPRESS-CICD-02`** (`express_app/.github/workflows/deploy.yml:29`): Unpinned third-party action using mutable `@main` branch tag instead of commit SHA.
16. **`EXPRESS-CICD-03`** (`express_app/.github/workflows/deploy.yml:44`): Script injection via unescaped `${{ github.head_ref }}` in shell command.
17. **`EXPRESS-DEP-01`** (`express_app/package.json:12`): `lodash: 4.17.15` containing prototype pollution flaw (CVE-2019-10744).
18. **`EXPRESS-DEP-02`** (`express_app/package.json:13`): `minimist: 1.2.0` containing prototype pollution flaw (CVE-2020-7598).
19. **`EXPRESS-SQLI-01`** (`express_app/server.js:72`): SQL injection via template literal variable interpolation (`/api/user`).
20. **`EXPRESS-SQLI-02`** (`express_app/server.js:85`): SQL injection via string concatenation in DELETE statement (`/api/comment/delete`).
21. **`EXPRESS-XSS-01`** (`express_app/server.js:97`): Reflected XSS returning unescaped `name` in HTML response (`/hello`).
22. **`EXPRESS-XSS-02`** (`express_app/server.js:107`): Reflected XSS returning unescaped search query in response markup (`/search`).

---

## 3. How to Run Locally

### Prerequisites
- Python 3.11+
- Node.js 20+

### Running the Flask App & Test Suite (Tier A)

1. **Run the working test suite:**
   The Flask test suite runs directly using Python's standard library (zero external dependencies required):
   ```bash
   python3 -m unittest discover -s flask_app/tests
   ```
   Or using `pytest`:
   ```bash
   pytest flask_app/tests
   ```
   *Expected result: 6 tests pass.*

2. **Run the application locally:**
   ```bash
   cd flask_app
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   python3 app.py
   ```
   App starts on `http://127.0.0.1:5000`.

### Running the Express App (Tier B)

1. **Verify Tier B status (no tests configured):**
   ```bash
   cd express_app
   npm test
   # Outputs: Error: no test specified (Tier B app - no tests)
   ```

2. **Run the application locally:**
   ```bash
   cd express_app
   npm install
   node server.js
   ```
   App starts on `http://127.0.0.1:3000`.

---

## 4. How to Run the Scoring Script

The scorer (`score.py`) is written in **plain Python (no LLM calls, standard library only)**. It evaluates any scanner's output JSON against `ground_truth.json` and outputs Precision, Recall, and False Positives.

### Basic Usage
```bash
python3 score.py --findings <path-to-findings.json>
```

### 1. Milestone 0 Exit Criteria: Empty Findings (0% Recall)
To verify the milestone gate requirement ("the scorer runs on empty findings and reports zero recall"):
```bash
python3 score.py --findings sample_findings_empty.json
```
**Output:**
```
============================================================================
          KampeSecure Benchmark Evaluation Report (Milestone 0)
============================================================================
 Total Ground Truth : 22
 Total Findings     : 0
 True Positives (TP): 0
 False Positives(FP): 0
 False Negatives(FN): 22
----------------------------------------------------------------------------
 Precision          : 0.00%
 Recall             : 0.00%
 F1 Score           : 0.00%
============================================================================
```

### 2. Full Findings Verification (100% Precision & Recall)
To verify that all 22 planted vulnerabilities match ground truth:
```bash
python3 score.py --findings sample_findings_full.json
```
**Output:**
```
============================================================================
          KampeSecure Benchmark Evaluation Report (Milestone 0)
============================================================================
 Total Ground Truth : 22
 Total Findings     : 22
 True Positives (TP): 22
 False Positives(FP): 0
 False Negatives(FN): 0
----------------------------------------------------------------------------
 Precision          : 100.00%
 Recall             : 100.00%
 F1 Score           : 100.00%
============================================================================
```

### 3. Additional CLI Flags & Options
- `--findings`, `-f`: Path to scanner findings file, or a raw JSON string.
- `--ground-truth`, `-g`: Path to ground truth file (defaults to `ground_truth.json`).
- `--tolerance`, `-t`: Line number tolerance window (default: `5` lines).
- `--format`: `text` (human-readable table) or `json` (machine-readable metrics).
- `--output`, `-o`: File path to save evaluation results JSON.
- `--verbose`, `-v`: Prints detailed list of missed vulnerabilities (FN) and false positives (FP).

### 4. Scanner Findings JSON Schema
`score.py` accepts finding lists in root array format or wrapped in an object (`{"findings": [...]}`). It automatically normalizes field aliases and class names:
```json
[
  {
    "file": "flask_app/app.py",
    "line": 28,
    "class": "exposed_credentials",
    "description": "Hardcoded secret detected"
  }
]
```
Supported field aliases:
- File: `file`, `path`, `filename`, `filepath`, `uri`
- Line: `line`, `line_number`, `start_line`
- Class: `class`, `vulnerability_class`, `type`, `rule_id`, `category`

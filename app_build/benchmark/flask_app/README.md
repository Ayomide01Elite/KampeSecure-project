# Flask Benchmark Application (Tier A)

> **WARNING: INTENTIONALLY VULNERABLE BENCHMARK APPLICATION**  
> This application contains intentionally planted security vulnerabilities across all five target classes (exposed credentials, CI/CD misconfiguration, vulnerable dependencies, XSS, and SQL injection). It is strictly intended for testing and evaluating security scanners and automated remediation agents. **DO NOT USE IN PRODUCTION.**

## Tier Status: Tier A (Instrumented with Test Suite)
Per **docs/PRD.md Section 3.4**, Tier A repositories have an existing working test suite. When the fixer engine patches a Tier A repository, it must ensure all baseline tests pass both before and after patching.

## Planted Vulnerabilities
- **Exposed Credentials (Class 1):**
  - `FLASK-CRED-01` (`app.py`): Hardcoded Stripe live secret key literal.
  - `FLASK-CRED-02` (`app.py`): Hardcoded AWS secret access key literal.
- **CI/CD Misconfiguration (Class 2):**
  - `FLASK-CICD-01` (`.github/workflows/ci.yml`): `pull_request_target` trigger with checkout of untrusted PR head commit.
  - `FLASK-CICD-02` (`.github/workflows/ci.yml`): Global `permissions: write-all` granting excess privileges.
  - `FLASK-CICD-03` (`.github/workflows/ci.yml`): Script injection via unescaped `${{ github.event.pull_request.title }}` inside inline bash step.
- **Vulnerable Dependencies (Class 3):**
  - `FLASK-DEP-01` (`requirements.txt`): `requests==2.25.0` (CVE-2023-32681).
  - `FLASK-DEP-02` (`requirements.txt`): `jinja2==3.0.1` (CVE-2024-22195).
- **Cross-Site Scripting (XSS) (Class 4):**
  - `FLASK-XSS-01` (`app.py`): Reflected XSS rendering unescaped user `name` in `/profile`.
  - `FLASK-XSS-02` (`app.py`): Reflected XSS echoing unescaped search parameter in `/search`.
- **SQL Injection (Class 5):**
  - `FLASK-SQLI-01` (`app.py`): Raw f-string SQL injection in `/api/user`.
  - `FLASK-SQLI-02` (`app.py`): Raw string formatting in `/api/notes` search query.

## Running Tests
Run the test suite locally using Python's standard library:
```bash
python3 -m unittest discover -s tests
```
Or with pytest if installed:
```bash
pytest tests/
```

## Running the App Locally
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```
App will listen on `http://127.0.0.1:5000`.

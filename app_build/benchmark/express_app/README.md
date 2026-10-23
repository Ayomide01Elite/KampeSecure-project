# Express Benchmark Application (Tier B)

> **WARNING: INTENTIONALLY VULNERABLE BENCHMARK APPLICATION**  
> This application contains intentionally planted security vulnerabilities across all five target classes (exposed credentials, CI/CD misconfiguration, vulnerable dependencies, XSS, and SQL injection). It is strictly intended for testing and evaluating security scanners and automated remediation agents. **DO NOT USE IN PRODUCTION.**

## Tier Status: Tier B (Uninstrumented - No Test Suite)
Per **docs/PRD.md Section 3.4**, Tier B repositories have **no existing test suite**. When the KampeSecure remediation agent patches a Tier B repository, it must first generate characterization tests and an exploit-replay test before applying and verifying the fix.

## Planted Vulnerabilities
- **Exposed Credentials (Class 1):**
  - `EXPRESS-CRED-01` (`server.js`): Hardcoded JWT secret key literal.
  - `EXPRESS-CRED-02` (`server.js`): Hardcoded SendGrid API key literal.
- **CI/CD Misconfiguration (Class 2):**
  - `EXPRESS-CICD-01` (`.github/workflows/deploy.yml`): Global `permissions: write-all` granting excess privileges.
  - `EXPRESS-CICD-02` (`.github/workflows/deploy.yml`): Unpinned third-party action using mutable git branch tag `@main`.
  - `EXPRESS-CICD-03` (`.github/workflows/deploy.yml`): Script injection via unescaped `${{ github.head_ref }}` in shell command.
- **Vulnerable Dependencies (Class 3):**
  - `EXPRESS-DEP-01` (`package.json`): `lodash: 4.17.15` (CVE-2019-10744 Prototype Pollution).
  - `EXPRESS-DEP-02` (`package.json`): `minimist: 1.2.0` (CVE-2020-7598 Prototype Pollution).
- **Cross-Site Scripting (XSS) (Class 4):**
  - `EXPRESS-XSS-01` (`server.js`): Reflected XSS echoing unescaped `name` parameter in `/hello`.
  - `EXPRESS-XSS-02` (`server.js`): Reflected XSS echoing unescaped search parameter in `/search`.
- **SQL Injection (Class 5):**
  - `EXPRESS-SQLI-01` (`server.js`): Raw template string SQL injection in `/api/user`.
  - `EXPRESS-SQLI-02` (`server.js`): String concatenation SQL injection in `/api/comment/delete`.

## Running the App Locally
```bash
npm install
npm start
```
Or run directly with Node:
```bash
node server.js
```
The server will listen on `http://127.0.0.1:3000`.

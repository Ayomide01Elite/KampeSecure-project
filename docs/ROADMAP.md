KampeSecure v1.0 Build Roadmap
Step-by-step plan from zero to a usable v1.0 · October 20, 2026 · Companion to the KampeSecure PRD
1. What v1.0 Means
v1.0 is a version you can run on a real GitHub repo (Python or JavaScript/TypeScript) and merge a real pull request from. It is not perfect, but it is usable.
Included in v1.0:
• All five vulnerability classes: exposed credentials, CI/CD misconfiguration, vulnerable dependencies, XSS and SQL injection
• One verified PR per finding, with a verification tier label (A, B or C)
• Live XSS probing, only on a staging URL whose ownership you have verified
• A dashboard connected to real data
• No auto-merge, ever
Deferred to v1.1:
• A full GitHub App (v1.0 uses a fine-grained access token limited to your test repos)
• Postgres and Redis (v1.0 uses SQLite and FastAPI background tasks)
• Metrics charts
• Multi-user accounts
• Languages beyond Python and JavaScript/TypeScript
How the five vulnerability classes fit into v1.0:
All five are part of v1.0, but they are built one after another, not all at once. Each milestone ends with a working, testable version, so you can use the tool on your own repos long before v1.0 is declared finished. v1.0 is released after M6, once all five classes work and the safety review is done.
Order
Vulnerability class
Built in
Usable when
1
Exposed credentials
M1
After M1
2
CI/CD misconfiguration
M1
After M1
3
Outdated or vulnerable dependencies
M2
After M2 (first usable checkpoint)
4
SQL injection
M3
After M3
5
XSS (with live probing)
M4
After M4 (all five classes now work)
If time runs short, you can stop after any row and still have something real. Stopping before M4 means you would call the result a pre-release, not v1.0.
2. Token-Saving Rules (apply to every step)
1. One task per Antigravity conversation. Long threads pile up context and cost more.
2. Reference the PRD by section. Write "see docs/PRD.md section 3.4" instead of pasting text.
3. Plan first, then build. Ask for a short plan, approve it, then let the agent code. Rework is where most tokens go.
4. Match the model to the job. Use the cheaper model for boilerplate (tests, CRUD, UI wiring). Keep the strongest model for the fixers and the verification loop.
5. Tools detect, the LLM judges. Run gitleaks, Semgrep, actionlint and OSV-Scanner first. Send the LLM only the flagged snippet and a few lines around it, never whole files.
6. Keep the benchmark free of LLM calls. The scorer is plain Python, so running it costs nothing.
7. Cache and cap. Cache LLM calls by a hash of the input, and set a hard token cap per scan from day one.
8. Commit after every green step, so a bad agent run costs one revert.
3. Roadmap
Before You Build: Things to Put in Place
These are the things you need around the Antigravity work. Most of the first group takes only minutes.
Before you start coding
• Claude API key with a spending limit set in the console, so a runaway agent loop cannot drain your balance. Pair it with the per-scan token cap
• GitHub account hygiene: two-factor authentication on, plus a separate fine-grained token limited to your throwaway test repos (contents and pull requests only). Never reuse a token that can touch your real projects
• Secrets handling for yourself: keep keys in a .env file that is listed in .gitignore
• Throwaway test repos: two or three small repos you own, with planted fake secrets, a loose workflow and an outdated dependency, so your first real PRs land somewhere harmless
• Git habits: commit after every green step, work on branches, and keep a remote backup
• Tools installed: Docker, Python 3.11+, Node, gitleaks, Semgrep, actionlint, osv-scanner, Playwright and the gh CLI
Before you build live XSS scanning (M4)
• A staging target you own: a benchmark app on localhost is enough to start. To test the ownership check, you also need a domain where you can add a DNS TXT record
• A firm rule: only probe sites you own or have written permission to test. Scanning someone else's site without authorization can be illegal in many places, so the ownership check must be impossible to bypass
Before anyone else uses it
• Terms of service and a privacy policy stating what code you read, how long you keep it, and that it is never used to train models. Have a lawyer review them, because you will read private code and run attacks
• A name check for your final product and agent names: domain, trademark databases (USPTO and WIPO), and the GitHub, npm and PyPI names
• A license decision if you publish any code (open source or closed)
• Hosting: v1.0 can run on your own machine. Serving others needs a server that runs Docker sandboxes safely, with backups and monitoring
• Logging and cost tracking: record every scan, every LLM call with its cost, and every failure. This is how you learn whether the merge-rate target is being met
For learning whether it works
• Five to ten design partners: developers who will run it on real repos and tell you which PRs they merged and which they rejected
• A simple feedback channel, such as a shared chat group or a form
• A basic landing page and waitlist, once M2 works and you have something to show
Run your own pipeline on yourself
Set up GitHub Actions on the KampeSecure repo that runs the tests and the benchmark scorer on every change. It catches regressions from agent-written code, and it tests the same CI/CD rules the product enforces.
Suggested first week
1. Set the API spending limit
2. Create the throwaway repos and the limited GitHub token
3. Install the tools and confirm each one runs
4. Run /buildphase 0 in Antigravity
Step 0: Setup (about half a day)
• Create the repo with .agents/, docs/, production_artifacts/, backend/, frontend/ and benchmark/
• Export the PRD as Markdown into docs/PRD.md
• Install Docker, Python 3.11+, Node, gitleaks, Semgrep, actionlint, osv-scanner, Playwright and the gh CLI
• Create a Claude API key and a fine-grained GitHub token (contents and pull requests only, test repos only)
• Add agents.md, the four skills and the /buildphase workflow
• Done when: every tool prints its version and /buildphase appears in the command menu
M0: Benchmark
• Build two small deliberately vulnerable apps (Flask and Express) with at least 2 examples of each of the five classes
• Make one app with tests (Tier A) and one without (Tier B)
• Write a ground-truth JSON file and a scoring script for precision, recall and false positives
• Done when: the scorer runs on empty findings and reports zero recall
M1: Core pipeline, credentials and CI/CD
Build a command-line tool first: kampe scan <repo>.
• Clone the repo into a temporary directory
• Detect with gitleaks and actionlint, plus a few custom Semgrep rules
• Triage with the LLM on snippets only, with secrets masked
• Fixers for both classes, one branch per finding
• Open PRs through the GitHub token
• Done when: on a throwaway repo of your own with a planted fake key and a loose workflow, you get two real PRs you can read and merge, and the benchmark shows good recall for these two classes
M2: Dependencies and verification tiers
• Detect with osv-scanner and bump to the minimum safe version
• Run the sandbox as plain Docker with --network none
• Implement Tiers A, B and C
• Add the retry loop (3 attempts, then report-only)
• Done when: a bump that breaks tests is rejected, and a safe bump opens a PR with its tier label
Checkpoint: this is your first usable product. It already handles secrets, workflows and dependencies. Run it on 3 to 5 real projects before building more, because real repos expose problems the benchmark cannot.
M3: SQL injection
• Semgrep rules plus LLM judgment for string-built queries
• Fixes that use parameterized queries or the project's ORM
• Sandboxed replay of a benign injection probe
• Done when: the benchmark's SQL injection cases are fixed with no failing tests, and ambiguous cases are marked needs-human
M4: XSS and live probing
• Static detection and context-aware escaping or CSP fixes
• Ownership verification by DNS TXT record or file token
• A Playwright probe that targets only verified staging URLs, with rate-limited, benign payloads
• Done when: the probe shows "executed" before the fix and "blocked" after, against a benchmark app on localhost
M5: API and dashboard
• Expose FastAPI endpoints for repos, scans, findings, PRs and live sites, stored in SQLite
• Export your AI Studio front end into /frontend and replace the mock data with those endpoints
• Derive every dashboard count from the findings table so the numbers cannot drift
• Done when: you can start a scan from the dashboard and watch findings and PRs appear
M6: Make it safe to hand to others
• Run the security review across the whole project and fix every high-severity issue yourself
• Confirm the guardrails: auto-merge impossible, secrets redacted in logs, repo text cannot redirect the agent, probes refuse unverified URLs
• Write a README with install steps, token setup and a safety note
• Dogfood on 5 real repos, then give it to 2 or 3 friendly developers and count merged PRs
• Done when: at least half of the PRs on real repos are good enough to merge, and nothing the tool produced broke a build
AI Agent Functions by Milestone
Two kinds of AI agents appear in this roadmap, and they should not be confused. Build-time agents run inside Antigravity and write the code. The product agent is the fix engine inside KampeSecure, which does the work for customers once it is built.
A. Build-time agents (Antigravity)
Use the milestone number as the phase number, for example /buildphase 1 for M1.
Agent
Function
When it runs
Output
@architect
Reads the PRD, plans one milestone, and waits for your approval
Start of every milestone
production_artifacts/phase_<n>_plan.md
@engineer
Writes the code and tests for the approved plan
Every milestone, after approval
Code in /backend, /frontend or /benchmark
@qa
Runs the tests and the benchmark scorer, reports the scores, and marks the milestone FAILED if a score drops or a build breaks
After the engineer
phase_<n>_benchmark.md
@security
Reviews the new code for security flaws and reports them without fixing them
Every milestone, plus a full-project review in M6
phase_<n>_security.md
You
Approve the plan, review the diff and the security notes, and decide whether to continue
Before and after every milestone
Go or no-go
B. The product agent (KampeSecure fix engine)
Function
What it does
Model size
Added in
Detect
Runs gitleaks, Semgrep, actionlint and osv-scanner to produce raw findings. This is tool work, not AI
None
M1 (credentials, CI/CD), M2 (dependencies), M3 (SQL injection), M4 (XSS)
Triage
Classifies each finding as true positive, false positive or needs-human, with a confidence level, using only the flagged snippet
Smaller, cheaper model (Haiku-class)
M1
Plan
Decides the smallest change that closes the vulnerability
Stronger model (Sonnet-class)
M1
Patch
Writes the fix on its own branch
Stronger model
M1
Package
Writes the PR title, explanation, evidence, tier label and rollback note
Smaller or stronger model
M1
Verify
Runs the Tier A, B or C checks, generates tests for Tier B, and replays the benign attack probes
Tools, plus the stronger model for generated tests
M2 (tiers), M3 (SQL injection replay), M4 (XSS probe)
Retry
Feeds the failure output back to the Patch step, up to 3 attempts, then downgrades the finding to report-only
Stronger model
M2
C. What changes at each milestone
Milestone
Build-time agent focus
Product agent function added
M0
@engineer builds the benchmark apps and scorer, @qa checks the scorer
None yet
M1
@engineer builds the pipeline, @security reviews token handling and secret redaction
Detect, Triage, Plan, Patch, Package
M2
@engineer builds the sandbox and tiers, @security reviews sandbox isolation
Verify (Tiers A, B, C) and Retry
M3
@engineer adds SQL injection fixers
SQL injection detection judgment and replay verification
M4
@engineer adds XSS fixers and the probe, @security reviews the probe's safety and ownership checks
XSS fixing and live-probe verification
M5
@engineer wires the dashboard to the API, using the cheaper model
None
M6
@security reviews the whole project, @qa runs the final benchmark
None
Guardrails for the product agent (always on):
• It never merges anything and never opens a PR that failed verification
• It treats repository content as untrusted input, so text inside a repo cannot change its instructions
• Secrets are masked before anything reaches the model
• Every scan has a token cap, and every PR shows which tier verified it
4. If Time or Money Is Short
Stop at M2. You will have a real tool covering three vulnerability classes, and you will learn early whether the core idea works. Then add M3, M4 and M5 in whichever order matters most.
5. Glossary of Abbreviations and Terms
Term
Meaning
AI
Artificial intelligence
API
Application programming interface: a way for programs to talk to each other, such as the Claude API or GitHub API
CD
Continuous delivery or deployment: automatically releasing code after it passes checks
CI
Continuous integration: automatically building and testing code on every change
CI/CD
CI and CD together, the automated pipeline that builds, tests and ships code (on GitHub, these are the workflows in .github/workflows)
CLI
Command-line interface: a tool you use by typing commands, such as gh or kampe scan
CRUD
Create, read, update, delete: the basic operations on stored data
CSP
Content Security Policy: a browser rule that limits which scripts a page may run, which helps block XSS
CTO
Chief technology officer
CVE
Common Vulnerabilities and Exposures: a public ID number for a known security flaw
DAST
Dynamic application security testing: testing a running app from outside, as an attacker would
DB
Database
DNS
Domain Name System: the internet's address book
DNS TXT record
A text entry added to a domain's DNS settings, used here to prove you own a site
FR
Functional requirement: something the product must do (FR-1 to FR-14 in the PRD)
ID
Identifier
IDE
Integrated development environment: the editor you code in, such as Antigravity
JS/TS
JavaScript and TypeScript
JSON
JavaScript Object Notation: a common text format for structured data
LLM
Large language model: the AI model that triages findings and writes fixes
M0 to M6
Milestones in this roadmap
MD
Markdown: a simple text format for documents, used by the .md files
MVP
Minimum viable product: the smallest version worth releasing
NFR
Non-functional requirement: how well the product must work, such as speed, security and privacy
ORM
Object-relational mapper: a library that lets code talk to a database without hand-written SQL
OSV
Open Source Vulnerabilities: a public database of flaws in open-source packages
P0 / P1
Priority levels: P0 must ship in the MVP, P1 is important but can follow
PR
Pull request: a proposed code change on GitHub that someone reviews and merges
PRD
Product requirements document
QA
Quality assurance: checking that software works correctly
SDK
Software development kit: a toolkit for building on a platform
SHA
Secure Hash Algorithm: here, the commit ID that pins a GitHub Action to an exact version
SaaS
Software as a service: software sold as a hosted subscription
SOC 2 / ISO 27001
Common security compliance standards that companies are audited against
SQL
Structured Query Language: the language used to talk to databases
SQLi
SQL injection: an attack that tricks a database query into running attacker-supplied commands
SSO
Single sign-on: logging in to many tools with one identity
Tier A / B / C
Verification levels for a fix. A: the repo's own tests pass. B: tests were generated first because none existed. C: build, lint and static re-scan only
UI / UX
User interface / user experience
URL
Uniform resource locator: a web address
v1.0 / v1.1
Version numbers: the first usable release, and the update after it
VCS
Version control system, such as Git
XSS
Cross-site scripting: an attack that makes a website run attacker-supplied script in a visitor's browser
YAML
A text format for configuration files, used by GitHub workflows
Tools named in this roadmap
Tool
What it does
actionlint
Checks GitHub workflow files for errors and risky patterns
Antigravity
Google's agent-based IDE, used here to build the project (not part of the product)
Docker
Runs code in isolated containers, used for the sandbox
FastAPI
A Python framework for building the backend API
gh
The GitHub command-line tool, used to open PRs
gitleaks
Finds hardcoded secrets in code and git history
osv-scanner
Checks dependencies against the OSV database
Playwright
Controls a real browser, used for the live XSS probe and UI testing
Postgres / Redis
A database and a job queue, deferred to v1.1
Semgrep
Searches code for insecure patterns using rules
SQLite
A simple file-based database, used in v1.0
KaSecure Scanner: Product Requirements DocumentmpeSecure Scanner: Product Requirements Document
Version 1.0 · October 16, 2026 · Status: Final, approved for build
1. Product Overview & Pitch
Product name: KampeSecure Scanner
One-sentence pitch: KampeSecure finds the vulnerabilities that matter in your repository fixes them proves the fix works and gives you a ready‑to‑merge pull request.
Tagline: "Devs build fast and break security. We build fast AND secure."
The core problem: Security scanners are good at finding problems but bad at fixing them. Developers receive reports full of low‑confidence findings and learn to ignore those alerts. The real problems—such as a leaked API key, an over‑permissioned CI token or a SQL injection—stay open for weeks. The job of fixing these problems falls on the person who is least equipped and least motivated to do it.
The solution: An remediation agent. For a set of five high‑impact vulnerability classes KampeSecure goes beyond detection. KampeSecure verifies that the finding is real writes the fix runs the project’s tests re‑attacks the patched code in a sandbox to confirm the vulnerability is gone and opens a PR with the evidence attached. The developer’s job changes from "investigate and fix”, to ". Merge.”
Positioning: Not another scanner. A fixer that also scans. Success is measured in PRs not in findings reported.
Product goals:
1. Take a weakness and turn it into a fixed code that has been checked and approved leaving the developer with just a code review to do.
1. Reduce the work of checking issues: only show findings that the tool has checked so developers don't get wrong alerts.
1. Build trust in the week: every pull request is small clear and says exactly how it was checked.
1. Target User and Character
Primary character: "Sam," a developer working in a team (from 2 to 30 engineers) without a security expert.
• Releases code often with help from AI and is responsible for the whole repository
• Uses GitHub and GitHub Actions already
• Understands security but doesn’t have time to check scanner results
• Will merge a fix quickly if it is small tested and clear
Secondary characters: a solo developer or an independent developer building a SaaS product and a startup CTO who needs a strong security image for customers or rules without hiring a security team.
Important problems:
• Current scanners create noise so people ignore the results
• Fixing issues needs security knowledge the team does not have
• Updating dependencies breaks the build so people avoid it
• No one has time to check CI/CD settings
The target for the MVP is not enterprises that already have AppSec teams, SOC 2 workflows and many VCS environments.
Core user stories:
• As a developer I connect my GitHub repo. Receive a list of validated findings without having to set up any rules.
• As a developer I receive one PR for each vulnerability and the explanation is short enough to read in less than two minutes.
• As a developer I see how each fix was verified, whether by existing tests, generated tests or limited checks. I know exactly how closely to review it.
• As a startup CTO I add a staging URL prove that I own it and then have KampeSecure test the app for XSS.
• As a developer I see which findings the agent could not fix safely and I get a reason why.
1. Core Features (Scope of MVP)
3.1 Scan inputs
1. GitHub repository (via GitHub App installation read access plus PR-write access)
1. Running web application URL (used for scanning in the MVP only after ownership verification and only, against a staging or user-controlled environment)
3.2 The five vulnerability classes
#
Vulnerability
Detection
Automated fix
Verification
1
Exposed credentials
Pattern and entropy matching then LLM judgment to discard positives (test fixtures, placeholders, examples)
Replace the literal with an environment variable read, add the key to .env.example, update the README and .gitignore
Re-scan confirms the secret is gone from the working tree. The report flags that the secret must be rotated, since it remains in git history
2
CI/CD misconfiguration
Static analysis of .github/workflows/*.yml (broad permissions, pull_request_target misuse, unpinned third-party actions, script injection via untrusted inputs)
Set least-privilege permissions: blocks, pin actions to commit SHAs, sanitize untrusted inputs
Workflow YAML validated by a linter, with before and after permission diff shown
3
Vulnerable or outdated dependencies
Lockfile and manifest analysis against advisory databases (OSV, GitHub Advisory)
Bump to the minimum safe version, then fix deprecated or breaking syntax
Run the project's test suite and build before and after. Open a PR only if tests pass or the failure set is no worse than baseline
4
Cross-site scripting (XSS)
Static taint analysis from user input to rendered output, plus optional dynamic probing of the live app
Context-aware output escaping (HTML, attribute, JS, URL contexts) and/or a Content Security Policy
Replay a benign XSS probe payload against the patched app in a sandbox and confirm it no longer executes
5
SQL injection
Static detection of string-built queries reaching a DB driver
Refactor to parameterized queries or the project's ORM pattern
Run existing tests, then replay a benign injection probe against the sandboxed app and confirm it is neutralized
3.3 The AI agent / fix engine
The engine works like a loop, not a prompt:
1. Triage: look at each finding and decide if it is a true positive a false positive or if it needs a human. Only the true positives move forward.
2. Plan: figure out the change that fixes the vulnerability without changing how the system works.
3. Patch: create the difference in a branch that is not connected to the main code.
4. Verify: build the code run tests and try to attack the vulnerability in a safe environment.
5. Try again. Stop: if the verification does not work, try again using the failure information (up to three times). If it still does not work, change it to a report-only finding with an explanation. Never create a request that did not pass verification.
6. Prepare: make a request, with a simple explanation, the changes and the proof that it was tested.
Design idea: one vulnerability equals one request. Small, easy to check and simple to undo.
3.4 Verification tiers
Every PR carries its verification tier, so the reviewer knows how much proof stands behind the fix.
Tier
When it applies
How the fix is verified
PR label
A
Repo has a working test suite
Run the tests before and after the fix, plus the vulnerability-specific re-attack
Verified
B
Repo has no tests
The agent first writes characterization tests that lock in current behavior and an exploit-replay test, then patches and re-runs both
Verified with generated tests
C
Code cannot be run in the sandbox
Build, lint and type check, plus a static re-scan of the fixed code
Limited verification: review carefully
Generated tests ship in the PR as a separate commit, so the reviewer can keep or drop them. A fix that still fails its tier's checks after 3 attempts becomes a report-only finding.
3.5 Functional requirements
ID
Requirement
Priority
FR-1
Install through a GitHub App on selected repositories, requesting only the permissions needed
P0
FR-2
Clone and scan each repo in an isolated, network-restricted sandbox
P0
FR-3
Detect all five vulnerability classes listed in section 3.2
P0
FR-4
Triage every finding as true positive, false positive or needs-human, with a confidence level
P0
FR-5
Generate one fix per vulnerability, each on its own branch
P0
FR-6
Verify every fix by its tier (section 3.4) before a PR is opened
P0
FR-7
Open a PR with the explanation, diff, verification evidence, tier label and rollback note
P0
FR-8
Retry a failed fix up to 3 times, then downgrade it to a report-only finding
P0
FR-9
Show a results dashboard with severity, confidence, location and status for each finding
P0
FR-10
Verify ownership of a staging URL (DNS record or file token) before any live probing
P0
FR-11
Probe a verified staging URL for XSS using benign, rate-limited payloads
P0
FR-12
Re-scan after merge to confirm closure and mark the finding resolved
P1
FR-13
Flag every leaked secret as needing rotation, since it remains in git history
P1
FR-14
Enforce a per-scan cost budget and time limit
P1
3.6 Non-functional requirements
• Performance: a full scan of a typical repo finishes in under 10 minutes
• Reliability: a failed or timed-out scan never leaves partial branches or PRs behind. Jobs are
• Security: sandboxes have no outbound network by default and no access, to production secrets. GitHub tokens are short-lived
• Privacy: customer code is deleted after the retention window and is never used to train models
• Scalability: scans run as queued jobs so capacity grows by adding workers
• Auditability: every agent action and verification result is logged and attached to the PR
• Cost control: each scan has an LLM budget with spend tracked per scan and per merged PR4. User Workflow
Step 1: Ingestion. The user signs in with GitHub. The user installs the KampeSecure GitHub App on the repositories that the user chooses. Optionally the user adds a staging URL. The user must prove ownership of that URL in a verification step.
Step 2: Scanning. KampeSecure clones the repository into a sandbox. KampeSecure detects the programming language and the framework used. KampeSecure runs five detectors. The user sees progress live. The first scan usually ends within minutes for a repository.
Step 3: Results dashboard. The user sees findings grouped into the five categories. Each finding shows a severity, a confidence level, the file and line number and a status. Status options are: Fix ready Fix in progress Needs False positive. The dashboard headline shows the number of issues found and the number of pull requests to merge.
Step 4: Remediation. For each finding that can be fixed KampeSecure opens a request. Each pull request contains:
• A description of what was wrong and why it matters—two or three sentences
• A list of the changes made
• Evidence of verification as tests run or a re‑attack result
• A note, about how to rollback
The user reviews the request and merges it in GitHub like normal. The user can also comment on a request to ask KampeSecure to change it (after the MVP).
Step 5 (light): Follow‑up. After the pull request is merged KampeSecure re‑scans the finding. KampeSecure confirms that the issue is closed and marks it as resolved.
5. Tech Stack Assumptions
• Backend: Python (FastAPI) with a background job queue (Celery or RQ with Redis) for scans
• LLM core: Claude via the Anthropic API. Use a stronger model (Sonnet-class) for planning and patch generation, and a faster, cheaper model (Haiku-class) for triage and false-positive filtering
• Static analysis building blocks: Semgrep for XSS and SQLi patterns, gitleaks or trufflehog for secrets, OSV-Scanner for dependencies, actionlint for workflows. The LLM judges and fixes; it should not be the only detector
• Sandbox: ephemeral Docker containers (or a microVM service) with no outbound network by default, resource limits, and no access to production secrets
• Integrations: GitHub App (repo contents, pull requests, checks), lightweight crawler or Playwright for the XSS probe
• Data: Postgres for scans, findings, and PR state; object storage for logs and evidence
• Frontend: a simple dashboard (Next.js or similar)
Dependencies and assumptions:
• Anthropic API availability and rate limits sufficient for parallel scans
• GitHub App and API access, plus OSV and GitHub Advisory data for dependency checks
• Target repos can be built and run inside a container
• Users can provide a staging URL for live scanning
• Antigravity is a development tool only and is not a runtime dependency
6. Where Google Antigravity Fits
Antigravity is a development environment. It is where you build the product, not part of the product that customers run. KampeSecures own sandbox and verification infrastructure must therefore be something you build and host yourself (see the stack. Antigravity should be used when an agent‑first workflow justifies its cost.
Good uses of Antigravity (agent‑heavy, iterative 
• Building the fix engine loop (plan, patch, verify, retry) and its prompts 
•  Writing and running a benchmark set: vulnerable sample apps (Flask, Express, Django) used to test each of the five fixers 
• Creating the verification harness: test runners, re‑attack probes and the before‑and‑after comparison logic 
• Browser‑driven testing of the dashboard and the XSS re‑attack flow 
• Bulk work such as writing detector rules and fixture repositories
Better done conventionally (by hand or with a lighter assistant): 
• GitHub App authentication, webhooks and permission scopes (security‑critical so review every line yourself) 
• Sandbox isolation configuration 
• Database schema, queue wiring and basic API endpoints 
• The dashboard UI
Rule of thumb: use Antigravity when the work is exploratory and self‑checking (an agent can run it and see whether it passed) and hand‑write anything where a small mistake could create a security hole, in a security product.
Decision: Antigravity is the build tool. KampeSecures sandbox, verification loop and re‑attack runs are product infrastructure that you build, host and run yourself whichever IDE you write them in.
7. Trust, Safety & Guardrails
Because the product reads code and runs attacks trust is a feature.
• Least privilege: the GitHub App requests the permissions it needs. Code is never pushed to the default branch only to feature branches and PRs.
• Human in the loop: nothing merges automatically in the MVP. A person must approve every change.
• Sandbox isolation: customer code runs in ephemeral network-restricted containers destroyed after each job. No lingering traces.
• Live-site scanning: require proof of ownership (DNS record or file token) restrict probes to benign -destructive payloads, rate limit and recommend staging environments over production.
• Secrets handling: detected secrets are redacted in logs and the UI. Never sent to the LLM unmasked where avoidable.
• Data retention: clear short retention for code stated plainly in the product. Nothing stays longer than needed.
• Prompt injection: treat repository content as input to the LLM. A malicious comment, in code must not be able to redirect the agent.
• Honest limits: every PR states what was verified and what was not. No sugarcoating.
8. Success Metrics
What makes the MVP launch successful?
• PR merge rate: 60% or higher of opened PRs are merged without edits (the core metric).
• Verification pass rate: 85% or more of fixes opened passed their own verification and zero PRs opened that broke the build.
• False-positive rate: under 15% of opened PRs address a non-issue
• Time to first PR: under 10 minutes from install on a typical repo
• Activation: 40% of installs get at least one PR merged in the first week
• Qualitative: 10 or more design-partner developers say they would be unhappy if it went away
Findings metrics (detection quality): detection precision of 85% or higher on the benchmark corpus, a false-positive rate under 15% of reported findings all five vulnerability classes detected on the benchmark apps and a first full scan in under 10 minutes for a typical repo.
Findings-to-fix rate: the share of positive findings that end as a merged PR. This one number ties the detection. Fix metrics together; target 50% or higher.
Guardrail metrics: PRs reverted after merge test regressions introduced, cost, per scan and cost per PR.9. Non-Goals & Future Scope
What we are NOT building yet:
• Vulnerability classes beyond the five such as SSRF, auth flaws, IaC, container images and others
• Support for GitLab, Bitbucket or other version control systems
• Auto-merge functionality
• Full DAST. Crawling of complex authenticated applications
• Git history rewriting or automated secret rotation
• Compliance reporting for standards like SOC 2 and ISO 27001
• Enterprise features including SSO, audit logs and on-prem deployment
• Support for more than one or two languages, at launch starting with Python and JavaScript/TypeScript
Future scope: more vulnerability classes, a PR-comment feedback loop ("make this fix more conservative"), CI integration that scans every PR before merge, secret rotation helpers, additional languages, and team dashboards.
10. Build Phases & Release Plan
1. Phase 0 benchmark first (week 1): create the sample repositories and a scoring script. You cannot improve a fixer you cannot measure
2. Phase 1 exposed credentials and CI/CD (weeks 2 to 3): both are mostly static. Also create GitHub App authentication, the sandbox and live-site ownership verification (DNS record or file token) with the staging-URL input since every later phase needs them
3. Phase 2 dependencies (weeks 4 to 5): requires sandboxed test execution so it also builds the core verification tiers (A and B)
4. Phase 3 SQL injection (weeks 6 to 7): static detection plus sandboxed re-attack
5. Phase 4 XSS (weeks 8, to 9): hardest to verify since it needs context- fixes and live probing of the verified staging URL
6. Phase 5 dashboard and beta (weeks 10 to 12): polish, onboarding and design partners
7. The five classes ship one after another, and each phase is releasable on its own.
Launch gate: the beta opens only when the benchmark corpus shows a verification pass rate of 85% or higher and no build-breaking fixes in Tier A and Tier B.
11. Risks & Open Questions
• Scope risk: five vulnerability classes across code and live apps is ambitious. We handle this by building the five one by one so each one ships on its own. Scope risk.
• Verification is the moat and the hardest part: Repos without tests make it hard to prove that it works. The verification tiers in section 3.4 are the policy: Tier B generates tests Tier C marks the PR as verification. Verification.
• Trust: developers will not grant a new app write access easily. The read- report mode may be needed as an on-ramp. Trust.
• LLM cost: retries across repositories can get expensive. We set budgets per scan. LLM cost.
• Liability: a bad fix can cause an outage. Terms of service. The human review gate matter here. Liability.
• Decided: live-site scanning is in the MVP. Ownership verification is built in Phase 1 and dynamic probing arrives with XSS in Phase 4. Decided.
• Assumption: launch languages are Python and JavaScript/TypeScript Flask, Django and Express are, in the benchmark corpus. Confirm this before Phase 0. Assumption.
12. Decision Log
• Antigravitys role decided: Antigravity is the build tool; the sandbox and re-attack loop belong to your own product infrastructure (section 6)
• Scope: decided. Scope will ship the five classes one after another (section 10)
• Verification policy: decided. Verification policy means that repositories without tests get generated characterization tests (Tier B) and code that cannot run gets verification (Tier C); see section 3.4
• Live-site scanning decided: Live-site scanning will occur in the MVP with ownership verification in Phase 1 and dynamic probing in Phase 4
• Success metrics decided: Success metrics include both detection (findings) and fix metrics tied together by the findings-, to-fix rate (section 8)
• Safety section decided: Safety section is a first‑class section (section 7)
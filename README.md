# KampeSecure

**A developer security tool that finds vulnerabilities, fixes them, proves the fix works, and hands you a small pull request to review.**

![Status](https://img.shields.io/badge/status-work%20in%20progress-orange)

> 🚧 **Work in progress (v1: Git repositories)**
>
> KampeSecure is early-stage. Only part of v1 works today. See [Roadmap](#roadmap) and [Limitations](#limitations) before you try it.

---

## The problem it solves

Security scanners are good at finding problems and bad at getting them fixed. Developers receive long reports full of low-confidence findings, learn to ignore them (alert fatigue), and the serious issues, such as a leaked API key or an over-permissioned CI token, stay open for weeks. The fixing work lands on the people with the least time and the least security training.

KampeSecure goes one step further. For a small set of high-impact vulnerabilities, it validates the finding, writes a targeted fix, verifies the fix, and packages the result as a pull request with the evidence attached. The developer's job shrinks from "investigate and fix" to "review and merge."

**It never merges anything on its own. A human always makes the final decision.**

## The five vulnerabilities it covers

| # | Vulnerability | Typical fix |
| --- | --- | --- |
| 1 | **Exposed credentials**: secrets hardcoded in source | Replace the literal with an environment variable read, add a `.env.example`, make sure `.env` is git-ignored |
| 2 | **CI/CD misconfiguration**: risky GitHub Actions workflows | Least-privilege `permissions`, untrusted expressions moved into `env:`, flags for unpinned actions and risky triggers |
| 3 | **Vulnerable dependencies**: outdated libraries with known flaws | Bump to the minimum safe version, then check nothing breaks |
| 4 | **Cross-site scripting (XSS)**: untrusted input rendered unsafely | Context-aware escaping or a Content Security Policy |
| 5 | **SQL injection**: queries built by string concatenation | Parameterized queries or the project's ORM pattern |

Today, classes 1 and 2 are implemented. Classes 3 to 5 are planned. They are being built one after another.

## How it works

```mermaid
flowchart TD
    A[Target repository] --> B[Copy into an isolated sandbox]
    B --> C[Detect: gitleaks, actionlint, Semgrep]
    C --> D[Mask secrets]
    D --> E[Triage: real, false alarm, or needs a human]
    E --> F[Patch: small, targeted fix]
    F --> G[Verify: re-scan the patched copy]
    G -->|passes| H[Package: branch, diff, evidence, rollback note]
    G -->|fails after 3 attempts| I[Report only, never a PR]
    H --> J[Dry-run output, or a pull request for human review]
```

Key ideas:

- **The original is never modified.** Every scan works on a temporary copy.
- **Known patterns are fixed by ordinary code.** Detection and fixes use trusted tools and deterministic logic. An AI model is reserved for ambiguous cases.
- **Fixes must prove themselves.** A fix that fails verification is never turned into a pull request.
- **Every fix carries a proof label:**
  - **Tier A:** the project's own tests pass before and after the fix.
  - **Tier B:** the project has no tests, so tests are generated first.
  - **Tier C:** only static checks were possible, and the label tells the reviewer to look closely.

Today, the pipeline produces **Tier C** fixes only.

## Tech stack

| Layer | Tools |
| --- | --- |
| Language | Python 3.11+ (developed on 3.12) |
| CLI | Click |
| Detection | [gitleaks](https://github.com/gitleaks/gitleaks), [actionlint](https://github.com/rhysd/actionlint), [Semgrep](https://semgrep.dev) (local rules only, telemetry off) |
| Git and PRs | Git, [GitHub CLI](https://cli.github.com) |
| AI model | Configurable provider (Anthropic or Gemini). A deterministic mock is the default, and all tests use it |
| Tests | pytest |
| Built with | Google Antigravity (development environment) |
| Planned | FastAPI, SQLite, Docker sandbox, osv-scanner, Playwright, a web dashboard |

## Roadmap

**v1: Git repositories**

- ✅ Product plan, roadmap and safety rules
- ✅ Benchmark: two intentionally vulnerable apps with 22 planted flaws, and a scorer (no AI calls)
- ✅ Detectors for exposed credentials and CI/CD misconfiguration
- ✅ Secret masking, repository allowlist and dry-run default
- ✅ Fixers, a static verifier and the `kampe scan` command (on the benchmark, 6 of 10 in-scope findings are verified, and the rest are reported for a human)
- ✅ Sandbox protection against path escapes
- 🔄 Sandbox hardening against symlinks in scanned repositories
- 🔄 A "needs human" outcome for fixes that should not be automated (unpinned actions, risky triggers)
- 🔄 Branch, commit and pull-request code (dry-run first)
- 🔄 Test on unseen code, and a security review of the tool itself
- ⬜ Vulnerable dependencies, Docker sandbox, Tier A and Tier B verification
- ⬜ SQL injection detection and fixes
- ⬜ XSS fixes and live-site probing (verified staging sites only)
- ⬜ API and web dashboard
- ⬜ Trials on real repositories, documentation and first release

## How to run it

> The project is early-stage, so expect rough edges. Commands assume Linux or macOS.

**Prerequisites**

- Python 3.11 or newer
- Git
- [gitleaks](https://github.com/gitleaks/gitleaks/releases), [actionlint](https://github.com/rhysd/actionlint/releases), [Semgrep](https://semgrep.dev/docs/getting-started/) and the [GitHub CLI](https://cli.github.com), each on your `PATH`

**Install**

```bash
git clone https://github.com/Ayomide01Elite/KampeSecure-project.git
cd KampeSecure-project/app_build/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pip install -r requirements-dev.txt   # test dependencies
```

**Scan a copy of a project (dry run, no network, mocked AI)**

```bash
cp -r /path/to/your/project /tmp/scan-copy
kampe scan /tmp/scan-copy -o report.json
```

The summary prints to the terminal, and `report.json` holds the findings, the verified fixes with their diffs, and the report-only findings with reasons. Your original project is never modified.

**Options**

| Option | Meaning |
| --- | --- |
| `--repo TEXT` | Target repository directory or GitHub identifier |
| `-o, --output PATH` | Where to write the JSON report |
| `--create-pr` | Enable pull-request creation (allowlisted repositories only; off by default) |
| `--live-llm` | Use a real AI model instead of the mock (off by default) |
| `--token-budget INTEGER` | Per-scan token cap |

**Run the tests**

```bash
pytest tests -q
```

The suite takes a few minutes, because it runs the real scanners against the benchmark.

**Safety notes**

- Keep keys and tokens in environment variables. Never commit a `.env` file.
- The `app_build/benchmark/` folder contains **intentionally vulnerable code and planted fake credentials**. Never deploy it. Some secret scanners, including GitHub push protection, may flag it.
- Only use `--live-llm` with synthetic data or code you are allowed to send to your chosen AI provider. Free tiers of some providers may use submitted content to improve their products.

## Limitations

This section is here on purpose. Please read it.

- **Early and incomplete.** Only 2 of the 5 vulnerability classes work today, and pull-request creation is not finished.
- **Weak proof for now.** Fixes are verified by re-scanning only (Tier C). A passing re-scan does not prove the program still behaves correctly. Review every change yourself.
- **Not every finding gets a fix.** Some, such as unpinned actions and risky workflow triggers, need a human. The tool says so instead of guessing.
- **Benchmark scores are a smoke test.** Some detection rules were written after seeing the benchmark's answer key. The real test is code the tool has never seen, and that test is not done yet.
- **Detection can miss things and raise false alarms.** It uses pattern-based tools and is not a complete security audit.
- **Narrow scope.** Git repositories on GitHub only, and Python and JavaScript/TypeScript are the planned languages.
- **No independent security review yet.** The tool reads other people's code, and scanned repositories can contain hostile input. Hardening is ongoing, and a full review is planned. Do not point it at code you cannot afford to expose.
- **Mocked AI by default.** Real-model behavior has not been evaluated.
- **Tested on Ubuntu Linux only.**

## License

To be decided.

# Skill: Security Review

## Rules
- Review only the code changed in this phase.
- Check token handling, webhook verification, sandbox network and resource limits, secret redaction in logs, prompt-injection exposure, and ownership verification before live probing.
- Save findings to production_artifacts/phase_<n>_security.md, each with file, line, severity and a suggested fix.
- Do not edit the code. The user decides what to change.
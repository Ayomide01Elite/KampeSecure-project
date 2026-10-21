---
description: description: Build one KampeSecure milestone with approval and review gates
---

When the user types `/buildphase <n>`, use `.agents/agents.md` and the files in `.agents/skills/`. The number <n> is the milestone number from docs/ROADMAP.md (0 for M0, 1 for M1, and so on).

1. Act as @architect and follow `plan_phase.md` for milestone <n>. Wait for the user to type "Approved", looping on feedback.
2. Act as @engineer and follow `build_phase.md`.
3. Act as @qa and follow `run_benchmark.md`. If the milestone is FAILED, return to step 2 once with the failures, then stop and report.
4. Act as @security and follow `security_review.md`.
5. Stop. Summarize the results and wait for the user to review the diff and the security notes. Do not start the next milestone.
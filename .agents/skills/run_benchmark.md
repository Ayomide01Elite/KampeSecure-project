# Skill: Run Benchmark

## Rules
- Run the test suite, then the scorer in app_build/benchmark.
- Save results to production_artifacts/phase_<n>_benchmark.md with precision, recall, false positives and verification pass rate for each vulnerability class.
- Compare with the previous phase. If any score dropped, or any fix broke a Tier A or Tier B build, mark the phase FAILED and list why.
- For phase 0 there is no previous score; report the baseline.
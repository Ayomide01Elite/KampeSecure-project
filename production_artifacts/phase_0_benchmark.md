# Phase 0 Benchmark Report: Baseline

**Phase:** Milestone 0 (M0)  
**Execution Date:** 2026-10-21  
**Target:** app_build/benchmark/  
**Status:** PASSED (Baseline Established)  

---

## 1. Test Suite Verification

### Flask Benchmark App (Tier A)
- **Framework:** Python / Flask
- **Runner:** `python3 -m unittest discover -s app_build/benchmark/flask_app/tests`
- **Tests Executed:** 6
- **Passed:** 6 (100%)
- **Failed:** 0
- **Status:** **GREEN** (Working baseline test suite confirmed)

### Express Benchmark App (Tier B)
- **Framework:** Node.js / Express
- **Runner:** `npm test`
- **Tests Executed:** 0 (Uninstrumented)
- **Status:** **CONFIRMED TIER B** (No tests configured, as required by PRD Section 3.4)

---

## 2. Milestone 0 Gate Verification: Empty Findings Run

Command:
```bash
python3 app_build/benchmark/score.py --findings app_build/benchmark/sample_findings_empty.json
```

### Metrics Summary
| Metric | Value | Target | Status |
|---|---|---|---|
| Total Ground Truth | 22 | 22 | Match |
| Total Findings | 0 | 0 | Match |
| True Positives (TP) | 0 | 0 | Match |
| False Positives (FP) | 0 | 0 | Match |
| False Negatives (FN) | 22 | 22 | Match |
| **Precision** | **0.00%** | Baseline | Match |
| **Recall** | **0.00%** | **0.00%** (Gate Criterion) | **PASSED** |
| **F1 Score** | **0.00%** | Baseline | Match |

### Breakdown by Vulnerability Class (Empty Findings Baseline)
| Class | Ground Truth | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `exposed_credentials` | 4 | 0 | 0 | 4 | 0.0% | 0.0% | 0.0% |
| `cicd_misconfiguration` | 6 | 0 | 0 | 6 | 0.0% | 0.0% | 0.0% |
| `vulnerable_dependencies` | 4 | 0 | 0 | 4 | 0.0% | 0.0% | 0.0% |
| `xss` | 4 | 0 | 0 | 4 | 0.0% | 0.0% | 0.0% |
| `sql_injection` | 4 | 0 | 0 | 4 | 0.0% | 0.0% | 0.0% |

---

## 3. Full Ground Truth Fixture Verification

Command:
```bash
python3 app_build/benchmark/score.py --findings app_build/benchmark/sample_findings_full.json
```

### Metrics Summary
| Metric | Value | Status |
|---|---|---|
| Total Ground Truth | 22 | Match |
| Total Findings | 22 | Match |
| True Positives (TP) | 22 | 100% Match |
| False Positives (FP) | 0 | Zero FPs |
| False Negatives (FN) | 0 | Zero Misses |
| **Precision** | **100.00%** | **PASSED** |
| **Recall** | **100.00%** | **PASSED** |
| **F1 Score** | **100.00%** | **PASSED** |

### Breakdown by Vulnerability Class (Full Fixture)
| Class | Ground Truth | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `exposed_credentials` | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `cicd_misconfiguration` | 6 | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `vulnerable_dependencies` | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `xss` | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `sql_injection` | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |

---

## 4. Milestone 0 Sign-Off
- Both benchmark apps exist and execute locally.
- Test suites correctly reflect Tier A (Flask) and Tier B (Express).
- Plain Python scorer runs deterministically with zero LLM calls.
- Empty findings run verified at 0.00% recall.
- Milestone 0 exit criterion is **MET**.

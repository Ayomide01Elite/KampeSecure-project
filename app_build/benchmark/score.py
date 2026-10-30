#!/usr/bin/env python3
"""
=============================================================================
KampeSecure Benchmark Scorer (Plain Python - Zero LLM Calls)
Evaluates security scanner findings against ground truth.
Reports Precision, Recall, False Positives, and F1 Score.
=============================================================================
"""

import argparse
import json
import os
import sys
from collections import defaultdict
from pathlib import Path


# Canonical vulnerability class identifiers
CANONICAL_CLASSES = [
    "exposed_credentials",
    "cicd_misconfiguration",
    "vulnerable_dependencies",
    "xss",
    "sql_injection",
]

# Synonym mappings for flexible scanner output parsing
CLASS_SYNONYMS = {
    # Class 1: Exposed Credentials
    "exposed_credentials": "exposed_credentials",
    "exposed credentials": "exposed_credentials",
    "credentials": "exposed_credentials",
    "credential": "exposed_credentials",
    "secret": "exposed_credentials",
    "secrets": "exposed_credentials",
    "exposed_secret": "exposed_credentials",
    "hardcoded_secret": "exposed_credentials",
    "gitleaks": "exposed_credentials",
    "api_key": "exposed_credentials",
    # Class 2: CI/CD Misconfiguration
    "cicd_misconfiguration": "cicd_misconfiguration",
    "ci/cd misconfiguration": "cicd_misconfiguration",
    "cicd": "cicd_misconfiguration",
    "ci/cd": "cicd_misconfiguration",
    "workflow": "cicd_misconfiguration",
    "github_actions": "cicd_misconfiguration",
    "actionlint": "cicd_misconfiguration",
    "pipeline": "cicd_misconfiguration",
    # Class 3: Vulnerable Dependencies
    "vulnerable_dependencies": "vulnerable_dependencies",
    "vulnerable dependencies": "vulnerable_dependencies",
    "dependencies": "vulnerable_dependencies",
    "dependency": "vulnerable_dependencies",
    "outdated_dependencies": "vulnerable_dependencies",
    "cve": "vulnerable_dependencies",
    "osv": "vulnerable_dependencies",
    "osv-scanner": "vulnerable_dependencies",
    "sca": "vulnerable_dependencies",
    # Class 4: XSS
    "xss": "xss",
    "cross-site scripting": "xss",
    "cross_site_scripting": "xss",
    "cross-site-scripting": "xss",
    "reflected_xss": "xss",
    "stored_xss": "xss",
    # Class 5: SQL Injection
    "sql_injection": "sql_injection",
    "sql injection": "sql_injection",
    "sqli": "sql_injection",
    "sql-injection": "sql_injection",
}


def normalize_class(class_name: str) -> str:
    """Normalize arbitrary class name to canonical identifier."""
    if not class_name:
        return "unknown"
    cleaned = str(class_name).strip().lower().replace("-", "_")
    if cleaned in CLASS_SYNONYMS:
        return CLASS_SYNONYMS[cleaned]
    # Check substring matches
    for key, canonical in CLASS_SYNONYMS.items():
        if key in cleaned:
            return canonical
    return cleaned


def normalize_path(path_str: str) -> str:
    """Normalize file path for cross-platform and relative matching."""
    if not path_str:
        return ""
    p = str(path_str).replace("\\", "/").strip()
    if p.startswith("./"):
        p = p[2:]
    return p


def paths_match(gt_path: str, finding_path: str) -> bool:
    """Check if scanner finding path matches ground truth path."""
    n_gt = normalize_path(gt_path)
    n_f = normalize_path(finding_path)

    if n_gt == n_f:
        return True
    if n_f.endswith(n_gt) or n_gt.endswith(n_f):
        return True
    # Match by base filename if unique
    if Path(n_gt).name == Path(n_f).name:
        # Verify parent directory context
        if Path(n_gt).parent.name == Path(n_f).parent.name:
            return True
    return False


def load_findings(findings_source: str) -> list:
    """Load findings from file or JSON string."""
    if not findings_source:
        return []

    # If it's a file path
    path = Path(findings_source)
    if path.is_file():
        with open(path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if not content:
                return []
            data = json.loads(content)
    else:
        # Try parsing as JSON string directly
        data = json.loads(findings_source)

    # Normalize structure: array vs wrapped dict
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ["findings", "results", "issues", "matches", "vulnerabilities"]:
            if key in data and isinstance(data[key], list):
                return data[key]
        return [data]
    return []


def parse_finding_fields(finding: dict) -> tuple:
    """Extract (file, line, class, description) from finding dictionary."""
    # File extraction
    file_path = ""
    for k in ["file", "path", "filename", "filepath", "uri", "target", "file_path"]:
        if k in finding and finding[k]:
            file_path = str(finding[k])
            break

    # Line extraction
    line_num = 0
    for k in ["line", "line_number", "lineNumber", "start_line", "startLine", "start"]:
        if k in finding and finding[k] is not None:
            try:
                line_num = int(finding[k])
                break
            except (ValueError, TypeError):
                pass

    # Class extraction
    raw_class = ""
    for k in ["class", "vulnerability_class", "vulnerabilityClass", "type", "category", "rule_id", "ruleId"]:
        if k in finding and finding[k]:
            raw_class = str(finding[k])
            break

    description = finding.get("description", finding.get("message", ""))
    return normalize_path(file_path), line_num, normalize_class(raw_class), description


def evaluate(ground_truth_list: list, findings_list: list, line_tolerance: int = 2) -> dict:
    """
    Perform evaluation of findings against ground truth.
    Returns detailed metrics dict.
    """
    # Separate scorable findings from maintenance advisories
    scorable_findings = []
    maintenance_advisories = []
    for f in findings_list:
        if isinstance(f, dict) and (
            f.get("type") == "maintenance_advisory"
            or f.get("category") == "maintenance_advisory"
            or f.get("class") == "maintenance_advisory"
        ):
            maintenance_advisories.append(f)
        else:
            scorable_findings.append(f)

    # Track status of ground truth entries
    gt_matched = {}  # gt_id -> {"finding_index": idx, "line_distance": dist}
    finding_matched = set()  # finding_index set

    # Match true positives
    for gt in ground_truth_list:
        gt_id = gt["id"]
        gt_file = gt["file"]
        gt_line = gt["line"]
        gt_class = normalize_class(gt["class"])

        for idx, finding in enumerate(scorable_findings):
            if idx in finding_matched:
                continue

            f_file, f_line, f_class, _ = parse_finding_fields(finding)

            # Check class match
            if f_class != gt_class:
                continue

            # Check path match
            if not paths_match(gt_file, f_file):
                continue

            # Check line tolerance (allow +/- tolerance)
            # File-level matching (line 0) is allowed ONLY for vulnerable_dependencies class
            line_matched = False
            line_dist = 0
            if f_line == 0:
                if gt_class == "vulnerable_dependencies":
                    line_matched = True
                    line_dist = 0
            elif abs(f_line - gt_line) <= line_tolerance:
                line_matched = True
                line_dist = abs(f_line - gt_line)

            if line_matched:
                gt_matched[gt_id] = {
                    "finding_index": idx,
                    "line_distance": line_dist,
                }
                finding_matched.add(idx)
                break

    # Categorize results
    true_positives = []
    false_negatives = []
    false_positives = []

    for gt in ground_truth_list:
        gt_id = gt["id"]
        if gt_id in gt_matched:
            m_info = gt_matched[gt_id]
            f_idx = m_info["finding_index"]
            f_data = scorable_findings[f_idx]
            true_positives.append({
                "ground_truth": gt,
                "finding": f_data,
                "line_distance": m_info["line_distance"],
            })
        else:
            false_negatives.append(gt)

    for idx, finding in enumerate(scorable_findings):
        if idx not in finding_matched:
            f_file, f_line, f_class, f_desc = parse_finding_fields(finding)
            false_positives.append({
                "index": idx,
                "file": f_file,
                "line": f_line,
                "class": f_class,
                "raw_finding": finding
            })

    # Overall Metrics
    tp_count = len(true_positives)
    fp_count = len(false_positives)
    fn_count = len(false_negatives)
    total_gt = len(ground_truth_list)

    precision = tp_count / (tp_count + fp_count) if (tp_count + fp_count) > 0 else 0.0
    recall = tp_count / total_gt if total_gt > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    # Class Breakdown
    class_metrics = {}
    for c in CANONICAL_CLASSES:
        gt_c = [gt for gt in ground_truth_list if normalize_class(gt["class"]) == c]
        tp_c = [tp for tp in true_positives if normalize_class(tp["ground_truth"]["class"]) == c]
        fn_c = [fn for fn in false_negatives if normalize_class(fn["class"]) == c]
        fp_c = [fp for fp in false_positives if fp["class"] == c]

        c_total = len(gt_c)
        c_tp = len(tp_c)
        c_fp = len(fp_c)
        c_fn = len(fn_c)

        c_prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) > 0 else 0.0
        c_rec = c_tp / c_total if c_total > 0 else 0.0
        c_f1 = (2 * c_prec * c_rec) / (c_prec + c_rec) if (c_prec + c_rec) > 0 else 0.0

        class_metrics[c] = {
            "ground_truth_total": c_total,
            "true_positives": c_tp,
            "false_positives": c_fp,
            "false_negatives": c_fn,
            "precision": round(c_prec, 4),
            "recall": round(c_rec, 4),
            "f1_score": round(c_f1, 4),
        }

    # App Breakdown
    app_metrics = {}
    for app_name in ["flask_app", "express_app"]:
        gt_app = [gt for gt in ground_truth_list if gt.get("app") == app_name]
        tp_app = [tp for tp in true_positives if tp["ground_truth"].get("app") == app_name]
        fn_app = [fn for fn in false_negatives if fn.get("app") == app_name]
        fp_app = [fp for fp in false_positives if app_name in fp["file"]]

        a_total = len(gt_app)
        a_tp = len(tp_app)
        a_fp = len(fp_app)
        a_fn = len(fn_app)

        a_prec = a_tp / (a_tp + a_fp) if (a_tp + a_fp) > 0 else 0.0
        a_rec = a_tp / a_total if a_total > 0 else 0.0
        a_f1 = (2 * a_prec * a_rec) / (a_prec + a_rec) if (a_prec + a_rec) > 0 else 0.0

        app_metrics[app_name] = {
            "ground_truth_total": a_total,
            "true_positives": a_tp,
            "false_positives": a_fp,
            "false_negatives": a_fn,
            "precision": round(a_prec, 4),
            "recall": round(a_rec, 4),
            "f1_score": round(a_f1, 4),
        }

    return {
        "summary": {
            "total_ground_truth": total_gt,
            "total_findings": len(scorable_findings),
            "true_positives": tp_count,
            "false_positives": fp_count,
            "false_negatives": fn_count,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "line_tolerance": line_tolerance,
            "maintenance_advisories_count": len(maintenance_advisories),
        },
        "by_class": class_metrics,
        "by_app": app_metrics,
        "details": {
            "matched": [
                {
                    "gt_id": tp["ground_truth"]["id"],
                    "class": tp["ground_truth"]["class"],
                    "file": tp["ground_truth"]["file"],
                    "gt_line": tp["ground_truth"]["line"],
                    "finding_line": parse_finding_fields(tp["finding"])[1],
                    "line_distance": tp.get("line_distance", 0),
                    "evidence": tp["finding"].get("evidence", [tp["finding"].get("detector")] if tp["finding"].get("detector") else []),
                }
                for tp in true_positives
            ],
            "missed": [{"gt_id": fn["id"], "class": fn["class"], "file": fn["file"], "line": fn["line"]} for fn in false_negatives],
            "false_positives": false_positives,
            "maintenance_advisories": maintenance_advisories,
        }
    }


def format_text_report(report: dict, verbose: bool = False) -> str:
    """Generate human-readable terminal report."""
    summary = report["summary"]
    lines = []
    lines.append("=" * 76)
    lines.append("          KampeSecure Benchmark Evaluation Report (Milestone 0)")
    lines.append("=" * 76)
    lines.append(f" Total Ground Truth : {summary['total_ground_truth']}")
    lines.append(f" Total Findings     : {summary['total_findings']}")
    lines.append(f" True Positives (TP): {summary['true_positives']}")
    lines.append(f" False Positives(FP): {summary['false_positives']}")
    lines.append(f" False Negatives(FN): {summary['false_negatives']}")
    lines.append("-" * 76)
    lines.append(f" Precision          : {summary['precision'] * 100:.2f}%")
    lines.append(f" Recall             : {summary['recall'] * 100:.2f}%")
    lines.append(f" F1 Score           : {summary['f1_score'] * 100:.2f}%")
    lines.append("=" * 76)

    # Class Breakdown Table
    lines.append("\nBreakdown by Vulnerability Class:")
    lines.append(f"{'Class':<26} {'GT':<5} {'TP':<5} {'FP':<5} {'FN':<5} {'Precision':<10} {'Recall':<10} {'F1':<8}")
    lines.append("-" * 76)
    for c, m in report["by_class"].items():
        p_str = f"{m['precision']*100:.1f}%"
        r_str = f"{m['recall']*100:.1f}%"
        f_str = f"{m['f1_score']*100:.1f}%"
        lines.append(f"{c:<26} {m['ground_truth_total']:<5} {m['true_positives']:<5} {m['false_positives']:<5} {m['false_negatives']:<5} {p_str:<10} {r_str:<10} {f_str:<8}")

    # App Breakdown Table
    lines.append("\nBreakdown by Target Application:")
    lines.append(f"{'Application':<26} {'GT':<5} {'TP':<5} {'FP':<5} {'FN':<5} {'Precision':<10} {'Recall':<10} {'F1':<8}")
    lines.append("-" * 76)
    for app_name, m in report["by_app"].items():
        p_str = f"{m['precision']*100:.1f}%"
        r_str = f"{m['recall']*100:.1f}%"
        f_str = f"{m['f1_score']*100:.1f}%"
        lines.append(f"{app_name:<26} {m['ground_truth_total']:<5} {m['true_positives']:<5} {m['false_positives']:<5} {m['false_negatives']:<5} {p_str:<10} {r_str:<10} {f_str:<8}")

    # Matches with line distance > 0
    dist_matches = [m for m in report["details"].get("matched", []) if m.get("line_distance", 0) > 0]
    lines.append("\nMatches with Line Distance > 0:")
    if dist_matches:
        for m in dist_matches:
            evidence_str = f" [evidence: {', '.join(m['evidence'])}]" if m.get("evidence") else ""
            lines.append(f"  - [{m['gt_id']}] {m['class']} at {m['file']}: GT line {m['gt_line']} vs Finding line {m['finding_line']} (distance: {m['line_distance']}){evidence_str}")
    else:
        lines.append("  (None — all matches have exact line distance 0)")

    # Maintenance Advisories (displayed but not scored)
    advisories = report["details"].get("maintenance_advisories", [])
    if advisories:
        lines.append("\nMaintenance Advisories (displayed but not scored):")
        for adv in advisories:
            adv_file = adv.get("file", "")
            adv_line = adv.get("line", "")
            adv_desc = adv.get("description", adv.get("message", ""))
            lines.append(f"  - {adv_file}:{adv_line} {adv_desc}")

    if verbose and report["details"]["missed"]:
        lines.append("\nMissed Vulnerabilities (False Negatives):")
        for fn in report["details"]["missed"]:
            lines.append(f"  - [{fn['gt_id']}] {fn['class']} at {fn['file']}:{fn['line']}")

    if verbose and report["details"]["false_positives"]:
        lines.append("\nFalse Positives:")
        for fp in report["details"]["false_positives"]:
            lines.append(f"  - {fp['class']} at {fp['file']}:{fp['line']}")

    lines.append("=" * 76)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="KampeSecure Benchmark Evaluation Scorer")
    parser.add_argument(
        "--findings", "-f",
        default="",
        help="Path to scanner findings JSON file (or empty for empty findings test)"
    )
    parser.add_argument(
        "--ground-truth", "-g",
        default=str(Path(__file__).parent / "ground_truth.json"),
        help="Path to ground truth JSON file"
    )
    parser.add_argument(
        "--tolerance", "-t",
        type=int,
        default=2,
        help="Line number tolerance window (+/- lines, default: 2)"
    )
    parser.add_argument(
        "--output", "-o",
        help="Optional path to output JSON evaluation results"
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Include detailed lists of missed items and false positives"
    )

    args = parser.parse_args()

    # Load ground truth
    gt_path = Path(args.ground_truth)
    if not gt_path.is_file():
        print(f"Error: Ground truth file not found: {gt_path}", file=sys.stderr)
        sys.exit(1)

    with open(gt_path, "r", encoding="utf-8") as f:
        gt_data = json.load(f)

    gt_vulnerabilities = gt_data.get("vulnerabilities", [])

    # Load findings
    findings = load_findings(args.findings)

    # Evaluate
    report = evaluate(gt_vulnerabilities, findings, line_tolerance=args.tolerance)

    # Output results
    if args.format == "json":
        output_str = json.dumps(report, indent=2)
    else:
        output_str = format_text_report(report, verbose=args.verbose)

    print(output_str)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as out_f:
            json.dump(report, out_f, indent=2)
        print(f"\nSaved evaluation report to {args.output}")

    sys.exit(0)


if __name__ == "__main__":
    main()

"""Command Line Interface for KampeSecure.

Commands:
  kampe scan <repo> [options]

CRITICAL SECURITY RULES:
- --dry-run is the default. Pushing or PR creation requires explicit opt-in.
- Target repo allowlist is enforced: only 'Ayomide01Elite/kampe-test-repo' can be targeted for PRs.
- Operates on a safe temporary sandbox copy. Original code is never modified in place.
- --live-llm is disabled by default; uses MockLLMProvider.
"""

import json
import sys
from pathlib import Path
from typing import Optional

import click

from kampe.config import ALLOWED_REPOS, DEFAULT_TOKEN_BUDGET, is_repo_allowed, validate_repo_for_pr
from kampe.engine.coordinator import EngineLoop
from kampe.engine.verifier import TIER_C_LABEL


@click.group()
def cli():
    """KampeSecure: Autonomous Security Agent CLI."""
    pass


@cli.command("scan")
@click.argument("target_path", required=False, type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option("--repo", "repo_option", default=None, help="Target repository directory or GitHub identifier.")
@click.option("--output", "-o", default=None, type=click.Path(), help="Output path for scan report JSON.")
@click.option("--create-pr", is_flag=True, default=False, help="Enable PR creation (requires repo allowlist validation).")
@click.option("--live-llm", is_flag=True, default=False, help="Enable live LLM API calls instead of MockLLMProvider.")
@click.option("--token-budget", default=DEFAULT_TOKEN_BUDGET, type=int, help="Per-scan token budget cap.")
def scan_cmd(
    target_path: Optional[str],
    repo_option: Optional[str],
    output: Optional[str],
    create_pr: bool,
    live_llm: bool,
    token_budget: int,
):
    """Scan a repository, triage vulnerabilities, apply fixes, and verify statically."""
    target_dir = target_path or repo_option
    if not target_dir:
        click.echo("Error: Please provide a target directory to scan (e.g. 'kampe scan app_build/benchmark/flask_app')", err=True)
        sys.exit(1)

    target_path_obj = Path(target_dir).resolve()
    if not target_path_obj.exists():
        click.echo(f"Error: Target path does not exist: {target_dir}", err=True)
        sys.exit(1)

    click.echo("=" * 70)
    click.echo("KampeSecure Autonomous Security Pipeline")
    click.echo("=" * 70)
    click.echo(f"Target Directory: {target_path_obj}")
    click.echo(f"Mode            : {'DRY RUN (PR creation disabled)' if not create_pr else 'LIVE PR (Pending Approval)'}")
    click.echo(f"LLM Provider    : {'Live LLM' if live_llm else 'MockLLMProvider (deterministic offline)'}")
    click.echo(f"Token Budget    : {token_budget}")
    click.echo("=" * 70)

    # If PR creation is requested, validate repo against allowlist immediately
    repo_name = "Ayomide01Elite/kampe-test-repo"
    if create_pr:
        try:
            validate_repo_for_pr(repo_name)
        except ValueError as err:
            click.echo(f"Security Policy Rejection: {err}", err=True)
            sys.exit(1)

    # Run engine loop
    click.echo("\n[1/4] Initializing isolated sandbox copy...")
    engine = EngineLoop(live_llm=live_llm, max_attempts=3)

    click.echo("[2/4] Executing detectors & secret masking...")
    click.echo("[3/4] Running triage, surgical patching, and static verification...")
    result = engine.run(str(target_path_obj), repo_name=repo_name)

    click.echo("[4/4] Packaging verified remediation...")
    click.echo("\n" + "=" * 70)
    click.echo("PIPELINE EXECUTION SUMMARY")
    click.echo("=" * 70)
    click.echo(f"Total Discovered Findings : {result.total_findings}")
    click.echo(f"Triaged True Positives   : {result.triaged_true_positives}")
    click.echo(f"Verified Fixes (Tier C)  : {len(result.verified_fixes)}")
    click.echo(f"Report-Only Findings     : {len(result.report_only_findings)}")
    click.echo(f"Skipped Findings         : {len(result.skipped_findings)}")

    if result.verified_fixes:
        click.echo("\nVerified Remediation Packages (Tier C):")
        for idx, pkg in enumerate(result.verified_fixes, start=1):
            click.echo(f"\n--- Package {idx}: {pkg.title} ---")
            click.echo(f"Branch     : {pkg.branch}")
            click.echo(f"Tier Label : {pkg.tier_label}")
            click.echo(f"Rollback   : {pkg.rollback_notes}")

    if result.report_only_findings:
        click.echo("\nReport-Only Findings (Failed verification after 3 attempts or needs human):")
        for finding, reason in result.report_only_findings:
            click.echo(f"  - {finding.file}:{finding.line} [{finding.vulnerability_class.value}]")
            click.echo(f"    Reason: {reason}")

    # Output JSON report if requested
    if output:
        out_data = {
            "target": str(target_path_obj),
            "summary": {
                "total_findings": result.total_findings,
                "verified_fixes": len(result.verified_fixes),
                "report_only_findings": len(result.report_only_findings),
            },
            "verified_packages": [p.model_dump() for p in result.verified_fixes],
            "report_only": [
                {"finding": f.to_benchmark_dict(), "reason": r}
                for f, r in result.report_only_findings
            ],
            "diff": result.sandbox_diff,
        }
        with open(output, "w", encoding="utf-8") as fp:
            json.dump(out_data, fp, indent=2)
        click.echo(f"\nReport written to: {output}")

    click.echo("=" * 70)


def main():
    cli()


if __name__ == "__main__":
    main()

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from triage import ai_review, buildcheck, fp_review, reputation, watch
from triage.discord import AI_SKIPPED_NOTICE, Discord, report_embed
from triage.github_api import GitHub
from triage.repo_ops import RepoOps

CACHE_DIR = Path.home() / ".cache" / "issue-triage"


def run_buildcheck(options: argparse.Namespace, discord: Discord | None) -> int:
    feed_check = getattr(options, "feed_check", None)
    if feed_check:
        Path(feed_check).unlink(missing_ok=True)
    ranks = reputation.tranco_ranks(CACHE_DIR / "tranco")
    stats = Path(options.stats)
    report = buildcheck.check(Path(options.repo_root), Path(options.old), Path(options.new), Path(options.base), stats, ranks)
    if feed_check:
        Path(feed_check).write_text(json.dumps({
            "successful": True,
            "held": report.hold,
            "feed_problems": [asdict(problem) for problem in report.feed_problems],
        }, indent=2) + "\n")
    write_outputs(report.hold, "", "list shrank" if report.hold else "")
    apply_review(report)
    text = buildcheck.summary(report)
    print(text)
    if not report.hold:
        stats.write_text(json.dumps(report.counts, indent=2) + "\n")
    if discord:
        title = "Weekly build HELD" if report.hold else "Weekly build check"
        discord.send(title + ".", report_embed(title, text, run_url(), report.needs_attention), ping=report.needs_attention)
    return 0


def apply_review(report: buildcheck.BuildReport) -> None:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print(f"::warning::{AI_SKIPPED_NOTICE}", file=sys.stderr)
        report.review_note = AI_SKIPPED_NOTICE + (" The new blocks above are unreviewed." if report.single_source else "")
        return
    if not report.single_source:
        return
    try:
        verdicts = fp_review.review(report.single_source, os.environ.get("VIRUSTOTAL_API_KEY", ""), api_key)
    except ai_review.AIUnavailable as error:
        print(f"::warning::AI review of new blocks unavailable: {error}", file=sys.stderr)
        report.review_note = f"**The AI review of new blocks failed**, so these are unreviewed. {error.kind}: {error.detail}"
        return
    except Exception as error:
        print(f"::warning::evidence for the AI review of new blocks failed: {type(error).__name__}", file=sys.stderr)
        report.review_note = f"**The AI review of new blocks did not run**, so these are unreviewed. Collecting its evidence failed ({type(error).__name__})."
        return
    for block in report.single_source:
        if found := verdicts.get(block.domain):
            block.verdict, block.reason = found.verdict, found.reason
    if len(report.single_source) > fp_review.MAX_REVIEWS:
        report.review_note = f"Only the top {fp_review.MAX_REVIEWS} were reviewed."


def run_watch(options: argparse.Namespace, discord: Discord | None) -> int:
    root = Path(options.repo_root)
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
    github = GitHub.from_env()
    if options.task == "held":
        finding, rose = watch.held(github, vt_key)
        for number in rose:
            RepoOps(github).dispatch("issue-triage.yml", {"issue": str(number)})
    elif options.task == "remediated":
        finding = watch.remediated(root, vt_key)
    else:
        finding = watch.scorecard(root)
    print(finding.text)
    if discord and (finding.urgent or options.task != "held"):
        title = {"held": "Held block requests", "remediated": "Review-if-remediated entries", "scorecard": "Feed false-positive scorecard"}[options.task]
        discord.send(title + ".", report_embed(title, finding.text, run_url(), finding.urgent), ping=finding.urgent)
    return 0


def run_url() -> str:
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repository = os.environ.get("GITHUB_REPOSITORY", "zachlagden/Pi-hole-Optimized-Blocklists")
    run_id = os.environ.get("GITHUB_RUN_ID")
    return f"{server}/{repository}/actions/runs/{run_id}" if run_id else f"{server}/{repository}"


def write_outputs(run: bool, trigger: str, reason: str) -> None:
    target = os.environ.get("GITHUB_OUTPUT")
    if not target:
        return
    with open(target, "a") as handle:
        handle.write(f"run={'true' if run else 'false'}\n")
        handle.write(f"trigger={' '.join(trigger.split())}\n")
        handle.write(f"reason={' '.join(reason.split())}\n")

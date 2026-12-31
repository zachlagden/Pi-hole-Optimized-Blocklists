import argparse
import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import TypeVar

from triage import (
    ai_review, command_runner, dns_chain, domain_extraction, general, lint, live, page_hosts, published, render, reputation, rerun,
    scheduled, screenshot, signals, titles, verdict, wayback,
)
from triage.coverage import active_custom_matches, build_coverage, custom_wildcards, overridden_above
from triage.discord import AI_SKIPPED_NOTICE, Discord, ai_failure_field, plain_embed, triage_embed
from triage.domains import registrable, self_and_parents, shared_platform
from triage.evidence import Evidence
from triage.github_api import GitHub
from triage.issue_form import IssueRequest, from_issue
from triage.labels import NEEDS_INFO, LabelPlan, merge, plan_impact, plan_needs_info, plan_type
from triage.materials import collect_materials
from triage.policy import TYPOSQUAT_POOL
from triage.repo_state import custom_matches, whitelist_matches
from triage.state import TriageState, parse_state
from triage.sources import apply_whitelist, load_sources, scan_sources
from triage.typosquat import find_imitation, find_lookalikes

T = TypeVar("T")
CACHE_DIR = Path.home() / ".cache" / "issue-triage"
DISCORD_LEAD_LIMIT = 1200


def attempt(evidence: Evidence, label: str, action: Callable[[], T], default: T) -> T:
    try:
        return action()
    except Exception as error:
        evidence.failures.append(f"{label}: {type(error).__name__}: {error}")
        print(f"::warning::{label} failed: {type(error).__name__}: {error}", file=sys.stderr)
        return default


def gather_repo_and_sources(evidence: Evidence, repo_root: Path) -> None:
    domain, apex = evidence.domain, evidence.apex
    evidence.whitelist = whitelist_matches(repo_root, domain)
    evidence.cname = attempt(evidence, "CNAME chain", lambda: dns_chain.resolve_host(domain), None)
    hops = evidence.cname_hops
    targets = set(self_and_parents(domain)) | {apex} | {name for hop in hops for name in self_and_parents(hop)}
    sources = load_sources(repo_root)
    evidence.sources = attempt(evidence, "source scan", lambda: scan_sources(sources, targets), [])
    custom = {name: custom_matches(repo_root, name) for name in dict.fromkeys([domain, apex, *hops])}
    wildcards = {wildcard for matches in custom.values() for wildcard in custom_wildcards(matches)}
    overridden = apply_whitelist(evidence.sources, (repo_root / "whitelist.txt").read_text(), wildcards)
    custom = {name: active_custom_matches(matches, overridden) for name, matches in custom.items()}
    evidence.custom = custom[domain]
    evidence.overridden = overridden_above(domain, overridden)
    evidence.coverage = build_coverage(domain, evidence.sources, evidence.custom, evidence.whitelist)
    if apex != domain:
        evidence.apex_coverage = build_coverage(apex, evidence.sources, custom[apex], whitelist_matches(repo_root, apex))
    evidence.cname_coverage = [
        build_coverage(hop, evidence.sources, custom[hop], whitelist_matches(repo_root, hop)) for hop in hops
    ]
    evidence.published = attempt(evidence, "published lists", lambda: published.search_published({domain, apex, *hops}), None)
    for item in evidence.published.failed if evidence.published else []:
        print(f"::warning::published list {item.name} could not be checked: {item.error}", file=sys.stderr)


def gather_reputation(evidence: Evidence, vt_key: str | None) -> None:
    names = [evidence.domain] + ([evidence.apex] if evidence.apex != evidence.domain else [])
    if vt_key:
        records = [attempt(evidence, f"VirusTotal {name}", partial(reputation.virustotal, name, vt_key), None) for name in names]
        evidence.virustotal = [vt for vt in records if vt is not None]
    if not evidence.platform:
        evidence.registration = attempt(evidence, "RDAP", lambda: reputation.registration(evidence.apex), None)
        evidence.archive = attempt(evidence, "Wayback Machine", lambda: wayback.history(evidence.apex), None)
    ranks: dict[str, int] = attempt(evidence, "Tranco", lambda: reputation.tranco_ranks(CACHE_DIR / "tranco"), {})
    evidence.tranco_checked = bool(ranks)
    evidence.tranco_rank = ranks.get(evidence.domain)
    evidence.apex_tranco_rank = ranks.get(evidence.apex)
    if evidence.request.kind == "block" and ranks:
        evidence.lookalikes = find_lookalikes(evidence.domain, ranks, TYPOSQUAT_POOL)
        evidence.imitation = find_imitation(evidence.domain, ranks, TYPOSQUAT_POOL)


def gather_live(evidence: Evidence, take_screenshot: bool) -> None:
    evidence.addresses = live.resolve(evidence.domain)
    evidence.fetches = attempt(evidence, "live fetch", lambda: live.fetch_all(evidence.domain), [])
    evidence.cloaking = live.cloaking_summary(evidence.fetches)
    request = evidence.request
    texts = [request.raw_domain, request.evidence, request.details, request.body] + [c.body for c in request.thread]
    urls = live.quoted_urls("\n".join(texts), evidence.domain, limit=5)
    evidence.quoted_fetches = [attempt(evidence, f"fetch {url}", partial(live.fetch_url, url, "desktop"), live.Fetch("desktop", url)) for url in urls]
    if request.kind == "allow":
        evidence.page_references = attempt(evidence, "example pages", lambda: page_hosts.check_pages(request, evidence.domain), [])
    live_quoted = next((f.chain[0] for f in evidence.quoted_fetches if f.status and f.status < 400), None)
    if take_screenshot and evidence.addresses:
        evidence.capture = attempt(evidence, "screenshot", lambda: screenshot.capture(evidence.domain, live_quoted), None)
        if evidence.capture and evidence.capture.error:
            evidence.failures.append(f"screenshot: {evidence.capture.error}")


def gather(request: IssueRequest, repo_root: Path, github: GitHub, options: argparse.Namespace) -> Evidence:
    domain = request.domain or ""
    evidence = Evidence(request=request, domain=domain, apex=registrable(domain), platform=shared_platform(domain))
    gather_repo_and_sources(evidence, repo_root)
    gather_reputation(evidence, os.environ.get("VIRUSTOTAL_API_KEY"))
    gather_live(evidence, not options.no_screenshot)
    evidence.materials = attempt(evidence, "referenced materials", lambda: collect_materials(request, github), [])
    evidence.reporter = attempt(evidence, "reporter lookup", lambda: github.reporter(request.author, domain), None)
    return evidence


def invalid_domain_comment(request: IssueRequest, state: TriageState) -> str:
    raw = render.safe(request.raw_domain, 120)
    held = f"the domain field holds `{raw}`" if raw else "the domain field is empty"
    named = ", ".join(f"`{domain}`" for domain in request.domain_candidates[:5])
    rest = f"the rest of the issue names more than one domain ({named})" if named else "the rest of the issue names no domain it could use"
    return (
        f"{render.MARKER}\nThanks for the report. The triage bot could not tell which domain it is about: {held}, and {rest}.\n\n"
        "Please reply with the exact domain, or edit the issue so the domain field holds it, such as `example.com` "
        "with no `https://` and no path. The triage runs again when you do.\n"
        + state.to_marker()
    )


def write_dry_run(options, number: int, comment: str | None, embed: dict, png: bytes | None, plan: LabelPlan, title: titles.TitlePlan | None = None) -> None:
    out = Path(options.out)
    out.mkdir(parents=True, exist_ok=True)
    if comment:
        (out / f"issue-{number}.md").write_text(comment)
    (out / f"issue-{number}-discord.json").write_text(json.dumps(embed, indent=2, default=str))
    (out / f"issue-{number}-labels.json").write_text(json.dumps({"add": sorted(plan.add), "remove": sorted(plan.remove), "notes": plan.notes}, indent=2))
    if png:
        (out / f"issue-{number}.png").write_bytes(png)
    if comment:
        print(comment)
    if title:
        print(titles.describe(title))
    print(f"Dry run written to {out}. No comment, label or Discord message was sent.")


def ai_failures(
    classification: ai_review.Classification | None, review: ai_review.Review | None = None, title: titles.TitlePlan | None = None,
    extraction: domain_extraction.Extraction | None = None,
) -> list[str]:
    failures = []
    if classification and classification.error:
        failures.append(f"Issue classification: {classification.error}")
    if title and title.error:
        failures.append(f"Issue title: {title.error}")
    if extraction and extraction.error:
        failures.append(f"Domain extraction: {extraction.error}")
    if review and review.error:
        failures.append(f"Issue review: {review.error}")
    return failures


def ai_key_missing(options: argparse.Namespace) -> bool:
    return not getattr(options, "no_ai", False) and not os.environ.get("ANTHROPIC_API_KEY")


def deliver(
    github: GitHub, discord: Discord | None, options, number: int, comment: str | None, embed: dict, png: bytes | None,
    plan: LabelPlan, text: str | None = None, failures: list[str] | None = None, title: titles.TitlePlan | None = None,
    lead: str = "",
) -> int:
    if failures:
        embed.setdefault("fields", []).append(ai_failure_field(failures))
    skipped = ai_key_missing(options)
    if skipped:
        print(f"::warning::{AI_SKIPPED_NOTICE}", file=sys.stderr)
    if options.dry_run:
        write_dry_run(options, number, comment, embed, png, plan, title)
        if failures:
            print("Dry run failed: an AI call was unavailable.\n" + "\n".join(failures), file=sys.stderr)
        if skipped:
            print(f"Dry run failed: {AI_SKIPPED_NOTICE} Pass --no-ai to run without the AI review.", file=sys.stderr)
        return 1 if failures or skipped else 0
    if not plan.empty:
        github.edit_labels(number, plan.add, plan.remove)
    if title and title.change:
        github.edit_title(number, title.title)
        print(f"Title set to \"{title.title}\" (was \"{title.current}\").")
    if comment:
        embed["url"] = github.upsert_report(number, comment)
    if plan.notes:
        embed.setdefault("fields", []).append({"name": "Labels set by the AI", "value": "\n".join(plan.notes)[:1000]})
    if discord:
        default = "Triage ran again on an issue." if options.rerun else "New issue needs your review."
        notice = " An AI call failed in this run. The details are in the embed below." if failures else ""
        opening = f"{lead[:DISCORD_LEAD_LIMIT]}\n" if lead else ""
        discord.send(opening + (text or default) + notice + (f"\n{AI_SKIPPED_NOTICE}" if skipped else ""), embed, png, ping=True)
    return 0


def classify_issue(issue: dict, api_key: str | None) -> tuple[ai_review.Classification | None, LabelPlan]:
    current = {label["name"] for label in issue.get("labels", [])}
    if not api_key:
        return None, LabelPlan()
    result = ai_review.classify(issue.get("title", ""), issue.get("body") or "", sorted(current), api_key)
    if result.error:
        return result, LabelPlan()
    return result, plan_type(current, result.type, result.type_reason)


def with_labels(issue: dict, plan: LabelPlan) -> dict:
    names = ({label["name"] for label in issue.get("labels", [])} - plan.remove) | plan.add
    return {**issue, "labels": [{"name": name} for name in sorted(names)]}


def run_issue(options: argparse.Namespace) -> int:
    github = GitHub.from_env(read_only=options.dry_run)
    discord = make_discord(options)
    api_key = None if options.no_ai else os.environ.get("ANTHROPIC_API_KEY")
    issue = github.issue(options.number)
    previous = parse_state((github.report(options.number) or {}).get("body"))
    classification, type_plan = (None, LabelPlan()) if previous else classify_issue(issue, api_key)
    issue = with_labels(issue, type_plan)
    current = {label["name"] for label in issue["labels"]}
    request = from_issue(issue)
    request.thread = github.thread(issue)
    if request.kind == "other":
        return run_general(github, discord, options, issue, request, classification, type_plan, previous, api_key)
    today = datetime.now(UTC).date()
    title = titles.plan(issue, request, previous, api_key, bool(getattr(options, "rerun", False)), options.dry_run)
    extraction = None
    if request.domain is None:
        extraction = domain_extraction.extract(request, Path(options.repo_root), api_key, previous.domain if previous else "")
        domain_extraction.apply(request, extraction)
    if request.domain is None:
        return run_invalid_domain(github, discord, options, issue, request, classification, type_plan, previous, title, extraction)
    evidence = gather(request, Path(options.repo_root), github, options)
    found = signals.collect(evidence, today)
    bar = signals.evidence_bar(evidence) if request.kind == "block" else None
    review = ai_review.review(evidence, api_key, previous, today=today) if api_key else None
    plan = merge(type_plan, review_label_plan(current, review, classification))
    fetched = [f.start for f in evidence.quoted_fetches if f.start]
    state = rerun.next_state(request, previous, review, options.trigger, fetched, evidence)
    titles.record(state, title)
    comment = render.comment_markdown(evidence, found, bar, review, plan.notes, state.history, state.to_marker())
    embed = triage_embed(evidence, review, issue["html_url"], today)
    text = rerun.rerun_text(previous, state, options.trigger) if previous else None
    png = evidence.capture.png if evidence.capture else None
    failures = ai_failures(classification, review, title, extraction)
    lead = verdict.build(evidence, found).line()
    return deliver(github, discord, options, request.number, comment, embed, png, plan, text, failures, title, lead)


def run_general(
    github: GitHub, discord: Discord | None, options: argparse.Namespace, issue: dict, request: IssueRequest,
    classification: ai_review.Classification | None, type_plan: LabelPlan, previous: TriageState | None, api_key: str | None,
) -> int:
    found = general.triage(
        issue, request, github, Path(options.repo_root), api_key, previous, classification, type_plan, options.trigger,
        bool(getattr(options, "rerun", False)), options.dry_run,
    )
    failures = ai_failures(classification, title=found.title)
    if found.view and found.view.error:
        failures.append(f"Issue review: {found.view.error}")
    text = f"Re-triaged after {options.trigger or 'a manual request'}." if previous else None
    return deliver(
        github, discord, options, request.number, found.comment, found.embed, None, merge(type_plan, found.labels), text, failures,
        found.title, found.lead,
    )


def run_invalid_domain(
    github, discord, options, issue, request, classification, type_plan, previous, title: titles.TitlePlan,
    extraction: domain_extraction.Extraction | None = None,
) -> int:
    current = {label["name"] for label in issue["labels"]}
    embed = plain_embed(request.number, title.shown, issue["html_url"], request.kind, "No domain could be read from the form field or the issue text. Asked the reporter for it.")
    impact_plan = plan_impact(current, classification.impact, classification.impact_reason) if classification else LabelPlan()
    needs_info = LabelPlan() if NEEDS_INFO in current else LabelPlan(add={NEEDS_INFO}, notes=["needs info: no valid domain in the issue"])
    state = rerun.next_state(request, previous, ai_review.Review(recommendation="needs_info", confidence="high"), options.trigger, [])
    titles.record(state, title)
    plan = merge(type_plan, impact_plan, needs_info)
    failures = ai_failures(classification, title=title, extraction=extraction)
    return deliver(github, discord, options, request.number, invalid_domain_comment(request, state), embed, None, plan, None, failures, title)


def review_label_plan(current: set[str], review: ai_review.Review | None, classification: ai_review.Classification | None) -> LabelPlan:
    if review and not review.error and review.impact:
        return merge(plan_impact(current, review.impact, review.impact_reason), plan_needs_info(current, review.recommendation))
    if classification and classification.impact:
        return plan_impact(current, classification.impact, classification.impact_reason)
    return LabelPlan()


def run_check(options: argparse.Namespace) -> int:
    github = GitHub.from_env()
    issue = github.issue(options.number)
    request = from_issue(issue)
    thread = github.thread(issue)
    previous = parse_state((github.report(options.number) or {}).get("body"))
    api_key = None if options.no_ai else os.environ.get("ANTHROPIC_API_KEY")
    result = rerun.check(issue, request, thread, previous, api_key)
    print(f"re-run: {result.run} ({result.reason})")
    scheduled.write_outputs(result.run, result.trigger, result.reason)
    if request.kind == "other" and not result.run:
        ping_reply(options, github, issue)
    if result.ai_error:
        ping_ai_failure(options, issue, f"Re-run usefulness check: {result.ai_error}")
    return 0


def ping_ai_failure(options: argparse.Namespace, issue: dict, failure: str) -> None:
    discord = make_discord(options)
    if discord is None:
        return
    embed = plain_embed(options.number, issue["title"], issue["html_url"], "other", "The triage runs again to be safe.")
    embed["fields"] = [ai_failure_field([failure])]
    discord.send("An AI call failed while checking new activity on an issue.", embed, ping=True)


def ping_reply(options: argparse.Namespace, github: GitHub, issue: dict) -> None:
    discord = make_discord(options)
    if discord is None or not options.comment_id:
        return
    comment = github.comment(options.number, options.comment_id)
    note = f"{comment['user']['login']} replied:\n\n{comment.get('body') or ''}"
    discord.send("New reply on an issue.", plain_embed(options.number, issue["title"], comment["html_url"], "other", note))


def make_discord(options: argparse.Namespace) -> Discord | None:
    webhook = os.environ.get("DISCORD_TRIAGE_WEBHOOK")
    if options.no_discord or getattr(options, "dry_run", False) or not webhook:
        return None
    return Discord(webhook, os.environ.get("DISCORD_PING_USER_ID", ""))


def run_lint(options: argparse.Namespace) -> int:
    repo_root = Path(options.repo_root)
    problems = lint.lint_repo(repo_root)
    if options.changed_since:
        problems += lint.check_added_sources(repo_root, options.changed_since)
    for problem in problems:
        print(f"::error file={problem.path},line={problem.line}::{problem.message}")
    print(f"{len(problems)} problem(s) found" if problems else "Lists, sources and whitelist are valid")
    return 1 if problems else 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="triage")
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("number", type=int)
    issue.add_argument("--repo-root", default=os.environ.get("REPO_ROOT", "../.."))
    issue.add_argument("--dry-run", action="store_true")
    issue.add_argument("--out", default="triage-output")
    issue.add_argument("--no-ai", action="store_true")
    issue.add_argument("--no-discord", action="store_true")
    issue.add_argument("--no-screenshot", action="store_true")
    issue.add_argument("--rerun", action="store_true", default=os.environ.get("GITHUB_EVENT_NAME", "issues") != "issues")
    issue.add_argument("--trigger", default=os.environ.get("TRIAGE_TRIGGER", ""))
    check = commands.add_parser("check")
    check.add_argument("number", type=int)
    check.add_argument("--comment-id", type=int, default=None)
    check.add_argument("--no-ai", action="store_true")
    check.add_argument("--no-discord", action="store_true")
    command = commands.add_parser("command")
    command.add_argument("number", type=int)
    command.add_argument("comment_id", type=int)
    command.add_argument("--repo-root", default=os.environ.get("REPO_ROOT", "../.."))
    command.add_argument("--no-discord", action="store_true")
    build = commands.add_parser("buildcheck")
    build.add_argument("--repo-root", default=os.environ.get("REPO_ROOT", "../.."))
    build.add_argument("--old", required=True)
    build.add_argument("--new", required=True)
    build.add_argument("--base", required=True)
    build.add_argument("--stats", required=True)
    build.add_argument("--feed-check", type=Path)
    build.add_argument("--no-discord", action="store_true")
    watcher = commands.add_parser("watch")
    watcher.add_argument("task", choices=["held", "remediated", "scorecard"])
    watcher.add_argument("--repo-root", default=os.environ.get("REPO_ROOT", "../.."))
    watcher.add_argument("--no-discord", action="store_true")
    linter = commands.add_parser("lint")
    linter.add_argument("--repo-root", default=os.environ.get("REPO_ROOT", "../.."))
    linter.add_argument("--changed-since", default=None)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    options = parse_args(argv)
    if options.command == "buildcheck":
        return scheduled.run_buildcheck(options, make_discord(options))
    if options.command == "watch":
        return scheduled.run_watch(options, make_discord(options))
    if options.command == "lint":
        return run_lint(options)
    if options.command == "command":
        return command_runner.run(options.number, options.comment_id, Path(options.repo_root), make_discord(options))
    return run_issue(options) if options.command == "issue" else run_check(options)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

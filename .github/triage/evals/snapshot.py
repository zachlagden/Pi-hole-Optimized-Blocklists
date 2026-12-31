import argparse
import dataclasses
import io
import json
import os
import pickle
import re
import subprocess
import tarfile
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from triage import __main__ as triage_main
from triage import domain_extraction, published
from triage.evidence import Evidence
from triage.github_api import GitHub
from triage.issue_form import from_issue
from triage.labels import TYPE_LABELS
from triage.listparse import Entry
from triage.live import PROFILES, Fetch, content_outcome
from triage.reputation import VirusTotal
from triage.screenshot import Capture
from triage.sources import Source, SourceResult

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SNAPSHOTS = HERE / "snapshots"
REPOSITORY = "zachlagden/Pi-hole-Optimized-Blocklists"
TRACKED = ("custom", "whitelist.txt", "blocklists.conf", "README.md", "CONTRIBUTING.md")
VT_RE = re.compile(
    r"\[VirusTotal `(?P<domain>[^`]+)`\]\([^)]*\): (?P<malicious>\d+) malicious, (?P<suspicious>\d+) suspicious of "
    r"(?P<total>\d+), last scanned (?P<scanned>[0-9-]+|unknown)\. Flagged by: (?P<engines>[^\n]*)"
)
ENGINE_RE = re.compile(r"([^,()]+?) \(([^)]*)\)")
FEED_ROW_RE = re.compile(r"^\| ([A-Za-z0-9_]+) \| (\w+) \| `(?:\|\|)?([^`^]+)\^?`( \(with subdomains\))? \| ([^|]*) \|", re.MULTILINE)


class PublishedUnknown(Exception):
    pass


def fill_new_fields(value: Any, seen: set[int] | None = None) -> None:
    seen = set() if seen is None else seen
    if id(value) in seen:
        return
    seen.add(id(value))
    children: Any = ()
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            if field.name in vars(value):
                continue
            if field.default is not dataclasses.MISSING:
                object.__setattr__(value, field.name, field.default)
            elif field.default_factory is not dataclasses.MISSING:
                object.__setattr__(value, field.name, field.default_factory())
        children = list(vars(value).values())
    elif isinstance(value, dict):
        children = list(value.values())
    elif isinstance(value, (list, tuple, set, frozenset)):
        children = list(value)
    for child in children:
        fill_new_fields(child, seen)


def load_snapshot(number: int) -> dict[str, Any] | None:
    path = SNAPSHOTS / f"review-{number}.pkl"
    if not path.exists():
        return None
    with path.open("rb") as handle:
        snapshot: dict[str, Any] = pickle.load(handle)
    fill_new_fields(snapshot["evidence"])
    return snapshot


def gh_json(path: str) -> Any:
    raw = subprocess.run(["gh", "api", "--paginate", path], check=True, capture_output=True, text=True).stdout
    decoder, index, items = json.JSONDecoder(), 0, []
    while index < len(raw):
        if raw[index].isspace():
            index += 1
            continue
        value, index = decoder.raw_decode(raw, index)
        items.append(value)
    if len(items) == 1:
        return items[0]
    return [row for page in items for row in page]


def cached(name: str, path: str) -> Any:
    target = SNAPSHOTS / "github" / f"{name}.json"
    if target.exists():
        return json.loads(target.read_text())
    target.parent.mkdir(parents=True, exist_ok=True)
    data = gh_json(path)
    target.write_text(json.dumps(data))
    return data


def issue_as_filed(number: int) -> dict[str, Any]:
    issue = cached(f"issue-{number}", f"repos/{REPOSITORY}/issues/{number}")
    timeline = cached(f"timeline-{number}", f"repos/{REPOSITORY}/issues/{number}/timeline?per_page=100")
    renames = [event["rename"] for event in timeline if event.get("event") == "renamed"]
    labels = [label for label in issue["labels"] if label["name"] in TYPE_LABELS]
    return {
        **issue,
        "title": renames[0]["from"] if renames else issue["title"],
        "final_title": issue["title"],
        "final_labels": [label["name"] for label in issue["labels"]],
        "labels": labels,
        "state": "open",
    }


def all_issue_numbers() -> list[int]:
    issues = cached("issues", f"repos/{REPOSITORY}/issues?state=all&per_page=100")
    return sorted(issue["number"] for issue in issues if "pull_request" not in issue)


def repo_state(created_at: str) -> tuple[Path, str]:
    sha = subprocess.run(
        ["git", "-C", str(REPO), "rev-list", "-1", f"--before={created_at}", "origin/main"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    root = SNAPSHOTS / "repo" / sha
    if not root.exists():
        listed = subprocess.run(["git", "-C", str(REPO), "ls-tree", "--name-only", sha], check=True, capture_output=True, text=True).stdout.split()
        paths = [path for path in TRACKED if path in listed]
        archive = subprocess.run(["git", "-C", str(REPO), "archive", sha, *paths], check=True, capture_output=True).stdout
        root.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(root, filter="data")
        (root / "custom").mkdir(exist_ok=True)
    return root, sha


def report_body(github: GitHub, number: int) -> str:
    report = github.report(number)
    return (report or {}).get("body") or ""


def report_virustotal(body: str) -> list[VirusTotal]:
    records: dict[str, VirusTotal] = {}
    for match in VT_RE.finditer(body):
        engines = [] if match["engines"].strip() == "none" else [
            (name.strip(), "", result.strip()) for name, result in ENGINE_RE.findall(match["engines"])
        ]
        scanned = None if match["scanned"] == "unknown" else date.fromisoformat(match["scanned"])
        records[match["domain"]] = VirusTotal(
            match["domain"], True, int(match["malicious"]), int(match["suspicious"]), int(match["total"]), engines, scanned,
        )
    return list(records.values())


def report_feeds(body: str) -> list[tuple[str, str, bool]] | None:
    if "### Upstream sources" not in body:
        return None
    return [(name, domain, bool(subdomains)) for name, _, domain, subdomains, _ in FEED_ROW_RE.findall(body)]


def pin_feeds(results: list[SourceResult], pinned: list[tuple[str, str, bool]]) -> list[SourceResult]:
    by_name = {result.source.name: result for result in results}
    for result in results:
        result.entries = []
        result.error = None
    for name, domain, subdomains in pinned:
        if name not in by_name:
            by_name[name] = SourceResult(Source("", name, "malicious", subdomains))
            results.append(by_name[name])
        by_name[name].entries.append(Entry(domain, subdomains))
    return results


def pin_site(evidence: Evidence, site: dict[str, Any]) -> None:
    url = f"https://{evidence.domain}/"
    status, title = int(site["probe_status"]), str(site["probe_title"])
    evidence.addresses = [str(address) for address in site["addresses"]]
    evidence.fetches = [
        Fetch(profile, url, [url], status, title, outcome=content_outcome(status, title)) for profile in PROFILES
    ]
    evidence.cloaking = None
    error = str(site["capture_error"])
    evidence.capture = Capture(None, "", url, error, int(site["capture_status"]), str(site["capture_outcome"]))
    evidence.failures = [failure for failure in evidence.failures if not failure.startswith(("live fetch", "screenshot"))]
    evidence.failures.append(f"screenshot: {error}")


def feed_view(evidence: Evidence) -> list[list[Any]]:
    return sorted([result.source.name, entry.domain, entry.subdomains] for result in evidence.sources for entry in result.entries)


def collect_review(case: dict[str, Any], github: GitHub, today: date) -> dict[str, Any]:
    number = case["issue"]
    issue = issue_as_filed(number)
    request = from_issue(issue)
    request.thread = []
    root, sha = repo_state(issue["created_at"])
    if request.domain is None:
        domain_extraction.apply(request, domain_extraction.extract(request, root, None))
    if request.domain is None:
        return {"issue": number, "skipped": "no domain could be read from the issue"}
    body = report_body(github, number)
    pinned = case["feeds"] if "feeds" in case else report_feeds(body)
    pinned_from = "case list" if "feeds" in case else "the bot's report on the issue"
    live_feeds: list[list[Any]] = []
    real_scan, real_published = triage_main.scan_sources, published.search_published

    def scan(sources: list[Source], targets: set[str]) -> list[SourceResult]:
        results = real_scan(sources, targets)
        live_feeds.extend(sorted([result.source.name, entry.domain, entry.subdomains] for result in results for entry in result.entries))
        return results if pinned is None else pin_feeds(results, [(str(name), str(domain), bool(subdomains)) for name, domain, subdomains in pinned])

    def unknown(*args: object, **kwargs: object) -> None:
        raise PublishedUnknown("treated as unknown for a snapshot taken after the maintainer acted")

    setattr(triage_main, "scan_sources", scan)
    if case["published"] == "unknown":
        setattr(published, "search_published", unknown)
    saved_key = os.environ.pop("VIRUSTOTAL_API_KEY", None)
    try:
        evidence = triage_main.gather(request, root, github, argparse.Namespace(no_screenshot=False))
    finally:
        setattr(triage_main, "scan_sources", real_scan)
        setattr(published, "search_published", real_published)
        if saved_key is not None:
            os.environ["VIRUSTOTAL_API_KEY"] = saved_key
    evidence.failures = [failure for failure in evidence.failures if "PublishedUnknown" not in failure]
    evidence.virustotal = report_virustotal(body)
    if "site" in case:
        pin_site(evidence, case["site"])
    meta = {
        "issue": number,
        "domain": evidence.domain,
        "kind": request.kind,
        "repo_sha": sha,
        "collected": today.isoformat(),
        "published": case["published"],
        "virustotal_from_report": len(evidence.virustotal),
        "feeds_live": live_feeds,
        "feeds_used": feed_view(evidence),
        "feeds_pinned_from": pinned_from if pinned is not None and live_feeds != feed_view(evidence) else "",
        "site_pinned_from": "case list" if "site" in case else "",
        "resolves": bool(evidence.addresses),
        "screenshot": bool(evidence.capture and evidence.capture.png),
        "capture_outcome": getattr(evidence.capture, "outcome", "") if evidence.capture else "none",
        "failures": evidence.failures,
    }
    SNAPSHOTS.mkdir(parents=True, exist_ok=True)
    with (SNAPSHOTS / f"review-{number}.pkl").open("wb") as handle:
        pickle.dump({"evidence": evidence, "today": today, "meta": meta}, handle)
    return meta


def collect(numbers: set[int] | None, refresh: bool) -> None:
    os.environ.setdefault("GITHUB_TOKEN", subprocess.run(["gh", "auth", "token"], check=True, capture_output=True, text=True).stdout.strip())
    github = GitHub.from_env(read_only=True)
    today = datetime.now(UTC).date()
    cases = json.loads((HERE / "cases.json").read_text())["review"]
    index_path = SNAPSHOTS / "index.json"
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    for case in cases:
        number = case["issue"]
        if numbers and number not in numbers:
            continue
        if not refresh and (SNAPSHOTS / f"review-{number}.pkl").exists():
            continue
        meta = collect_review(case, github, today)
        index[str(number)] = meta
        SNAPSHOTS.mkdir(parents=True, exist_ok=True)
        index_path.write_text(json.dumps(index, indent=2))
        print(json.dumps({key: meta.get(key) for key in ("issue", "domain", "feeds_used", "feeds_pinned_from", "virustotal_from_report", "resolves", "capture_outcome", "skipped")}), flush=True)
    for number in all_issue_numbers():
        issue_as_filed(number)

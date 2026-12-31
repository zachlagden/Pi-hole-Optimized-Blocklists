from datetime import date

from triage import plain
from triage.feed_copies import FeedCopy
from triage.general_evidence import WEBSITE, GeneralEvidence
from triage.github_api import BuildRun, Repository
from triage.plain import request_problem
from triage.source_check import FeedCheck, SourceCheck
from triage.text import code

MAX_NAMED_FEEDS = 6
NOT_TRUSTED = "The bot cannot tell who runs that host, so check that the source's maintainer names it."


def count(number: int, noun: str) -> str:
    return f"{number:,} {noun}" if number == 1 else f"{number:,} {noun}s"


def joined(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}" if items else ""


def _named(feeds: list[FeedCheck]) -> str:
    names = [code(feed.name) for feed in feeds[:MAX_NAMED_FEEDS]]
    return joined([*names, f"{len(feeds) - MAX_NAMED_FEEDS} more"] if len(feeds) > MAX_NAMED_FEEDS else names)


def _all(feeds: int) -> str:
    return {1: "The feed", 2: "Both feeds"}.get(feeds, f"All {feeds} feeds")


def _age(dated: str, today: date) -> str:
    days = (today - date.fromisoformat(dated)).days
    return "today" if days == 0 else f"{plain.age(days)} ago" if days > 0 else ""


def _dated(dated: str, today: date) -> str:
    age = _age(dated, today)
    return f"{dated} ({age})" if age else dated


def affected_line(source: SourceCheck) -> str:
    lists = joined([code(name) for name in source.lists])
    verb = "comes" if len(source.feeds) == 1 else "come"
    return f"{len(source.feeds)} of the {count(source.total, 'feed')} in `blocklists.conf` {verb} from it. Their entries go into {lists}."


def _download_lines(source: SourceCheck, today: date) -> list[str]:
    feeds, failing = source.feeds, source.failing
    where = joined([code(host) for host in source.hosts])
    if not failing:
        lines = [f"{_all(len(feeds))} {'downloads' if len(feeds) == 1 else 'download'} now from {where}."]
    else:
        reasons = dict.fromkeys(request_problem(feed.current.error) for feed in failing)
        lines = [
            f"{len(failing)} of {count(len(feeds), 'feed')} from {where} did not download when the bot tried: {_named(failing)}. "
            f"The reason was that {joined(list(reasons))}."
        ]
    dates = sorted(feed.current.dated for feed in feeds if feed.current.available and feed.current.dated)
    if len(dates) == 1:
        lines.append(f"Its header is dated {_dated(dates[0], today)}.")
    elif dates and dates[0] == dates[-1]:
        lines.append(f"Their headers are dated {_dated(dates[0], today)}.")
    elif dates:
        lines.append(f"The newest is dated {_dated(dates[-1], today)} in its own header, and the oldest {_dated(dates[0], today)}.")
    else:
        lines.append("The files have no date in their headers, so their age is unknown.")
    return [" ".join(lines)]


def _repository_line(repository: Repository, source: SourceCheck, today: date) -> str:
    slug = code(repository.slug)
    if not repository.found:
        cached = " `cdn.jsdelivr.net` serves copies of it, so the build can keep getting an old file with no error." if "cdn.jsdelivr.net" in source.hosts else ""
        return f"GitHub has no public repository at {slug} now (HTTP 404).{cached}"
    if repository.archived:
        return f"The GitHub repository {slug} is archived, so it gets no more updates."
    pushed = f", and its last push was on {_dated(repository.pushed, today)}" if repository.pushed else ""
    return f"The GitHub repository {slug} is online{pushed}."


def _comparison(source: SourceCheck) -> str:
    newer, older = source.newer_there, source.older_there
    same = [feed for feed in source.found_there if feed not in newer and feed not in older and feed.current.dated and feed.offered and feed.offered.dated]
    parts = [f"{len(feeds)} {'is' if len(feeds) == 1 else 'are'} {how}" for feeds, how in (
        (newer, "newer than the copies in use"), (older, "older"), (same, "of the same date"),
    ) if feeds]
    return f"By the dates in the headers, {joined(parts)}." if parts else "The dates could not be compared."


def _entries(source: SourceCheck) -> str:
    counted = [(feed, feed.current_entries, feed.offered.entries) for feed in source.found_there if feed.offered]
    pairs = [(feed, now, there) for feed, now, there in counted if now is not None and there is not None]
    if not pairs:
        return ""
    now, there = sum(pair[1] for pair in pairs), sum(pair[2] for pair in pairs)
    text = f"The files there state {there:,} entries, and the copies in use state {now:,}."
    feed, before, after = max(pairs, key=lambda pair: abs(pair[2] - pair[1]))
    if len(pairs) > 1 and before != after:
        text += f" The largest difference is in {code(feed.name)}, with {after:,} there and {before:,} in use."
    return text


def _offered_lines(source: SourceCheck) -> list[str]:
    lines = [f"The issue names {code(host)}, and the bot found none of these feeds' files there." for host in source.empty_hosts]
    if source.loaded_host:
        lines.append(f"The issue names {code(source.loaded_host)}, and this project already loads feeds from that host.")
    if not source.offered_host:
        return lines
    host, found, total = code(source.offered_host), len(source.found_there), len(source.feeds)
    has = ("has the same file" if total == 1 else f"has all {total} files") if found == total else f"has {found} of the {total} files"
    lines.append(f"The issue names {host} as another address. It {has}. {_comparison(source)}")
    if entries := _entries(source):
        lines.append(entries)
    if source.offered_named_by_source:
        lines.append(f"The source's own README names {host}.")
    elif source.offered_named_by_source is False:
        lines.append(f"The source's own README does not name {host}. {NOT_TRUSTED}")
    else:
        lines.append(f"The bot could not check whether the source names {host}. {NOT_TRUSTED}")
    return lines


def source_lines(source: SourceCheck, today: date) -> list[str]:
    repositories = [_repository_line(repository, source, today) for repository in source.repositories]
    return [*_download_lines(source, today), *repositories, *_offered_lines(source)]


def build_line(build: BuildRun | None, today: date) -> str:
    if build is None:
        return "The bot could not read the result of the last weekly build."
    result = {"success": "succeeded", "failure": "failed", "cancelled": "was cancelled", "timed_out": "ran out of time"}.get(build.conclusion, "ended without a clear result")
    when = f" on {_dated(build.ran, today)}" if build.ran else ""
    return f"The [last list build]({build.url}) {result}{when}."


def list_line(name: str, copy: FeedCopy, today: date) -> str:
    if not copy.available:
        return f"`{name}` did not download from this project's address when the bot tried, because {request_problem(copy.error)}."
    entries = f" with {copy.entries:,} entries" if copy.entries is not None else ""
    built = f", and its header says it was built on {_dated(copy.dated, today)}{entries}" if copy.dated else ""
    return f"`{name}` downloads from this project's address now{built}."


def website_line(website: FeedCopy) -> str:
    if website.available:
        return f"The website `{WEBSITE}` answers now (HTTP {website.status})."
    return f"The website `{WEBSITE}` did not answer normally when the bot tried, because {request_problem(website.error)}."


def unread_lines(evidence: GeneralEvidence) -> list[str]:
    return [
        f"The bot could not read {code(material.url, 240)}, because {request_problem(material.error or '')}. Open it by hand to see what it says."
        for material in evidence.unread
    ]


def project_lines(evidence: GeneralEvidence, today: date) -> list[str]:
    lines = [build_line(evidence.build, today)]
    lines += [list_line(name, copy, today) for name, copy in evidence.lists.items()]
    return lines + ([website_line(evidence.website)] if evidence.website else [])

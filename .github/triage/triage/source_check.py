import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from triage.coverage import output_lists_for
from triage.feed_copies import (
    FeedCopy, find_layout, list_client, loaded_hosts_named, offered_links, read_copy,
)
from triage.feed_groups import FeedGroup, host_of, path_segments
from triage.github_api import GitHub, Repository
from triage.live import RequestBudget, bounded_get
from triage.sources import Source

MAX_FEEDS = 20
MAX_REPOSITORIES = 3
SECONDS = 60.0
STATS_PATH = ".github/triage/feed-stats.json"


@dataclass
class FeedCheck:
    name: str
    category: str
    current: FeedCopy
    offered: FeedCopy | None = None
    last_build: int | None = None

    @property
    def current_entries(self) -> int | None:
        return self.current.entries if self.current.entries is not None else self.last_build


@dataclass
class SourceCheck:
    name: str
    total: int
    feeds: list[FeedCheck] = field(default_factory=list)
    repositories: list[Repository] = field(default_factory=list)
    offered_host: str = ""
    offered_named_by_source: bool | None = None
    loaded_host: str = ""
    empty_hosts: list[str] = field(default_factory=list)

    @property
    def lists(self) -> list[str]:
        names = dict.fromkeys(name for feed in self.feeds for name in output_lists_for(feed.category))
        return sorted(names, key=lambda name: (name == "all_domains.txt", list(names).index(name)))

    @property
    def hosts(self) -> list[str]:
        return list(dict.fromkeys(host_of(feed.current.url) for feed in self.feeds))

    @property
    def failing(self) -> list[FeedCheck]:
        return [feed for feed in self.feeds if not feed.current.available]

    @property
    def found_there(self) -> list[FeedCheck]:
        return [feed for feed in self.feeds if feed.offered and feed.offered.available]

    @property
    def newer_there(self) -> list[FeedCheck]:
        return [feed for feed in self._dated_twice() if feed.offered and feed.offered.dated > feed.current.dated]

    @property
    def older_there(self) -> list[FeedCheck]:
        return [feed for feed in self._dated_twice() if feed.offered and feed.offered.dated < feed.current.dated]

    @property
    def unmaintained(self) -> list[Repository]:
        return [repository for repository in self.repositories if not repository.found or repository.archived]

    @property
    def in_trouble(self) -> bool:
        return bool(self.failing or self.unmaintained or self.newer_there)

    def _dated_twice(self) -> list[FeedCheck]:
        return [feed for feed in self.found_there if feed.current.available and feed.current.dated and feed.offered and feed.offered.dated]


def last_build_counts(repo_root: Path) -> dict[str, int]:
    path = repo_root / STATS_PATH
    return json.loads(path.read_text()) if path.exists() else {}


def readme_address(feed: Source, repository: str) -> str:
    host, segments = host_of(feed.url), path_segments(feed.url)
    if host == "cdn.jsdelivr.net":
        return f"https://{host}/{'/'.join(segments[:3])}/README.md"
    ref = segments[2] if host == "raw.githubusercontent.com" else "HEAD"
    return f"https://raw.githubusercontent.com/{repository}/{ref}/README.md"


def names_host(text: str, host: str) -> bool:
    return re.search(rf"(?<![\w.-]){re.escape(host.lower())}(?![\w-]|\.\w)", text.lower()) is not None


def readme_names(client: httpx.Client, address: str, host: str, budget: RequestBudget) -> bool | None:
    response = bounded_get(client, address, budget=budget)
    if response.error or response.status != 200:
        return None
    return names_host(response.text, host)


def _budget(feeds: int) -> RequestBudget:
    return RequestBudget(remaining=2 * feeds + 10, deadline=time.monotonic() + SECONDS)


def _check_offered(client: httpx.Client, group: FeedGroup, text: str, check: SourceCheck) -> None:
    feeds = list(group.feeds[:MAX_FEEDS])
    for link in offered_links(text, group.hosts):
        budget = _budget(len(feeds))
        host = urlsplit(link).hostname or ""
        layout, read = find_layout(client, link, feeds, budget)
        if layout is None:
            check.empty_hosts.append(host)
            continue
        for feed, result in zip(feeds, check.feeds, strict=True):
            result.offered = read.get(feed.name) or read_copy(client, layout.address(feed), budget)
        check.offered_host = host
        if group.repositories:
            address = readme_address(feeds[0], group.repositories[0])
            check.offered_named_by_source = readme_names(client, address, host, budget)
        return


def check_source(group: FeedGroup, text: str, total: int, github: GitHub, repo_root: Path, failures: list[str]) -> SourceCheck:
    counts = last_build_counts(repo_root)
    check = SourceCheck(group.name, total, loaded_host=next(iter(loaded_hosts_named(text, group.hosts)), ""))
    with list_client() as client:
        budget = _budget(len(group.feeds))
        for feed in group.feeds[:MAX_FEEDS]:
            check.feeds.append(FeedCheck(feed.name, feed.category, read_copy(client, feed.url, budget), last_build=counts.get(feed.name)))
        _check_offered(client, group, text, check)
    for slug in group.repositories[:MAX_REPOSITORIES]:
        try:
            check.repositories.append(github.public_repository(slug))
        except (httpx.HTTPError, ValueError) as error:
            failures.append(f"GitHub repository {slug}: {type(error).__name__}: {error}")
    return check

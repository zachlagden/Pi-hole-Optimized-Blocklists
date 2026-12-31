import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from triage.domain_extraction import named_domains
from triage.feed_groups import CODE_HOSTS, file_path, host_of, path_segments
from triage.list_header import header_count, header_date
from triage.listparse import Entry, parse_line
from triage.live import RequestBudget, bounded_get, extracted_urls
from triage.policy import DISCUSSION_HOSTS, REFERENCE_HOSTS, SCANNER_GUI_HOSTS
from triage.sources import USER_AGENT, Source

HEAD_BYTES = 65_536
MAX_REDIRECTS = 3
MAX_OFFERED_HOSTS = 2
PROBE_FEEDS = 2
MAX_DEPTHS = 3
NOT_A_LIST = "not a blocklist file"
MARKUP_RE = re.compile(r"^\s*<(?:!doctype|html|head|body|\?xml)", re.IGNORECASE)


@dataclass
class FeedCopy:
    url: str
    status: int | None = None
    dated: str = ""
    entries: int | None = None
    error: str = ""

    @property
    def available(self) -> bool:
        return self.status == 200 and not self.error


@dataclass(frozen=True)
class Layout:
    base: str
    depth: int

    def address(self, feed: Source) -> str:
        return self.base + "/".join(file_path(feed.url)[-self.depth:])


def list_client() -> httpx.Client:
    return httpx.Client(timeout=10, follow_redirects=False, trust_env=False, headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*"})


def read_copy(client: httpx.Client, url: str, budget: RequestBudget) -> FeedCopy:
    response = bounded_get(client, url, max_body=HEAD_BYTES, max_redirects=MAX_REDIRECTS, budget=budget, start_only=True)
    copy = FeedCopy(url, response.status, error=response.error or "")
    if copy.error:
        return copy
    if response.status != 200:
        copy.error = f"HTTP {response.status}"
        return copy
    text = response.body.decode("utf-8", "replace")
    entries = set() if MARKUP_RE.match(text) else {
        entry.domain for line in text.splitlines() if isinstance(entry := parse_line(line, allow_wildcards=True), Entry)
    }
    if not entries:
        copy.error = NOT_A_LIST
        return copy
    copy.dated = header_date(text)
    copy.entries = header_count(text)
    if copy.entries is None and not response.truncated:
        copy.entries = len(entries)
    return copy


def _within(host: str, names: Iterable[str]) -> bool:
    return any(host == name or host.endswith("." + name) for name in names)


def named_hosts(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for url in [*extracted_urls(text), *(f"https://{domain}/" for domain in named_domains(text))]:
        if host := host_of(url):
            found.setdefault(host, url)
    return found


def offered_links(text: str, current: Iterable[str]) -> list[str]:
    skipped = {*current, *REFERENCE_HOSTS, *SCANNER_GUI_HOSTS, *DISCUSSION_HOSTS}
    return [url for host, url in named_hosts(text).items() if not _within(host, skipped)][:MAX_OFFERED_HOSTS]


def loaded_hosts_named(text: str, current: Iterable[str]) -> list[str]:
    named = named_hosts(text)
    return [host for host in current if host in named and host not in CODE_HOSTS]


def _shared_tail(left: list[str], right: list[str]) -> int:
    depth = 0
    while depth < min(len(left), len(right)) and left[-1 - depth] == right[-1 - depth]:
        depth += 1
    return depth


def layouts(link: str, feeds: Iterable[Source]) -> list[Layout]:
    parts, segments = urlsplit(link), path_segments(link)
    paths = [file_path(feed.url) for feed in feeds]
    depth = max((_shared_tail(segments, path) for path in paths), default=0)
    depths = [depth] if depth else sorted({len(path) for path in paths} | {1}, reverse=True)[:MAX_DEPTHS]
    folder = segments[: len(segments) - depth]
    base = f"{parts.scheme}://{parts.netloc}/" + "".join(f"{segment}/" for segment in folder)
    return [Layout(base, depth) for depth in depths if depth > 0]


def find_layout(client: httpx.Client, link: str, feeds: list[Source], budget: RequestBudget) -> tuple[Layout | None, dict[str, FeedCopy]]:
    for layout in layouts(link, feeds):
        for feed in feeds[:PROBE_FEEDS]:
            copy = read_copy(client, layout.address(feed), budget)
            if copy.available:
                return layout, {feed.name: copy}
    return None, {}

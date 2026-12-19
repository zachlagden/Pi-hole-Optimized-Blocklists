import re
import time
from dataclasses import dataclass, field

import httpx

PUBLISHED_URL = "https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/{name}"
PUBLISHED_LISTS = ("all_domains.txt", "nsfw.txt")
MAX_LIST_BYTES = 200_000_000
SEARCH_SECONDS = 60.0
HEADER_BYTES = 4096
BUILT_RE = re.compile(rb"^# Last updated: (\d{4}-\d{2}-\d{2})", re.MULTILINE)
USER_AGENT = "issue-triage published list check"


@dataclass
class PublishedList:
    name: str
    found: set[str] = field(default_factory=set)
    built: str = ""
    error: str | None = None


@dataclass
class Published:
    lists: list[PublishedList] = field(default_factory=list)

    @property
    def failed(self) -> list[PublishedList]:
        return [item for item in self.lists if item.error]

    @property
    def built(self) -> str:
        return next((item.built for item in self.lists if item.built), "")

    def lists_with(self, domain: str) -> list[str]:
        return [item.name for item in self.lists if domain in item.found]

    def contains(self, domain: str) -> bool | None:
        if self.lists_with(domain):
            return True
        return None if self.failed or not self.lists else False


def _needles(domains: set[str]) -> dict[bytes, str]:
    return {b"\n0.0.0.0 " + domain.encode("ascii") + b"\n": domain for domain in domains if domain.isascii()}


def _scan(client: httpx.Client, name: str, domains: set[str], deadline: float, max_bytes: int) -> PublishedList:
    result = PublishedList(name)
    pending = _needles(domains)
    keep = max((len(needle) for needle in pending), default=1)
    carry = b"\n"
    size = 0
    try:
        with client.stream("GET", PUBLISHED_URL.format(name=name)) as response:
            if response.status_code != 200:
                result.error = f"HTTP {response.status_code}"
                return result
            for chunk in response.iter_bytes():
                if size < HEADER_BYTES and not result.built and (match := BUILT_RE.search(carry + chunk[:HEADER_BYTES])):
                    result.built = match.group(1).decode()
                size += len(chunk)
                if size > max_bytes:
                    result.error = "download exceeds byte limit"
                    return result
                if time.monotonic() >= deadline:
                    result.error = "download exceeds time limit"
                    return result
                data = (carry + chunk).replace(b"\r\n", b"\n")
                for needle in [needle for needle in pending if needle in data]:
                    result.found.add(pending.pop(needle))
                carry = data[-keep:]
            tail = carry + b"\n"
            for needle in [needle for needle in pending if needle in tail]:
                result.found.add(pending.pop(needle))
    except httpx.HTTPError as error:
        result.error = type(error).__name__
    return result


def search_published(
    domains: set[str], client: httpx.Client | None = None,
    seconds: float = SEARCH_SECONDS, max_bytes: int = MAX_LIST_BYTES,
) -> Published:
    deadline = time.monotonic() + seconds
    owned = client is None
    client = client or httpx.Client(
        timeout=httpx.Timeout(20, connect=10), follow_redirects=False, trust_env=False,
        headers={"User-Agent": USER_AGENT},
    )
    try:
        return Published([_scan(client, name, domains, deadline, max_bytes) for name in PUBLISHED_LISTS])
    finally:
        if owned:
            client.close()

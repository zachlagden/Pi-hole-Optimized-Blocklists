import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from triage.demotion import wildcard_override
from triage.listparse import BadFilter, Entry, FeedException, parent_domains, parse_line, rule_text

REPO_SOURCE_PREFIX = "https://raw.githubusercontent.com/zachlagden/Pi-hole-Optimized-Blocklists/"
USER_AGENT = "Pi-hole-Optimized-Blocklists issue triage (+https://github.com/zachlagden/Pi-hole-Optimized-Blocklists)"
MAX_PREFILTER_ROOTS = 8


@dataclass(frozen=True)
class Source:
    url: str
    name: str
    category: str
    abp: bool

    @property
    def is_repo_custom(self) -> bool:
        return self.url.startswith(REPO_SOURCE_PREFIX)


@dataclass
class SourceResult:
    source: Source
    entries: list[Entry] = field(default_factory=list)
    error: str | None = None
    overridden: dict[str, str] = field(default_factory=dict)
    listed_under: set[str] = field(default_factory=set)

    def covers_subdomains(self, entry: Entry) -> bool:
        return entry.subdomains and entry.domain not in self.overridden

    def entry_blocks(self, entry: Entry, domain: str) -> bool:
        return entry.domain == domain or self.covers_subdomains(entry) and domain.endswith("." + entry.domain)

    def blocks(self, domain: str) -> bool:
        return any(self.entry_blocks(entry, domain) for entry in self.entries)


def load_sources(repo_root: Path) -> list[Source]:
    sources: list[Source] = []
    for line in (repo_root / "blocklists.conf").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 3:
            continue
        abp = len(parts) > 3 and parts[3].strip() == "abp"
        sources.append(Source(parts[0].strip(), parts[1].strip(), parts[2].strip(), abp))
    return sources


def apply_feed_rules(entries: list[tuple[Entry, str | None]], disabled: set[str], exceptions: list[FeedException]) -> list[Entry]:
    kept: list[Entry] = []
    for entry, rule in entries:
        if rule is not None and rule in disabled:
            continue
        excepted = {item.domain for item in exceptions if item.important or not entry.important}
        if entry.domain in excepted or excepted.intersection(parent_domains(entry.domain)):
            continue
        if entry.subdomains and any(domain.endswith("." + entry.domain) for domain in excepted):
            entry = Entry(entry.domain, False, entry.important)
        if entry not in kept:
            kept.append(entry)
    return kept


async def _scan(client: httpx.AsyncClient, source: Source, targets: set[str]) -> SourceResult:
    result = SourceResult(source)
    entries: list[tuple[Entry, str | None]] = []
    disabled: set[str] = set()
    exceptions: list[FeedException] = []
    roots = [target for target in targets if not targets.intersection(parent_domains(target))]
    prefilter = roots if len(roots) <= MAX_PREFILTER_ROOTS else []
    try:
        async with client.stream("GET", source.url) as response:
            if response.status_code != 200:
                result.error = f"HTTP {response.status_code}"
                return result
            async for line in response.aiter_lines():
                if prefilter and not any(root in line.lower() for root in prefilter):
                    continue
                parsed = parse_line(line, allow_wildcards=source.abp)
                if isinstance(parsed, Entry):
                    if parsed.domain in targets:
                        entries.append((parsed, rule_text(line)))
                    elif targets.intersection(parent_domains(parsed.domain)):
                        result.listed_under.add(parsed.domain)
                elif isinstance(parsed, BadFilter):
                    disabled.add(parsed.rule)
                elif isinstance(parsed, FeedException) and source.abp and targets.intersection([parsed.domain, *parent_domains(parsed.domain)]):
                    exceptions.append(parsed)
    except httpx.HTTPError as error:
        result.error = f"{type(error).__name__}: {error}"
        return result
    result.entries = apply_feed_rules(entries, disabled, exceptions)
    return result


async def _scan_all(sources: list[Source], targets: set[str]) -> list[SourceResult]:
    limits = httpx.Limits(max_connections=8)
    timeout = httpx.Timeout(120, connect=20)
    headers = {"User-Agent": USER_AGENT}
    async with httpx.AsyncClient(follow_redirects=True, limits=limits, timeout=timeout, headers=headers) as client:
        return await asyncio.gather(*(_scan(client, source, targets) for source in sources))


def apply_whitelist(results: list[SourceResult], whitelist: str, custom_wildcards: Iterable[str] = ()) -> dict[str, str]:
    wildcards = {entry.domain for result in results for entry in result.entries if entry.subdomains} | set(custom_wildcards)
    under = tuple("." + wildcard for wildcard in wildcards)
    listed = {host for result in results for host in result.listed_under if host.endswith(under)} if under else set()
    found = {wildcard: wildcard_override(wildcard, whitelist, listed) for wildcard in sorted(wildcards)}
    overridden = {wildcard: entry for wildcard, entry in found.items() if entry}
    for result in results:
        result.overridden = {
            entry.domain: overridden[entry.domain]
            for entry in result.entries if entry.subdomains and entry.domain in overridden
        }
    return overridden


def scan_sources(sources: list[Source], targets: set[str]) -> list[SourceResult]:
    upstream = [source for source in sources if not source.is_repo_custom]
    return asyncio.run(_scan_all(upstream, targets))

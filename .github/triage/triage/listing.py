from dataclasses import dataclass, replace

from triage.evidence import Evidence
from triage.plain import download_failure
from triage.text import code

LISTED = "listed"
LEAVING = "leaving"
CLEAR = "clear"
ALLOWED = "allowed"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class ListingStatus:
    state: str
    summary: str
    next_step: str = ""
    feeds: tuple[str, ...] = ()
    published_in: tuple[str, ...] = ()
    handled: bool = False


def _names(values: list[str] | tuple[str, ...]) -> str:
    return ", ".join(values)


def _build(evidence: Evidence) -> str:
    built = evidence.published.built if evidence.published else ""
    return f"the lists published on {built}" if built else "the published lists"


def _published_failure(evidence: Evidence) -> str:
    failed = evidence.published.failed if evidence.published else []
    if not failed:
        return "The published lists were not checked"
    return ". ".join(download_failure(item.name, item.error or "") for item in failed)


def technical_detail(evidence: Evidence) -> str:
    failed = evidence.published.failed if evidence.published else []
    return ", ".join(f"{item.name} failed with {item.error}" for item in failed)


def _blockers(evidence: Evidence) -> list[str]:
    return evidence.blocking_sources + [match.path for match in evidence.custom]


def _where(evidence: Evidence, domain: str, lists: list[str]) -> str:
    covering = evidence.published.covering(domain) if evidence.published else {}
    return _names([f"{name} (under `||{covering[name]}^`)" if covering.get(name, domain) != domain else name for name in lists])


def _overridden(evidence: Evidence) -> str:
    if not evidence.overridden:
        return ""
    rules = _names([f"`||{wildcard}^`" for wildcard in evidence.overridden])
    entries = _names([code(entry) for entry in dict.fromkeys(evidence.overridden.values())])
    verb = "does" if len(evidence.overridden) == 1 else "do"
    return (
        f" {rules} above it {verb} not block it, because whitelist.txt has {entries} and the build keeps a wildcard "
        "from covering a host the whitelist allows."
    )


def _unchecked(evidence: Evidence) -> str:
    if not evidence.sources:
        return "the upstream feeds could not be checked"
    failed = [result.source.name for result in evidence.failed_sources]
    noun = "feed" if len(failed) == 1 else "feeds"
    return f"{len(failed)} {noun} could not be checked ({_names(failed)})" if failed else ""


def _allow_status(evidence: Evidence, blockers: list[str], present: bool | None, lists: list[str]) -> ListingStatus:
    domain = evidence.domain
    feeds = tuple(blockers)
    whitelisted = bool(evidence.whitelist)
    unchecked = _unchecked(evidence)
    if blockers and not whitelisted:
        if present:
            return ListingStatus(LISTED, f"Still listed: {_names(feeds)} list {domain}, and it is in {_where(evidence, domain, lists)} in {_build(evidence)}.", feeds=feeds, published_in=tuple(lists))
        if present is False:
            return ListingStatus(LISTED, f"Listed upstream but not published yet: {_names(feeds)} list {domain}, and it is not in {_build(evidence)}. It joins them at the next weekly build unless it is allowed first.", feeds=feeds)
        return ListingStatus(LISTED, f"Still listed: {_names(feeds)} list {domain}. Whether the last build has it is unknown. {_published_failure(evidence)}.", feeds=feeds)
    cause = (
        f"{domain} is already allowed by whitelist.txt" if whitelisted
        else f"no feed or custom list has {domain} now"
    )
    if not whitelisted and unchecked:
        return ListingStatus(UNKNOWN, f"Listing state unknown: no checked feed or custom list has {domain}, but {unchecked}.", published_in=tuple(lists))
    if present:
        return ListingStatus(
            LEAVING,
            f"Fixed but not published yet: {cause}, but it is still in {_where(evidence, domain, lists)} in {_build(evidence)}. It leaves at the next weekly build.",
            "reply that the entry leaves at the next weekly build, and close" + (
                "" if whitelisted else " unless the host should also be allowed to keep a feed from adding it again"
            ),
            published_in=tuple(lists), handled=True,
        )
    if present is False:
        return ListingStatus(
            CLEAR,
            f"Not blocked by this project now: {cause}, and it is not in {_build(evidence)}. A Pi-hole that still blocks it holds an older copy of the list.",
            "reply that updating gravity (pihole -g) clears it, and close",
            handled=True,
        )
    return ListingStatus(UNKNOWN, f"Listing state unknown: {cause}, but whether the last build has it is unknown. {_published_failure(evidence)}.")


def _block_status(evidence: Evidence, blockers: list[str], present: bool | None, lists: list[str]) -> ListingStatus:
    domain = evidence.domain
    feeds = tuple(blockers)
    if evidence.whitelist:
        return ListingStatus(ALLOWED, f"{domain} is allowed by whitelist.txt, so the build removes it from every list. Blocking it needs that entry removed first.", published_in=tuple(lists))
    if not blockers and (unchecked := _unchecked(evidence)):
        return ListingStatus(UNKNOWN, f"Listing state unknown: no checked feed or custom list has {domain}, but {unchecked}.", published_in=tuple(lists))
    if not blockers:
        if present:
            return ListingStatus(LEAVING, f"No feed or custom list has {domain} now, but it is still in {_where(evidence, domain, lists)} in {_build(evidence)}. It leaves at the next weekly build unless it is added to a custom list.", published_in=tuple(lists))
        if present is False:
            return ListingStatus(CLEAR, f"Not blocked now: no feed or custom list has {domain}, and it is not in {_build(evidence)}.")
        return ListingStatus(UNKNOWN, f"No feed or custom list has {domain} now. Whether the last build has it is unknown. {_published_failure(evidence)}.")
    requested = f"{evidence.request.category or 'malicious'}.txt"
    covered = evidence.coverage.blocked_in if evidence.coverage else []
    gap = "" if requested in covered else f" It is not in {requested}, the requested category, so people who use only that list are not covered."
    if present:
        return ListingStatus(
            LISTED,
            f"Already blocked: {_names(feeds)} list {domain}, and it is in {_where(evidence, domain, lists)} in {_build(evidence)}.{gap}",
            "" if gap else "reply that the lists already block it, and close",
            feeds=feeds, published_in=tuple(lists), handled=not gap,
        )
    if present is False:
        return ListingStatus(
            LISTED,
            f"Already listed upstream: {_names(feeds)} list {domain}. It is not in {_build(evidence)} yet and joins them at the next weekly build.{gap}",
            "" if gap else "reply that the next weekly build blocks it, and close",
            feeds=feeds, handled=not gap,
        )
    return ListingStatus(LISTED, f"Already listed upstream: {_names(feeds)} list {domain}. Whether the last build has it is unknown. {_published_failure(evidence)}.{gap}", feeds=feeds)


def _cname_status(evidence: Evidence) -> ListingStatus | None:
    domain = evidence.domain
    allow = evidence.request.kind == "allow"
    for coverage in evidence.cname_coverage:
        hop = coverage.domain
        present = evidence.published.contains(hop) if evidence.published else None
        lists = evidence.published.lists_with(hop) if evidence.published else []
        feeds = tuple(coverage.sources)
        if coverage.blocked_in:
            where = f", which is in {_where(evidence, hop, lists)} in {_build(evidence)}" if present else (
                f", which is not in {_build(evidence)} yet" if present is False else ""
            )
            rule = "Pi-hole blocks a host when any name in its CNAME chain is blocked"
            if allow:
                return ListingStatus(
                    LISTED,
                    f"Blocked through a CNAME: {domain} points to {hop}, and {_names(feeds)} list {hop}{where}. {rule}, so an allow entry for {domain} itself changes nothing.",
                    f"if it should be allowed, allow the CNAME target {hop}",
                    feeds=feeds, published_in=tuple(lists),
                )
            return ListingStatus(LISTED, f"Already blocked through a CNAME: {domain} points to {hop}, and {_names(feeds)} list {hop}{where}. {rule}.", feeds=feeds, published_in=tuple(lists))
        if allow and present:
            cause = "is already allowed by whitelist.txt" if coverage.whitelisted else "is on no feed or custom list now"
            return ListingStatus(
                LEAVING,
                f"Fixed but not published yet: {domain} points through a CNAME to {hop}, which {cause} but is still in {_where(evidence, hop, lists)} in {_build(evidence)}. It leaves at the next weekly build.",
                "reply that the entry leaves at the next weekly build, and close",
                published_in=tuple(lists), handled=True,
            )
    return None


def listing_status(evidence: Evidence) -> ListingStatus | None:
    if evidence.request.kind not in {"allow", "block"} or evidence.coverage is None:
        return None
    published = evidence.published
    present = published.contains(evidence.domain) if published else None
    lists = published.lists_with(evidence.domain) if published else []
    blockers = _blockers(evidence)
    direct = _allow_status(evidence, blockers, present, lists) if evidence.request.kind == "allow" else _block_status(evidence, blockers, present, lists)
    if direct.state in {CLEAR, LEAVING, UNKNOWN} and not evidence.whitelist:
        direct = replace(direct, summary=direct.summary + _overridden(evidence))
    if direct.state in {LISTED, ALLOWED} or (direct.state == LEAVING and evidence.request.kind == "allow"):
        return direct
    return _cname_status(evidence) or direct

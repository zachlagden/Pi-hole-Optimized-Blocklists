from dataclasses import dataclass

from triage.evidence import Evidence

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
    if evidence.published is None:
        return "the published lists were not checked"
    failed = ", ".join(f"{item.name} ({item.error})" for item in evidence.published.failed)
    return f"the published lists could not be checked: {failed}"


def _blockers(evidence: Evidence) -> list[str]:
    return evidence.blocking_sources + [match.path for match in evidence.custom]


def _unchecked(evidence: Evidence) -> str:
    if not evidence.sources:
        return "the upstream feeds could not be checked"
    failed = [result.source.name for result in evidence.failed_sources]
    return f"{len(failed)} feeds could not be checked ({_names(failed)})" if failed else ""


def _allow_status(evidence: Evidence, blockers: list[str], present: bool | None, lists: list[str]) -> ListingStatus:
    domain = evidence.domain
    feeds = tuple(blockers)
    whitelisted = bool(evidence.whitelist)
    unchecked = _unchecked(evidence)
    if blockers and not whitelisted:
        if present:
            return ListingStatus(LISTED, f"Still listed: {_names(feeds)} list {domain}, and it is in {_names(lists)} in {_build(evidence)}.", feeds=feeds, published_in=tuple(lists))
        if present is False:
            return ListingStatus(LISTED, f"Listed upstream but not published yet: {_names(feeds)} list {domain}, and it is not in {_build(evidence)}. It joins them at the next weekly build unless it is allowed first.", feeds=feeds)
        return ListingStatus(LISTED, f"Still listed: {_names(feeds)} list {domain}. Whether the last build has it is unknown, because {_published_failure(evidence)}.", feeds=feeds)
    cause = (
        f"{domain} is already allowed by whitelist.txt" if whitelisted
        else f"no feed or custom list has {domain} now"
    )
    if not whitelisted and unchecked:
        return ListingStatus(UNKNOWN, f"Listing state unknown: no checked feed or custom list has {domain}, but {unchecked}.", published_in=tuple(lists))
    if present:
        return ListingStatus(
            LEAVING,
            f"Fixed but not published yet: {cause}, but it is still in {_names(lists)} in {_build(evidence)}. It leaves at the next weekly build.",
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
    return ListingStatus(UNKNOWN, f"Listing state unknown: {cause}, but {_published_failure(evidence)}.")


def _block_status(evidence: Evidence, blockers: list[str], present: bool | None, lists: list[str]) -> ListingStatus:
    domain = evidence.domain
    feeds = tuple(blockers)
    if evidence.whitelist:
        return ListingStatus(ALLOWED, f"{domain} is allowed by whitelist.txt, so the build removes it from every list. Blocking it needs that entry removed first.", published_in=tuple(lists))
    if not blockers and (unchecked := _unchecked(evidence)):
        return ListingStatus(UNKNOWN, f"Listing state unknown: no checked feed or custom list has {domain}, but {unchecked}.", published_in=tuple(lists))
    if not blockers:
        if present:
            return ListingStatus(LEAVING, f"No feed or custom list has {domain} now, but it is still in {_names(lists)} in {_build(evidence)}. It leaves at the next weekly build unless it is added to a custom list.", published_in=tuple(lists))
        if present is False:
            return ListingStatus(CLEAR, f"Not blocked now: no feed or custom list has {domain}, and it is not in {_build(evidence)}.")
        return ListingStatus(UNKNOWN, f"No feed or custom list has {domain} now. Whether the last build has it is unknown, because {_published_failure(evidence)}.")
    requested = f"{evidence.request.category or 'malicious'}.txt"
    covered = evidence.coverage.blocked_in if evidence.coverage else []
    gap = "" if requested in covered else f" It is not in {requested}, the requested category, so people who use only that list are not covered."
    if present:
        return ListingStatus(
            LISTED,
            f"Already blocked: {_names(feeds)} list {domain}, and it is in {_names(lists)} in {_build(evidence)}.{gap}",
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
    return ListingStatus(LISTED, f"Already listed upstream: {_names(feeds)} list {domain}. Whether the last build has it is unknown, because {_published_failure(evidence)}.{gap}", feeds=feeds)


def listing_status(evidence: Evidence) -> ListingStatus | None:
    if evidence.request.kind not in {"allow", "block"} or evidence.coverage is None:
        return None
    published = evidence.published
    present = published.contains(evidence.domain) if published else None
    lists = published.lists_with(evidence.domain) if published else []
    blockers = _blockers(evidence)
    if evidence.request.kind == "allow":
        return _allow_status(evidence, blockers, present, lists)
    return _block_status(evidence, blockers, present, lists)

from dataclasses import dataclass
from datetime import date

from triage import live, screenshot
from triage.evidence import Evidence
from triage.policy import FP_PRONE_SOURCES, IMITATION_MAX_AGE_DAYS, THREAT_INTEL_SOURCES
from triage.signals import registered_on, reregistration

LONE_FEED = "basis.lone_feed"
REREGISTERED = "basis.reregistered"
ENDPOINT = "basis.endpoint"
IMITATION = "basis.imitation"
ALLOW_BASES = (LONE_FEED, REREGISTERED)
ENDPOINT_CATEGORIES = {"advertising", "tracking"}
IMITATION_CATEGORY = "malicious"
SOURCE = "publication check by the bot"
CEILING = "at medium confidence at most"


@dataclass(frozen=True)
class Basis:
    id: str
    fact: str
    statement: str


def scanners_recorded_quiet(evidence: Evidence) -> bool:
    records = {vt.domain: vt for vt in evidence.virustotal}
    for name in {evidence.domain, evidence.apex}:
        record = records.get(name)
        if record is None or record.error or not record.found or record.reputable_hits:
            return False
    return True


def only_feed(evidence: Evidence) -> str | None:
    blocking = evidence.blocking_sources
    if len(blocking) != 1 or evidence.failed_sources or evidence.custom:
        return None
    through_cname = {name for hop in evidence.cname_blocked for name in hop.sources}
    return blocking[0] if through_cname <= {blocking[0]} else None


def _scanned(evidence: Evidence) -> str:
    return "it" if evidence.apex == evidence.domain else "it or its parent domain"


def lone_feed(evidence: Evidence) -> Basis | None:
    feed = only_feed(evidence)
    if evidence.request.kind != "allow" or feed is None:
        return None
    if feed not in FP_PRONE_SOURCES or feed in THREAT_INTEL_SOURCES:
        return None
    if evidence.lookalikes or not scanners_recorded_quiet(evidence):
        return None
    grounds = (
        f"only {feed} lists this host, a feed with earlier false positives in this project, "
        f"and no reputable VirusTotal engine flags {_scanned(evidence)}"
    )
    return Basis(
        LONE_FEED,
        f"The bot's own check passed: {grounds}. An allow recommendation can be published on this, {CEILING}. "
        "The check does not show what the host is.",
        f"Advisory: {grounds}.",
    )


def reregistered(evidence: Evidence, today: date) -> Basis | None:
    found = reregistration(evidence, today)
    if evidence.request.kind != "allow" or found is None or only_feed(evidence) != found.feed:
        return None
    if found.feed in THREAT_INTEL_SOURCES or not scanners_recorded_quiet(evidence):
        return None
    grounds = (
        f"{evidence.apex} was registered again on {found.registered} after a gap in archived copies from "
        f"{found.gap[0]} to {found.gap[1]}, only {found.feed} lists it, and no reputable VirusTotal engine flags "
        f"{_scanned(evidence)}, so the listing may describe an earlier site"
    )
    return Basis(
        REREGISTERED,
        f"The bot's own check passed: {grounds}. An allow recommendation can be published on this, {CEILING}. "
        "The check does not show what the host is.",
        f"Advisory: {grounds}.",
    )


def endpoint(evidence: Evidence, restricted: bool) -> Basis | None:
    request = evidence.request
    if request.kind != "block" or request.category not in ENDPOINT_CATEGORIES or restricted:
        return None
    return Basis(
        ENDPOINT,
        f"This is a {request.category} block request for a host that is not a shared platform. A block recommendation "
        f"whose entry names the reviewed host can be published on the bot's own measurements of the host (cname.chain, dns, "
        f"a probe or browser), {CEILING}. This does not show that the host serves ads or receives tracking data.",
        "Advisory: this rests on the reporter's description of what the host does. The bot measured how the host "
        "resolves and answers, but it cannot watch a host serve ads or receive tracking data.",
    )


def pages_seen(evidence: Evidence) -> list[bool]:
    probes = evidence.fetches + evidence.quoted_fetches
    seen = [bool(fetch.password_field) for fetch in probes if live.rendered_own_page(fetch, evidence.domain)]
    capture = evidence.capture
    if capture and screenshot.rendered_own_page(capture, evidence.domain):
        seen.append(bool(getattr(capture, "password_field", False)))
    return seen


def _days(count: int) -> str:
    return "1 day" if count == 1 else f"{count} days"


def imitation(evidence: Evidence, today: date, restricted: bool) -> Basis | None:
    request = evidence.request
    found = evidence.imitation
    if request.kind != "block" or (request.category or IMITATION_CATEGORY) != IMITATION_CATEGORY or found is None:
        return None
    if restricted or evidence.platform or evidence.whitelist:
        return None
    registered = registered_on(evidence)
    if registered is None or not 0 <= (today - registered).days <= IMITATION_MAX_AGE_DAYS:
        return None
    pages = pages_seen(evidence)
    if not all(pages):
        return None
    shown = (
        "every page the bot loaded from the host has a password field" if pages
        else "the bot could not load a page from the host, so it has not seen what the site shows"
    )
    grounds = (
        f"The name imitates {found.service}: {found.reason}. The domain was registered "
        f"{_days((today - registered).days)} ago, and {shown}."
    )
    return Basis(
        IMITATION,
        f"The bot's own check passed. {grounds} A block recommendation whose entry names the reviewed host can be "
        f"published on this, {CEILING}. The check does not show what the site does.",
        f"Advisory: this rests on the hostname and the age of the domain, not on a harmful page the bot saw. {grounds}",
    )


def collect(evidence: Evidence, today: date, restricted: bool) -> list[Basis]:
    found = [
        lone_feed(evidence), reregistered(evidence, today), endpoint(evidence, restricted),
        imitation(evidence, today, restricted),
    ]
    return [basis for basis in found if basis is not None]

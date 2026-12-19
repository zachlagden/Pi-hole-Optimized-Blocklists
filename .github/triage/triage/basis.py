from dataclasses import dataclass
from datetime import date

from triage.evidence import Evidence
from triage.policy import FP_PRONE_SOURCES, THREAT_INTEL_SOURCES
from triage.signals import reregistration

LONE_FEED = "basis.lone_feed"
REREGISTERED = "basis.reregistered"
ENDPOINT = "basis.endpoint"
ALLOW_BASES = (LONE_FEED, REREGISTERED)
ENDPOINT_CATEGORIES = {"advertising", "tracking"}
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


def collect(evidence: Evidence, today: date, restricted: bool) -> list[Basis]:
    found = [lone_feed(evidence), reregistered(evidence, today), endpoint(evidence, restricted)]
    return [basis for basis in found if basis is not None]

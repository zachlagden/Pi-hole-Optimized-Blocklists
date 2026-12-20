from dataclasses import dataclass
from datetime import date

from triage.evidence import Evidence
from triage.page_hosts import describe as describe_page
from triage.wayback import year_ranges
from triage.policy import (
    PROVIDER_PHISHING_TITLES,
    SHARED_PATH_HOSTS,
    FP_PRONE_SOURCES,
    MIN_REPUTABLE_VT_HITS,
    POPULAR_RANK,
    REREGISTERED_WITHIN_DAYS,
    THREAT_INTEL_SOURCES,
    YOUNG_DOMAIN_DAYS,
)

TOWARD_BLOCK = "toward block"
TOWARD_ALLOW = "toward allow"
NOTE = "note"


@dataclass(frozen=True)
class Signal:
    lean: str
    text: str


def registered_on(evidence: Evidence) -> date | None:
    if evidence.registration and evidence.registration.created:
        return evidence.registration.created
    return next((vt.created for vt in evidence.virustotal if vt.created), None)


def _age_signals(evidence: Evidence, today: date) -> list[Signal]:
    if evidence.platform:
        return []
    created = registered_on(evidence)
    if created is None:
        return []
    days = (today - created).days
    if days < 0:
        return [Signal(NOTE, f"Registration date {created} is after {today}; domain age is unavailable")]
    if days < YOUNG_DOMAIN_DAYS:
        return [Signal(TOWARD_BLOCK, f"{evidence.apex} was registered {days} days ago ({created})")]
    if days > 3 * 365:
        return [Signal(TOWARD_ALLOW, f"{evidence.apex} has been registered since {created}")]
    return []


def _virustotal_signals(evidence: Evidence) -> list[Signal]:
    signals = []
    for vt in evidence.virustotal:
        if vt.error or not vt.found:
            continue
        reputable = vt.reputable_hits
        if len(reputable) >= MIN_REPUTABLE_VT_HITS:
            names = ", ".join(reputable)
            signals.append(Signal(TOWARD_BLOCK, f"VirusTotal: {len(reputable)} reputable engines flag {vt.domain} ({names})"))
        elif vt.malicious + vt.suspicious == 0:
            scanned = f"on {vt.last_analysis}" if vt.last_analysis else "on an unknown date"
            signals.append(Signal(NOTE, f"VirusTotal: no engine flagged {vt.domain} when it was last scanned, {scanned}. That is not proof the site is safe"))
        elif not reputable:
            signals.append(Signal(NOTE, f"VirusTotal: only minor engines flag {vt.domain}, which is not enough by itself"))
    return signals


def _source_signals(evidence: Evidence) -> list[Signal]:
    blocking = evidence.blocking_sources
    signals = []
    intel = [name for name in blocking if name in THREAT_INTEL_SOURCES]
    if intel:
        signals.append(Signal(TOWARD_BLOCK, "Threat-intelligence feeds list it: " + ", ".join(intel)))
    if len(blocking) == 1 and blocking[0] in FP_PRONE_SOURCES:
        signals.append(Signal(TOWARD_ALLOW, f"Only one source blocks it, {blocking[0]}: {FP_PRONE_SOURCES[blocking[0]]}"))
    elif len(blocking) == 1:
        signals.append(Signal(NOTE, f"Only one source blocks it: {blocking[0]}"))
    elif len(blocking) >= 3:
        signals.append(Signal(TOWARD_BLOCK, f"{len(blocking)} independent sources block it"))
    return signals


@dataclass(frozen=True)
class Reregistration:
    registered: date
    gap: tuple[int, int]
    feed: str
    earlier: str


def reregistration(evidence: Evidence, today: date) -> Reregistration | None:
    registered = None if evidence.platform else registered_on(evidence)
    blocking = evidence.blocking_sources
    if evidence.archive is None or registered is None or len(blocking) != 1:
        return None
    gap = evidence.archive.gap_before(registered)
    if gap is None or not 0 <= (today - registered).days <= REREGISTERED_WITHIN_DAYS:
        return None
    earlier = year_ranges(tuple(year for year in evidence.archive.years if year < gap[0]))
    return Reregistration(registered, gap, blocking[0], earlier)


def _history_signals(evidence: Evidence, today: date) -> list[Signal]:
    found = reregistration(evidence, today)
    if found is None:
        return []
    return [Signal(TOWARD_ALLOW, (
        f"{evidence.apex} was re-registered on {found.registered} after a gap in archived copies from {found.gap[0]} to {found.gap[1]} "
        f"(earlier copies: {found.earlier}), so the single-feed listing by {found.feed} may be about an earlier site. "
        "This is a pointer, not proof"
    ))]


def _popularity_signals(evidence: Evidence) -> list[Signal]:
    rank = evidence.tranco_rank or evidence.apex_tranco_rank
    if rank and rank <= POPULAR_RANK:
        return [Signal(TOWARD_ALLOW, f"Tranco rank {rank:,} (top {POPULAR_RANK:,} sites)")]
    return []


def provider_flags(evidence: Evidence) -> list[str]:
    flags = []
    for fetch in evidence.fetches + evidence.quoted_fetches:
        title = fetch.title.lower()
        for marker in PROVIDER_PHISHING_TITLES:
            if marker in title and fetch.chain:
                flags.append(
                    f"The page at {fetch.final_url} (HTTP {fetch.status}) has the title {fetch.title!r}, which reads like "
                    "a hosting provider's phishing warning. The website writes its own title, so this is a hint and not "
                    "a confirmed warning"
                )
    return sorted(set(flags))


def _site_signals(evidence: Evidence) -> list[Signal]:
    signals = [Signal(NOTE, flag) for flag in provider_flags(evidence)]
    hops = sorted({url for fetch in evidence.fetches + evidence.quoted_fetches for url in fetch.script_redirects})
    if hops:
        signals.append(Signal(NOTE, "Page script redirects to " + ", ".join(hops[:3]) + ". Check those hosts too"))
    if evidence.cloaking:
        signals.append(Signal(TOWARD_BLOCK, f"The site may show different pages to different visitors: {evidence.cloaking}"))
    if evidence.imitation:
        signals.append(Signal(TOWARD_BLOCK, f"The name imitates {evidence.imitation.service}: {evidence.imitation.reason}"))
    for lookalike in evidence.lookalikes:
        signals.append(Signal(TOWARD_BLOCK, f"The name looks like {lookalike.brand}, a popular site (Tranco rank {lookalike.rank:,}): {lookalike.reason}"))
    if evidence.fetches and all(fetch.status is None for fetch in evidence.fetches):
        signals.append(Signal(NOTE, "None of the bot's page requests got an answer. That does not show the site is offline, or what a browser would get"))
    return signals


def _platform_signals(evidence: Evidence) -> list[Signal]:
    if not evidence.platform:
        return []
    signals = [Signal(NOTE, f"{evidence.apex} is a site on the shared platform {evidence.platform}. Any entry must target {evidence.apex} or a host under it, never {evidence.platform} itself")]
    return signals


def _shared_host_signals(evidence: Evidence) -> list[Signal]:
    if evidence.domain not in SHARED_PATH_HOSTS:
        return []
    return [Signal(TOWARD_ALLOW, f"{evidence.domain} serves many unrelated users by path ({SHARED_PATH_HOSTS[evidence.domain]}). Pi-hole cannot block one path, so report the path to the provider instead")]


def _page_signals(evidence: Evidence) -> list[Signal]:
    return [
        Signal(NOTE, describe_page(page, evidence.domain) + f" Blocking {evidence.domain} breaks that content on the page")
        for page in evidence.page_references if page.pointing
    ]


def collect(evidence: Evidence, today: date) -> list[Signal]:
    others = (
        _page_signals(evidence)
        + _platform_signals(evidence)
        + _shared_host_signals(evidence)
        + _source_signals(evidence)
        + _history_signals(evidence, today)
        + _virustotal_signals(evidence)
        + _popularity_signals(evidence)
        + _site_signals(evidence)
    )
    age = _age_signals(evidence, today)
    if any(signal.lean == TOWARD_BLOCK for signal in others):
        age = [signal for signal in age if signal.lean != TOWARD_ALLOW]
    return others + age


def evidence_bar(evidence: Evidence) -> tuple[bool, str]:
    reasons = []
    for vt in evidence.virustotal:
        if not vt.error and vt.found and len(vt.reputable_hits) >= MIN_REPUTABLE_VT_HITS:
            reasons.append(f"{len(vt.reputable_hits)} reputable VirusTotal engines flag {vt.domain}")
    intel = [name for name in evidence.blocking_sources if name in THREAT_INTEL_SOURCES]
    if intel:
        reasons.append("listed by " + ", ".join(intel))
    if reasons:
        return True, "; ".join(reasons)
    return False, "no automated multi-engine or threat-intel corroboration; website title substrings are not authenticated provider warnings; this is not a veto on a valid captured phishing-page visual assessment"

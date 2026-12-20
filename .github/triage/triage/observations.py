from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Literal
from urllib.parse import urldefrag

from triage import basis
from triage.email_reply import is_notification_url
from triage.evidence import Evidence
from triage.issue_form import NO_RESPONSE, domain_source_text, parse_sections
from triage.listing import listing_status
from triage import screenshot
from triage.live import NON_PUBLIC_DESTINATION, URL_RE, on_host, rendered_own_page
from triage.page_hosts import describe as describe_page
from triage import plain
from triage.plain import capture_problem, capture_result, probe_label, probe_result, request_problem
from triage.policy import MIN_REPUTABLE_VT_HITS, SHARED_PATH_HOSTS, THREAT_INTEL_SOURCES
from triage.publication_safety import public_text, safe_data, trim_sentences
from triage.repo_state import block_reach
from triage.reputation import VirusTotal
from triage.screenshot import Capture
from triage.signals import provider_flags, registered_on
from triage.text import code
from triage.wayback import describe as describe_archive

ObservationKind = Literal["bot_measurement", "reporter_claim", "website_text", "fetched_corroboration"]
PUBLIC_ATTRIBUTION = {
    "reporter_claim": "Reporter says: ",
    "website_text": "Website text, unverified: ",
    "fetched_corroboration": "Fetched source, unverified: ",
}


@dataclass(frozen=True)
class Observation:
    id: str
    kind: ObservationKind
    source: str
    fact: str
    supports: tuple[str, ...] = ()
    image: bool = False
    usable_target_content: bool = False
    public: str = ""
    publishable: bool = True
    host_measurement: bool = False

    def public_fact(self) -> str:
        if not self.publishable:
            return ""
        entries = self.kind == "bot_measurement"
        if self.public:
            return public_text(self.public, entries=entries)
        prefix = "" if self.image else PUBLIC_ATTRIBUTION.get(self.kind, "")
        return public_text(prefix + self.fact, entries=entries)


def probe_name(profile: str) -> str:
    if profile == "google referral":
        return "HTTP probe with Google Referer (not a crawler)"
    return f"{profile} HTTP probe"


def _virustotal_public(vt: VirusTotal) -> str:
    if vt.error:
        return f"The VirusTotal lookup for {vt.domain} failed, so its scanner result is unknown."
    if not vt.found:
        return f"VirusTotal has no record of {vt.domain}. That is not proof the site is safe."
    scanned = f"on {vt.last_analysis}" if vt.last_analysis else "on an unknown date"
    names = ", ".join(vt.reputable_hits)
    flagged = f"Reputable engines that flag it: {names}." if names else "No reputable engine flags it."
    caution = " A clean result is not proof the site is safe." if vt.malicious + vt.suspicious == 0 else ""
    return (
        f"VirusTotal for {vt.domain}, last scanned {scanned}: {vt.malicious} of {vt.total} engines call it malicious "
        f"and {vt.suspicious} suspicious. {flagged}{caution}"
    )


def _material_read(kind: str, read: bool, error: str, note: str) -> str:
    if read:
        return "the bot read it and showed the AI what it holds. What a linked page says is not verified."
    if error:
        return f"the bot did not read it, because {request_problem(error)}."
    if kind in {"scanner", "list download"}:
        return f"the bot did not read it. {note}"
    if kind == "link":
        return (
            "the bot did not read it. A link to the reported site is covered by the bot's own page requests, "
            "and an issue in another repository is outside what the bot reads."
        )
    return "the bot did not read it."


def _capture_public(capture: Capture, outcome: str, status: int | None) -> str:
    where = f" of {capture.final_url}" if capture.final_url else ""
    result = capture_result(outcome, status)
    problem = capture_problem(capture.error) if capture.error else ""
    return f"Browser capture{where}: {result}." + (f" {problem[:1].upper()}{problem[1:]}." if problem else "")


def collect(
    evidence: Evidence, today: date | None = None, image_ids: set[str] | None = None
) -> list[Observation]:
    today = today or datetime.now(UTC).date()
    image_ids = image_ids or set()
    observations: list[Observation] = []

    def add(
        identifier: str, kind: ObservationKind, source: str, fact: str,
        supports: tuple[str, ...] = (), image: bool = False, usable_target_content: bool = False,
        public: str = "", publishable: bool = True, host_measurement: bool = False,
    ) -> None:
        observations.append(Observation(
            identifier, kind, source, fact, supports, image, usable_target_content, public, publishable, host_measurement,
        ))

    add("target.host", "bot_measurement", "validated review target", evidence.domain, public=f"Reviewed host: {evidence.domain}.")
    if note := domain_source_text(evidence.request):
        add("target.source", "bot_measurement", "domain extraction from the issue text", note)
    restricted = evidence.domain in SHARED_PATH_HOSTS or evidence.domain == evidence.platform
    if restricted:
        add("scope.restriction", "bot_measurement", "project shared-host policy",
            f"{evidence.domain} serves unrelated users; a domain-wide block is prohibited.", ("decline",),
            public=f"{evidence.domain} serves many unrelated users, so this project does not block the whole host.")
    for found in basis.collect(evidence, today, restricted):
        add(found.id, "bot_measurement", basis.SOURCE, found.fact, public=found.statement, publishable=False)
    for index, match in enumerate(evidence.custom):
        add(f"repo.block.{index}", "bot_measurement", match.path,
            f"Already blocked by {match.path} line {match.line}: {code(match.entry)} ({block_reach(match)}).",
            ("already_handled",) if evidence.request.kind == "block" else ())
    for index, match in enumerate(evidence.whitelist):
        add(f"repo.allow.{index}", "bot_measurement", "whitelist.txt",
            f"Already allowed by whitelist.txt line {match.line}: {code(match.entry)} ({match.how}).",
            ("allow", "already_handled") if evidence.request.kind == "allow" else ())
    for index, result in enumerate(evidence.sources):
        if result.error:
            add(f"feed.{index}", "bot_measurement", result.source.name, f"Feed check failed: {result.error}.", public=(
                f"The feed {result.source.name} could not be checked, because {request_problem(result.error)}, "
                "so whether it lists the host is unknown."
            ))
        elif result.blocks(evidence.domain):
            support = ("block",) if result.source.name in THREAT_INTEL_SOURCES else ()
            add(f"feed.{index}", "bot_measurement", result.source.name,
                f"{result.source.name} lists an entry blocking {evidence.domain}.", support)
    for index, item in enumerate(evidence.published.lists if evidence.published else ()):
        built = f" (built {item.built})" if item.built else ""
        shown = ""
        if item.error:
            fact = f"Published {item.name} could not be checked ({item.error}); whether it holds the host is unknown, not absent."
            shown = (
                f"Published {item.name} could not be checked, because {request_problem(item.error)}. "
                "Whether it holds the host is unknown, which is not the same as absent."
            )
        elif item.found:
            fact = f"Published {item.name}{built} contains " + ", ".join(item.described(name) for name in sorted(item.found)) + "."
        else:
            fact = f"Published {item.name}{built} does not contain {evidence.domain}."
        add(f"published.{index}", "bot_measurement", "published list download", fact, public=shown)
    if listing := listing_status(evidence):
        add("listing.status", "bot_measurement", "feed scan and published list check", listing.summary,
            ("already_handled",) if listing.handled else ())
    if evidence.cname and evidence.cname.error:
        add("cname.chain", "bot_measurement", "DNS lookup of the CNAME chain", f"CNAME chain not checked: {evidence.cname.error}.",
            public=f"The CNAME chain was not checked, because {request_problem(evidence.cname.error)}.")
    elif evidence.cname and evidence.cname.hops:
        add("cname.chain", "bot_measurement", "DNS lookup of the CNAME chain",
            f"CNAME chain: {evidence.cname.arrow}. Pi-hole blocks a host when any name in its CNAME chain is blocked.",
            host_measurement=True)
    for index, hop in enumerate(evidence.cname_coverage):
        if hop.blocked_in:
            fact = f"CNAME target {hop.domain} is listed by {', '.join(hop.sources)}; the next build would put it in {', '.join(hop.blocked_in)}."
        elif hop.whitelisted:
            fact = f"CNAME target {hop.domain} is allowed by whitelist.txt, so the build keeps it out of every list."
        else:
            fact = f"CNAME target {hop.domain} is on no feed or custom list."
        add(f"cname.hop.{index}", "bot_measurement", "feed scan of the CNAME chain", fact)
    for index, page in enumerate(evidence.page_references):
        add(f"page.{index}", "bot_measurement", "hostnames on the reporter's example page, resolved by the bot",
            describe_page(page, evidence.domain))
    for index, vt in enumerate(evidence.virustotal):
        if vt.error or not vt.found:
            fact = f"VirusTotal lookup for {vt.domain}: {vt.error or 'no record'}."
        else:
            names = ", ".join(vt.reputable_hits) or "none"
            fact = (f"VirusTotal {vt.domain}: {vt.malicious} malicious, {vt.suspicious} suspicious "
                    f"of {vt.total}; recorded scan date {vt.last_analysis or 'unknown'}; reputable hits: {names}.")
        support = ("block",) if not vt.error and vt.found and len(vt.reputable_hits) >= MIN_REPUTABLE_VT_HITS else ()
        add(f"vt.{index}", "bot_measurement", "VirusTotal recorded scan", fact, support, public=_virustotal_public(vt))
    rdap_created = evidence.registration.created if evidence.registration else None
    created = rdap_created or next((vt.created for vt in evidence.virustotal if vt.created), None)
    if created and not evidence.platform:
        days = (today - created).days
        fact = f"{evidence.apex} registered {created}; age {days} days as of {today}." if days >= 0 else (
            f"Registration date {created} is later than observation date {today}; age is unavailable."
        )
        source = "RDAP registration record" if rdap_created else "VirusTotal registration record"
        add("registration.age", "bot_measurement", source, fact, public=(
            f"{evidence.apex} was registered on {created}, {plain.age(days)} before this check." if days >= 0
            else f"The registration date on record for {evidence.apex}, {created}, is in the future, so its age is unknown."
        ))
    elif evidence.platform:
        add("registration.platform", "bot_measurement", "domain classification",
            f"Registration data describes shared platform {evidence.platform}, not this site's age.")
    if evidence.archive:
        add("history.wayback", "bot_measurement", "Wayback Machine capture index",
            describe_archive(evidence.archive, None if evidence.platform else registered_on(evidence)))
    rank = evidence.tranco_rank or evidence.apex_tranco_rank
    if not evidence.tranco_checked:
        add("rank", "bot_measurement", "Tranco", "Tranco rank not checked: the lookup gave no ranks, so the rank is unknown, not low.",
            public="Tranco rank: not checked.")
    else:
        add("rank", "bot_measurement", "Tranco", f"Recorded rank: {rank:,}." if rank else "Not in the top 1M.",
            public=f"Tranco rank: {rank:,}." if rank else "Not in the Tranco list of the million most visited sites.")
    add("dns", "bot_measurement", "DNS lookup", "Resolved addresses: " + (", ".join(evidence.addresses) or "no answer") + ".",
        host_measurement=True, public=(
            f"{evidence.domain} resolves to {', '.join(evidence.addresses)}." if evidence.addresses
            else f"DNS gave no address for {evidence.domain} when the bot looked. That does not show the site is gone for good."
        ))
    for index, fetch in enumerate(evidence.fetches + evidence.quoted_fetches):
        source = f"{probe_name(fetch.profile)}: {fetch.start or fetch.final_url}"
        fact = f"HTTP {fetch.status}; final URL {fetch.final_url or 'unknown'}." if fetch.status is not None else (
            f"Probe failed: {fetch.error or 'unknown error'}; browser availability is not established."
        )
        add(f"probe.{index}", "bot_measurement", source, fact, usable_target_content=rendered_own_page(fetch, evidence.domain),
            public=f"{probe_label(fetch.profile)} of {fetch.start or fetch.final_url}: "
                   + probe_result(fetch.status, fetch.final_url, fetch.outcome, fetch.error),
            host_measurement=on_host(fetch.start or fetch.final_url, evidence.domain))
        if fetch.title or fetch.excerpt:
            add(f"probe.text.{index}", "website_text", source,
                f"Page supplied title {fetch.title!r}; excerpt {fetch.excerpt!r}.",
                public=f"Website text, unverified: title {fetch.title!r}; excerpt {fetch.excerpt!r}.")
    for index, flag in enumerate(provider_flags(evidence)):
        add(f"provider.{index}", "website_text", "HTTP page title substring heuristic (website-controlled)", flag)
    capture = evidence.capture
    if capture:
        outcome = screenshot.recorded_outcome(capture)
        status = getattr(capture, "status", None)
        add("browser", "bot_measurement", "browser capture",
            f"Browser outcome: {outcome}; HTTP status {status if status is not None else 'unrecorded'}; "
            f"final URL {capture.final_url or 'unknown'}; error {capture.error or 'none'}.",
            usable_target_content=screenshot.rendered_own_page(capture, evidence.domain),
            host_measurement=on_host(capture.final_url, evidence.domain), public=_capture_public(capture, outcome, status))
        if "browser.image" in image_ids:
            add("browser.image", "fetched_corroboration", f"browser screenshot at {capture.final_url}",
                "A bounded browser screenshot was supplied to the review model; its interpretation is advisory.", image=True,
                public="The AI was shown the bot's screenshot of the page. What it reads in the picture is an opinion, not a measurement.")
        if capture.text:
            add("browser.text", "website_text", f"browser page at {capture.final_url}", f"Page supplied text: {capture.text}",
                public=f"Website text, unverified: {capture.text}")
    request = evidence.request
    form = parse_sections(request.body)
    if not form:
        form = {"title": request.title, "evidence": request.evidence, "details": request.details, "service": request.service}
    for index, (name, value) in enumerate(form.items()):
        if value.strip() and value.strip() != NO_RESPONSE:
            add(f"report.form.{index}", "reporter_claim", f"issue form field: {name}", f"Reporter supplied: {value}",
                public=f"Reporter says ({name}): {trim_sentences(' '.join(value.split()), 240)}")
    for index, comment in enumerate(request.thread):
        if comment.body.strip():
            add(f"report.comment.{index}", "reporter_claim", f"issue comment by {comment.author} ({comment.role})",
                f"Comment supplied: {comment.body}", publishable=False)
    covered: set[str] = {fetch.start for fetch in evidence.fetches + evidence.quoted_fetches if fetch.status is not None}
    for index, material in enumerate(getattr(evidence, "materials", ())):
        url = str(getattr(material, "url", ""))
        status = str(getattr(material, "status", "unrecorded"))
        outcome = str(getattr(material, "outcome", "unknown"))
        note = str(getattr(material, "note", "Source claims remain unverified."))
        error = str(getattr(material, "error", "") or "")
        source = str(getattr(material, "source", "submitted material"))
        text = str(getattr(material, "text", "") or "")
        image_id = f"material.image.{index}"
        image = image_id in image_ids
        covered.add(url)
        add(f"material.{index}", "bot_measurement", source,
            f"Submitted {getattr(material, 'kind', 'link')} {url}: outcome {outcome}; status {status}; "
            f"{'content supplied to model' if image or text else 'uninspected content'}. {note} "
            f"Collection limitation: {error or 'none'}.", publishable=error != NON_PUBLIC_DESTINATION,
            public=f"Link from the issue, {url}: {_material_read(str(getattr(material, 'kind', 'link')), bool(image or text), error, note)}")
        if text:
            add(f"material.text.{index}", "fetched_corroboration", f"{source}: {url}", f"Fetched source supplied: {text}",
                public=f"Fetched source, unverified: {text}")
        if image:
            add(image_id, "fetched_corroboration", f"{source}: {url}",
                "A bounded submitted image was supplied to the review model; its interpretation is advisory.", image=True,
                public=f"The AI was shown the image at {url} from the issue. What it reads in the picture is an opinion, not a measurement.")
    raw_text = "\n".join([request.body, request.evidence, request.details] + [c.body for c in request.thread])
    urls = list(dict.fromkeys(url.rstrip(".,;:!?") for url in URL_RE.findall(raw_text)))
    urls = [url for url in urls if not is_notification_url(url)]
    for index, url in enumerate(urls):
        if url not in covered and urldefrag(url)[0] not in covered:
            add(f"link.{index}", "reporter_claim", "issue link or attachment", f"Uninspected link/attachment: {url}",
                public=f"The bot did not open this link or attachment from the issue: {url}")
    return observations


def model_text(observations: list[Observation]) -> str:
    return safe_data([
        {"id": observation.id, "kind": observation.kind, "source": observation.source[:300],
         "fact": observation.fact[:6000], "image": observation.image,
         "usable_target_content": observation.usable_target_content}
        for observation in observations[:150]
    ])

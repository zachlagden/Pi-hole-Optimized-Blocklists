from urllib.parse import urlsplit

from triage.evidence import Evidence
from triage.live import NON_PUBLIC_DESTINATION, cloaking_outcome
from triage.materials import Material
from triage.plain import capture_problem, capture_result, probe_label, request_problem
from triage.page_hosts import describe as describe_page
from triage.repo_state import block_reach
from triage.signals import registered_on
from triage.text import code, safe
from triage.wayback import describe as describe_archive

MAX_QUOTED = 3
EXCERPT = 300
SCANNERS = {
    True: ("Scanner page, not fetched because the bot's own VirusTotal lookup is the scanner evidence in this report",
           "Scanner pages, not fetched because the bot's own VirusTotal lookup is the scanner evidence in this report"),
    False: ("Scanner page, which the bot does not fetch. This run has no VirusTotal lookup of its own",
            "Scanner pages, which the bot does not fetch. This run has no VirusTotal lookup of its own"),
}
LIST_DOWNLOADS = (
    "List download, not fetched because the published-list check in this report covers it",
    "List downloads, not fetched because the published-list check in this report covers them",
)


def repo_lines(evidence: Evidence) -> list[str]:
    lines = []
    for match in evidence.custom:
        lines.append(f"Already in `{match.path}` line {match.line}: `{match.entry}` ({block_reach(match)})")
    for match in evidence.whitelist:
        lines.append(f"Already allowed by `whitelist.txt` line {match.line}: `{match.entry}` ({match.how})")
    return lines or ["Not in `custom/*.txt` or `whitelist.txt`"]


def coverage_lines(evidence: Evidence) -> list[str]:
    lines = []
    hops = set(evidence.cname_hops)
    for coverage in (evidence.coverage, evidence.apex_coverage, *evidence.cname_coverage):
        if coverage is None:
            continue
        lists = ", ".join(f"`{name}`" for name in coverage.blocked_in) or "no list"
        suffix = " (whitelisted, so removed at build)" if coverage.whitelisted and any(coverage.by_list.values()) else ""
        label = "CNAME target " if coverage.domain in hops else ""
        lines.append(f"Next build, from today's feeds and custom lists: {label}`{coverage.domain}` would be in {lists}{suffix}")
    for wildcard, entry in evidence.overridden.items():
        lines.append(
            f"Next build: `||{wildcard}^` would not cover `{evidence.domain}`, because `whitelist.txt` has `{safe(entry, 120)}` "
            "and the build keeps a wildcard from covering a host the whitelist allows"
        )
    return lines


def cname_lines(evidence: Evidence) -> list[str]:
    chain = evidence.cname
    if chain is None:
        return []
    if chain.error:
        return [f"CNAME chain: not checked, because {request_problem(chain.error)}"]
    if not chain.hops:
        return []
    return ["CNAME chain: " + " → ".join(f"`{name}`" for name in chain.names) + ". Pi-hole blocks a host when any name in its chain is blocked"]


def published_lines(evidence: Evidence) -> list[str]:
    published = evidence.published
    if published is None:
        return []
    checked = [item for item in published.lists if not item.error]
    built = f" (built {published.built})" if published.built else ""
    lines = []
    for domain in dict.fromkeys([evidence.domain, evidence.apex, *evidence.cname_hops]):
        covering = published.covering(domain)
        found = ", ".join(
            f"`{name}` (as `||{domain}^`)" if covering.get(name) == domain else
            f"`{name}` (under `||{covering[name]}^`)" if name in covering else f"`{name}`"
            for name in published.lists_with(domain)
        )
        if found:
            lines.append(f"Published lists{built}: `{domain}` is in {found}")
        elif checked:
            lines.append(f"Published lists{built}: `{domain}` is not in " + ", ".join(f"`{item.name}`" for item in checked))
    for item in published.failed:
        lines.append(f"Published `{item.name}` could not be checked, because {request_problem(item.error or '')}, so whether it holds the domain is unknown")
    return lines


def source_rows(evidence: Evidence) -> list[str]:
    rows = []
    for result in evidence.listing_sources:
        for entry in result.entries:
            form = f"`||{entry.domain}^` (with subdomains)" if entry.subdomains else f"`{entry.domain}`"
            hop = next((hop for hop in evidence.cname_hops if result.entry_blocks(entry, hop)), None)
            alone = "covers no subdomain, because of the whitelist" if entry.domain in result.overridden else "blocks that host only"
            effect = "blocks it" if result.blocks(evidence.domain) else (
                f"blocks CNAME target `{hop}`, so Pi-hole blocks it" if hop else alone
            )
            rows.append(f"| {result.source.name} | {result.source.category} | {form} | {effect} |")
    return rows


def virustotal_lines(evidence: Evidence) -> list[str]:
    lines = []
    for vt in evidence.virustotal:
        if vt.error:
            lines.append(f"VirusTotal `{vt.domain}`: the lookup failed, because {request_problem(vt.error)}")
        elif not vt.found:
            lines.append(f"VirusTotal `{vt.domain}`: no record")
        else:
            flagged = ", ".join(f"{name} ({safe(result or category, 40)})" for name, category, result in vt.engines) or "none"
            lines.append(
                f"[VirusTotal `{vt.domain}`]({vt.link}): {vt.malicious} malicious, {vt.suspicious} suspicious of {vt.total}, "
                f"last scanned {vt.last_analysis or 'unknown'}. Flagged by: {flagged}"
            )
    return lines


def registration_lines(evidence: Evidence) -> list[str]:
    reg = evidence.registration
    vt_created = next((vt.created for vt in evidence.virustotal if vt.created), None)
    vt_registrar = next((vt.registrar for vt in evidence.virustotal if vt.registrar), "")
    created = (reg.created if reg else None) or vt_created
    registrar = (reg.registrar if reg else "") or vt_registrar
    if evidence.platform:
        lines = [f"`{evidence.apex}` is a subdomain on `{evidence.platform}`, so registration data describes the platform, not this site"]
    else:
        lines = [f"`{evidence.apex}` registered {created or 'unknown'}, registrar {safe(registrar) or 'unknown'}"]
    if reg and reg.nameservers:
        lines.append("Nameservers: " + ", ".join(f"`{ns}`" for ns in reg.nameservers))
    if evidence.archive:
        lines.append(safe(describe_archive(evidence.archive, None if evidence.platform else registered_on(evidence)), 600).rstrip("."))
    rank = evidence.tranco_rank or evidence.apex_tranco_rank
    if not evidence.tranco_checked:
        lines.append("Tranco rank: not checked")
    else:
        lines.append(f"Tranco rank: {rank:,}" if rank else "Tranco rank: not in the top 1M")
    return lines


def live_lines(evidence: Evidence) -> list[str]:
    lines = ["Resolves to: " + (", ".join(f"`{ip}`" for ip in evidence.addresses) or "nothing (no DNS answer)")]
    for fetch in evidence.fetches:
        if fetch.status is None:
            lines.append(f"{probe_label(fetch.profile)}: no answer, because {request_problem(fetch.error or '')}")
            continue
        hops = " → ".join(f"`{safe(url, 120)}`" for url in fetch.chain)
        lines.append(f"{probe_label(fetch.profile)}: HTTP {fetch.status}, title \"{safe(fetch.title, 100)}\", {fetch.size:,} bytes, via {hops}")
    if evidence.fetches:
        comparison = cloaking_outcome(evidence.fetches)
        detail = {
            "different": evidence.cloaking or "the requests that got a page got different pages",
            "matching": "the requests that got a page all got the same one. This does not test what a search engine's crawler is shown",
            "insufficient": "fewer than two requests got a page, so there is nothing to compare. Bot challenges, errors and empty pages do not count",
        }[comparison]
        lines.append(f"Page requests compared: {detail}")
    for fetch in evidence.quoted_fetches:
        start = safe(fetch.start or (fetch.chain[0] if fetch.chain else ""), 160)
        if fetch.status is None:
            lines.append(f"Reported URL `{start}`: no answer, because {request_problem(fetch.error or '')}")
            continue
        hops = " → ".join(f"`{safe(url, 120)}`" for url in fetch.chain[1:]) or "no redirect"
        lines.append(f"Reported URL `{start}`: HTTP {fetch.status}, title \"{safe(fetch.title, 100)}\", {fetch.size:,} bytes, then {hops}")
        if fetch.script_redirects:
            targets = ", ".join(f"`{safe(url, 120)}`" for url in fetch.script_redirects)
            lines.append(f"Its script sends the browser on to {targets}")
    lines += [safe(describe_page(page, evidence.domain), 600) for page in evidence.page_references]
    if evidence.capture:
        capture = evidence.capture
        outcome = getattr(capture, "outcome", "") or ("failed" if capture.error else "captured")
        status = getattr(capture, "status", None)
        problem = capture_problem(capture.error) if capture.error else ""
        note = f"{problem[:1].upper()}{problem[1:]}" if problem else "The bot's browser loaded this separately from the page requests above"
        where = f" Final URL `{safe(capture.final_url, 160)}`." if capture.final_url else ""
        lines.append(f"Browser capture: {capture_result(str(outcome), status)}.{where} {note}")
    return lines


def repository_lines(evidence: Evidence) -> list[str]:
    return repo_lines(evidence) + cname_lines(evidence) + coverage_lines(evidence) + published_lines(evidence)


def _on_reported_domain(url: str, domain: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return bool(domain) and (host == domain or host.endswith("." + domain))


def is_shown(material: Material, domain: str) -> bool:
    if material.error == NON_PUBLIC_DESTINATION:
        return False
    return not (material.kind == "link" and _on_reported_domain(material.url, domain))


def _where(material: Material) -> str:
    return safe(material.source.replace("#", ""), 60)


def _quote(material: Material) -> str:
    lead = getattr(material, "quote_lead", "")
    lines = tuple(getattr(material, "quote", ()))
    if not lead or not lines:
        return ""
    shown = " and ".join(code(line) for line in lines[:MAX_QUOTED])
    more = len(lines) - MAX_QUOTED
    rest = f", and {more} more {'line' if more == 1 else 'lines'}" if more > 0 else ""
    return f"{lead} {'reads' if len(lines) == 1 else 'read'} {shown}{rest}"


def _finding(material: Material) -> str:
    if material.kind == "link":
        return "not read, because it is an issue in another repository"
    if material.error:
        return f"not read, because {request_problem(material.error)}"
    if not material.inspected:
        return "not read"
    if material.image:
        return "image read"
    if quote := _quote(material):
        return quote
    excerpt = safe(material.text, EXCERPT).rstrip(".")
    return f"excerpt: {excerpt}" if excerpt else "read"


def _grouped(materials: list[Material], kind: str, leads: tuple[str, str]) -> list[str]:
    urls = [code(material.url, 240) for material in materials if material.kind == kind]
    if not urls:
        return []
    one, several = leads
    return [f"{one if len(urls) == 1 else several}: {', '.join(urls)}"]


def material_lines(evidence: Evidence) -> list[str]:
    shown = [material for material in evidence.materials if is_shown(material, evidence.domain)]
    single = [material for material in shown if material.kind not in {"scanner", "list download"}]
    lines = [f"{code(material.url, 240)} ({_where(material)}): {_finding(material)}" for material in single]
    lines += _grouped(shown, "scanner", SCANNERS[any(not vt.error for vt in evidence.virustotal)])
    lines += _grouped(shown, "list download", LIST_DOWNLOADS)
    return lines

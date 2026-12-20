import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from triage import dns_chain
from triage.dns_chain import Chain
from triage.domains import has_public_suffix, is_valid_domain, registrable
from triage.email_reply import is_notification_url
from triage.issue_form import IssueRequest
from triage.live import MAX_BODY, PROFILES, RequestBudget, bounded_get, extracted_urls
from triage.plain import request_problem
from triage.policy import REFERENCE_HOSTS, SCANNER_GUI_HOSTS

MAX_PAGES = 2
MAX_HOSTS = 40
PAGE_SECONDS = 20.0
DNS_SECONDS = 15.0
SCANNED_CHARS = 2_000_000
HOST_RE = re.compile(r"(?:https?:)?//([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?![a-z0-9.-])", re.IGNORECASE)
HTML_TYPES = {"text/html", "application/xhtml+xml"}


@dataclass
class PageReference:
    url: str
    status: int | None = None
    error: str | None = None
    hosts_found: int = 0
    hosts_checked: int = 0
    direct: bool = False
    pointing: list[Chain] = field(default_factory=list)


def describe(page: PageReference, domain: str) -> str:
    if page.error:
        return (
            f"The reporter's example page {page.url} could not be read, because {request_problem(page.error)}, "
            "so its hostnames were not checked."
        )
    if page.pointing:
        hosts = ", ".join(chain.host for chain in page.pointing)
        chains = "; ".join(chain.arrow for chain in page.pointing)
        verb = "points" if len(page.pointing) == 1 else "point"
        return f"{hosts} on the reporter's example page {page.url} {verb} to the reported host {domain} through a CNAME ({chains})."
    direct = f" The page references {domain} directly." if page.direct else ""
    return (
        f"The reporter's example page {page.url} references {page.hosts_found} hostnames; {page.hosts_checked} were resolved "
        f"and none points to {domain} through a CNAME.{direct}"
    )


def _within(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def example_pages(request: IssueRequest, domain: str) -> list[str]:
    text = "\n".join([request.body] + [comment.body for comment in request.thread])
    pages: list[str] = []
    for url in extracted_urls(text):
        host = (urlsplit(url).hostname or "").lower()
        skipped = REFERENCE_HOSTS | SCANNER_GUI_HOSTS
        if not has_public_suffix(host) or _within(host, domain) or is_notification_url(url):
            continue
        if any(_within(host, other) for other in skipped):
            continue
        if url not in pages:
            pages.append(url)
    return pages[:MAX_PAGES]


def referenced_hosts(page_url: str, html: str, limit: int = MAX_HOSTS) -> list[str]:
    page_host = (urlsplit(page_url).hostname or "").lower()
    found = dict.fromkeys(
        host for match in HOST_RE.finditer(html[:SCANNED_CHARS]) if is_valid_domain(host := match.group(1).lower())
    )
    site = registrable(page_host)
    first_party = [host for host in found if host != page_host and registrable(host) == site]
    others = [host for host in found if host != page_host and registrable(host) != site]
    return ([page_host] if is_valid_domain(page_host) else []) + (first_party + others)[: max(0, limit - 1)]


def _check_page(url: str, domain: str, client: httpx.Client, budget: RequestBudget, dns: httpx.Client, dns_budget: RequestBudget) -> PageReference:
    reference = PageReference(url)
    response = bounded_get(client, url, max_body=MAX_BODY, max_redirects=5, budget=budget)
    reference.status = response.status
    if response.error or response.status is None or not 200 <= response.status < 300:
        reference.error = response.error or f"HTTP {response.status}"
        return reference
    if response.headers.get("content-type", "").split(";", 1)[0].strip().lower() not in HTML_TYPES:
        reference.error = "not an HTML page"
        return reference
    final_url = response.chain[-1] if response.chain else url
    hosts = referenced_hosts(final_url, response.text)
    reference.hosts_found = len(hosts)
    reference.direct = domain in hosts
    for host in hosts:
        if host == domain:
            continue
        chain = dns_chain.resolve_chain(host, dns, dns_budget)
        if chain.error is None:
            reference.hosts_checked += 1
        if domain in chain.hops:
            reference.pointing.append(chain)
    return reference


def check_pages(request: IssueRequest, domain: str) -> list[PageReference]:
    pages = example_pages(request, domain)
    if not pages:
        return []
    budget = RequestBudget(remaining=MAX_PAGES * 6, deadline=time.monotonic() + PAGE_SECONDS)
    with httpx.Client(headers=PROFILES["desktop"], timeout=10, follow_redirects=False, trust_env=False) as client, dns_chain.dns_client() as dns:
        references = []
        for url in pages:
            dns_budget = RequestBudget(remaining=MAX_HOSTS * len(dns_chain.RESOLVERS), deadline=time.monotonic() + DNS_SECONDS)
            references.append(_check_page(url, domain, client, budget, dns, dns_budget))
        return references

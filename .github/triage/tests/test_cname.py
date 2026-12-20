import json
import time
from collections.abc import Callable
from datetime import date
from pathlib import Path

import httpx
import pytest

from triage import __main__ as cli
from triage import ai_review, discord, dns_chain, live, observations, page_hosts, render, signals, verdict
from triage.dns_chain import Chain, parse_answer, resolve_chain
from triage.evidence import Evidence
from triage.github_api import ThreadComment
from triage.issue_form import IssueRequest
from triage.listing import LEAVING, LISTED, listing_status
from triage.listparse import Entry
from triage.live import RequestBudget
from triage.page_hosts import PageReference, check_pages, describe, example_pages, referenced_hosts
from triage.published import Published, PublishedList
from triage.sources import Source, SourceResult

HTTPX_CLIENT = httpx.Client
PAGE_HOST = "card-images.edhrec.com"
TARGET = "card-images.edhrec-cloudflare.com"
EXAMPLE_PAGE = "https://edhrec.com/guides/federation-fleet-star-trek-precon-guide"
ISSUE_239_BODY = (
    "### Blocked Domain\n\ncard-images.edhrec-cloudflare.com\n\n### Service/Application Affected\n\nedhrec.com\n\n"
    "### What broke?\n\nAs far as I can tell, this is just an image CDN for EDHRec.com.  Example page:  "
    f"`{EXAMPLE_PAGE}`\n\n### Which blocklist are you using?\n\ncomprehensive.txt\n\n### Evidence (optional)\n\n"
    "- [https://lists.zachlagden.uk/lists/comprehensive.txt](https://pihole.lan/admin/groups-lists?listid=21)\n"
)
EDHREC_ANSWER = {
    "Status": 0,
    "Question": [{"name": "card-images.edhrec.com.", "type": 1}],
    "Answer": [
        {"name": "card-images.edhrec.com.", "type": 5, "TTL": 93, "data": "card-images.edhrec-cloudflare.com."},
        {"name": "card-images.edhrec-cloudflare.com.", "type": 1, "TTL": 300, "data": "104.26.1.47"},
        {"name": "card-images.edhrec-cloudflare.com.", "type": 1, "TTL": 300, "data": "104.26.0.47"},
    ],
}
EDHREC_HTML = (
    "<html><head><title>Federation Fleet Precon Guide</title>"
    '<link rel="preconnect" href="https://scripts.mediavine.com"><script src="//cdn.jsdelivr.net/npm/example.js"></script></head>'
    '<body><a href="https://edhrec.com/commanders">Commanders</a><img src="https://cloudflare.edhrec.com/logo.png">'
    '<img src="https://card-images.edhrec.com/cards/7/7/example.jpg"><a href="https://www.patreon.com/edhrec">Patreon</a>'
    "</body></html>"
)


def answer(name: str, *records: tuple[str, int, str], status: int = 0) -> dict[str, object]:
    return {"Status": status, "Answer": [{"name": owner, "type": kind, "data": data} for owner, kind, data in records]}


def zone(records: dict[str, dict[str, object]]) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host in {"dns.google", "cloudflare-dns.com"}
        name = request.url.params["name"]
        return httpx.Response(200, headers={"content-type": "application/dns-json"}, json=records.get(name, {"Status": 3}))

    return handler


def fresh(response: httpx.Response) -> httpx.Response:
    if not response.is_stream_consumed:
        return response
    return httpx.Response(response.status_code, headers=response.headers, stream=httpx.ByteStream(response.content))


def budget() -> RequestBudget:
    return RequestBudget(remaining=20, deadline=time.monotonic() + 30)


def lookup(host: str, handler: Callable[[httpx.Request], httpx.Response], limit: RequestBudget | None = None) -> Chain:
    with httpx.Client(transport=httpx.MockTransport(lambda request: fresh(handler(request)))) as client:
        return resolve_chain(host, client, limit or budget())


@pytest.fixture
def public_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "is_public_host", lambda host: host in {"dns.google", "cloudflare-dns.com", "edhrec.com", "www.edhrec.com"})


def test_real_edhrec_answer_gives_the_cname_target_and_its_addresses() -> None:
    chain = parse_answer(PAGE_HOST, EDHREC_ANSWER)
    assert chain == Chain(PAGE_HOST, (TARGET,), ("104.26.0.47", "104.26.1.47"))
    assert chain.names == (PAGE_HOST, TARGET) and chain.arrow == f"{PAGE_HOST} → {TARGET}"


def test_chain_follows_hops_in_order_and_stops_at_the_hop_limit() -> None:
    records = [(f"hop{index}.example.com", 5, f"hop{index + 1}.example.com.") for index in range(12)]
    chain = parse_answer("hop0.example.com", answer("hop0.example.com", *records))
    assert chain.hops == tuple(f"hop{index}.example.com" for index in range(1, dns_chain.MAX_HOPS + 1))
    unordered = answer("a.example.com", ("b.example.com.", 5, "c.example.com."), ("a.example.com.", 5, "b.example.com."), ("c.example.com.", 1, "93.184.216.34"))
    assert parse_answer("a.example.com", unordered) == Chain("a.example.com", ("b.example.com", "c.example.com"), ("93.184.216.34",))


@pytest.mark.parametrize("address", ["10.0.0.5", "127.0.0.1", "192.168.1.10", "169.254.169.254", "not-an-address"])
def test_chain_to_a_non_public_address_is_rejected_whole(address: str) -> None:
    chain = parse_answer("alias.example.com", answer("alias.example.com", ("alias.example.com.", 5, "inner.example.com."), ("inner.example.com.", 1, address)))
    assert chain.hops == () and chain.error == "resolves to a non-public address"


def test_loops_invalid_targets_and_dns_errors_fail_closed() -> None:
    loop = answer("a.example.com", ("a.example.com.", 5, "b.example.com."), ("b.example.com.", 5, "a.example.com."))
    assert parse_answer("a.example.com", loop).error == "CNAME loop"
    invalid = answer("a.example.com", ("a.example.com.", 5, "localhost."), ("a.example.com.", 5, "bad_name!.example."))
    assert parse_answer("a.example.com", invalid) == Chain("a.example.com")
    assert parse_answer("a.example.com", {"Status": 2}).error == "DNS status 2"
    assert parse_answer("a.example.com", ["not", "an", "object"]).error == "DNS status None"
    assert parse_answer("missing.example.com", {"Status": 3}) == Chain("missing.example.com")


def test_lookup_is_bounded_and_falls_back_to_the_second_resolver(public_hosts: None) -> None:
    seen: list[str] = []

    def flaky(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        if request.url.host == "dns.google":
            return httpx.Response(502)
        return httpx.Response(200, json=EDHREC_ANSWER)

    assert lookup(PAGE_HOST, flaky).hops == (TARGET,) and seen == ["dns.google", "cloudflare-dns.com"]
    assert lookup(PAGE_HOST, lambda request: httpx.Response(200, text="<html>not json")).error == "unreadable DNS answer"
    assert lookup(PAGE_HOST, lambda request: httpx.Response(200, content=b"x" * (dns_chain.MAX_ANSWER_BYTES + 1))).error == "response exceeds byte limit"
    assert lookup(PAGE_HOST, lambda request: httpx.Response(302, headers={"location": "https://dns.google/elsewhere"})).error == "too many redirects"
    spent = RequestBudget(remaining=0, deadline=time.monotonic() + 30)
    assert lookup(PAGE_HOST, zone({}), spent).error == "request budget exhausted"
    assert lookup("not a host", zone({})).error == "not a valid hostname"


def repo(tmp_path: Path) -> Path:
    (tmp_path / "custom").mkdir()
    (tmp_path / "whitelist.txt").write_text("")
    (tmp_path / "blocklists.conf").write_text("https://feeds.example/1hosts.txt|badmojr_1hosts_lite|comprehensive\n")
    return tmp_path


def reported_through_cname(monkeypatch: pytest.MonkeyPatch, root: Path, kind: str = "allow") -> Evidence:
    source = Source("https://feeds.example/1hosts.txt", "badmojr_1hosts_lite", "comprehensive", False)
    targets: list[set[str]] = []

    def scan(sources: list[Source], wanted: set[str]) -> list[SourceResult]:
        targets.append(wanted)
        return [SourceResult(source, [Entry(TARGET, False)])]

    monkeypatch.setattr(cli, "scan_sources", scan)
    monkeypatch.setattr(cli.dns_chain, "resolve_host", lambda host: parse_answer(host, EDHREC_ANSWER))
    monkeypatch.setattr(cli.published, "search_published", lambda domains: Published([
        PublishedList("all_domains.txt", {TARGET} & domains, "2026-12-13"), PublishedList("nsfw.txt", set(), "2026-12-13"),
    ]))
    request = IssueRequest(239, kind, "[False Positive] card-images.edhrec.com", "Alex", "", PAGE_HOST, PAGE_HOST)
    item = Evidence(request, PAGE_HOST, "edhrec.com")
    cli.gather_repo_and_sources(item, root)
    assert targets == [{PAGE_HOST, "edhrec.com", TARGET, "edhrec-cloudflare.com"}]
    return item


def test_host_blocked_only_through_its_cname_target_is_reported_as_such(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    item = reported_through_cname(monkeypatch, repo(tmp_path))
    assert item.blocking_sources == [] and [hop.domain for hop in item.cname_blocked] == [TARGET]
    status = listing_status(item)
    assert status is not None and status.state == LISTED and not status.handled
    assert status.summary == (
        f"Blocked through a CNAME: {PAGE_HOST} points to {TARGET}, and badmojr_1hosts_lite list {TARGET}, which is in "
        "all_domains.txt in the lists published on 2026-12-13. Pi-hole blocks a host when any name in its CNAME chain is "
        f"blocked, so an allow entry for {PAGE_HOST} itself changes nothing."
    )
    found = signals.collect(item, date(2026, 12, 19))
    assert verdict.build(item, found).next_step == f"If it should be allowed, allow the CNAME target {TARGET}."
    report = render.comment_markdown(item, found, None, None, [])
    assert f"- **Suggested next step:** If it should be allowed, allow the CNAME target {TARGET}." in report
    assert report.count(status.summary) == 1
    assert f"- CNAME chain: `{PAGE_HOST}` → `{TARGET}`. Pi-hole blocks a host when any name in its chain is blocked" in report
    assert f"- Next build, from today's feeds and custom lists: CNAME target `{TARGET}` would be in `all_domains.txt`, `comprehensive.txt`" in report
    assert f"- Published lists (built 2026-12-13): `{TARGET}` is in `all_domains.txt`" in report
    assert f"| badmojr_1hosts_lite | comprehensive | `{TARGET}` | blocks CNAME target `{TARGET}`, so Pi-hole blocks it |" in report
    facts = {o.id: o.fact for o in observations.collect(item, date(2026, 12, 19)) if o.id.startswith("cname.")}
    assert facts == {
        "cname.chain": f"CNAME chain: {PAGE_HOST} → {TARGET}. Pi-hole blocks a host when any name in its CNAME chain is blocked.",
        "cname.hop.0": f"CNAME target {TARGET} is listed by badmojr_1hosts_lite; the next build would put it in all_domains.txt, comprehensive.txt.",
    }
    embed = discord.triage_embed(item, None, "https://example.com/issues/239", date(2026, 12, 19))
    assert embed["fields"][0]["value"] == f"through CNAME target {TARGET}: badmojr_1hosts_lite"
    assert "cname observations" in ai_review.SYSTEM_PROMPT


def test_whitelisted_cname_target_still_published_is_leaving(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = repo(tmp_path)
    (root / "whitelist.txt").write_text("edhrec-cloudflare.com\n")
    item = reported_through_cname(monkeypatch, root)
    status = listing_status(item)
    assert status is not None and status.state == LEAVING and status.handled
    assert status.summary == (
        f"Fixed but not published yet: {PAGE_HOST} points through a CNAME to {TARGET}, which is already allowed by "
        "whitelist.txt but is still in all_domains.txt in the lists published on 2026-12-13. It leaves at the next weekly build."
    )
    hop = next(o for o in observations.collect(item) if o.id == "cname.hop.0")
    assert hop.fact == f"CNAME target {TARGET} is allowed by whitelist.txt, so the build keeps it out of every list."


def test_block_request_for_a_host_blocked_through_a_cname_says_so_without_a_close_step(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    status = listing_status(reported_through_cname(monkeypatch, repo(tmp_path), "block"))
    assert status is not None and status.state == LISTED and not status.handled and not status.next_step
    assert status.summary.startswith(f"Already blocked through a CNAME: {PAGE_HOST} points to {TARGET}, and badmojr_1hosts_lite list {TARGET}")


def test_failed_cname_lookup_is_reported_as_not_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    item = reported_through_cname(monkeypatch, repo(tmp_path))
    item.cname, item.cname_coverage = Chain(PAGE_HOST, error="request budget exhausted"), []
    assert (
        "- CNAME chain: not checked, because the bot had reached its limit of requests or time for this check"
    ) in render.comment_markdown(item, [], None, None, [])
    fact = next(o.fact for o in observations.collect(item) if o.id == "cname.chain")
    assert fact == "CNAME chain not checked: request budget exhausted."


def issue_239(extra: str = "") -> IssueRequest:
    return IssueRequest(239, "allow", "[False Positive]  card-images.edhrec-cloudflare.com", "Alex", ISSUE_239_BODY + extra, TARGET, TARGET)


def test_example_pages_are_other_sites_only() -> None:
    request = issue_239(
        f"\nhttps://{TARGET}/cards/example.jpg https://www.virustotal.com/gui/domain/{TARGET} "
        "https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/blob/main/blocklists.conf "
        "https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/all_domains.txt "
        "https://github.com/notifications/unsubscribe-auth/EXAMPLE"
    )
    request.thread = [ThreadComment(5, "Sam", "someone else", "Same on https://www.edhrec.com/top and https://archidekt.com/decks")]
    assert example_pages(request, TARGET) == [EXAMPLE_PAGE, "https://www.edhrec.com/top"]


def test_referenced_hosts_put_the_page_and_its_own_subdomains_first_and_are_capped() -> None:
    hosts = referenced_hosts(EXAMPLE_PAGE, EDHREC_HTML)
    assert hosts == ["edhrec.com", "cloudflare.edhrec.com", PAGE_HOST, "scripts.mediavine.com", "cdn.jsdelivr.net", "www.patreon.com"]
    many = "".join(f'<img src="https://host{index}.example.net/a.png">' for index in range(90)) + EDHREC_HTML
    capped = referenced_hosts(EXAMPLE_PAGE, many)
    assert len(capped) == page_hosts.MAX_HOSTS and capped[:3] == ["edhrec.com", "cloudflare.edhrec.com", PAGE_HOST]


def fake_page_network(monkeypatch: pytest.MonkeyPatch, page: Callable[[httpx.Request], httpx.Response], records: dict[str, dict[str, object]]) -> list[str]:
    calls: list[str] = []
    dns = zone(records)

    def dispatch(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return fresh(dns(request) if request.url.host in {"dns.google", "cloudflare-dns.com"} else page(request))

    monkeypatch.setattr(page_hosts.httpx, "Client", lambda **kwargs: HTTPX_CLIENT(transport=httpx.MockTransport(dispatch)))
    return calls


def test_example_page_host_with_a_cname_to_the_reported_host_is_found(monkeypatch: pytest.MonkeyPatch, public_hosts: None) -> None:
    records = {PAGE_HOST: EDHREC_ANSWER, "cloudflare.edhrec.com": answer("cloudflare.edhrec.com", ("cloudflare.edhrec.com.", 1, "104.26.0.47"))}
    calls = fake_page_network(monkeypatch, lambda request: httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text=EDHREC_HTML), records)
    pages = check_pages(issue_239(), TARGET)
    assert calls[0] == EXAMPLE_PAGE and len(calls) == 7
    assert len(pages) == 1 and pages[0].hosts_found == 6 and pages[0].hosts_checked == 6 and not pages[0].direct
    assert [chain.host for chain in pages[0].pointing] == [PAGE_HOST]
    sentence = (
        f"{PAGE_HOST} on the reporter's example page {EXAMPLE_PAGE} points to the reported host {TARGET} "
        f"through a CNAME ({PAGE_HOST} → {TARGET})."
    )
    assert describe(pages[0], TARGET) == sentence
    item = Evidence(issue_239(), TARGET, "edhrec-cloudflare.com", page_references=pages)
    assert [signal.text for signal in signals.collect(item, date(2026, 12, 19))] == [f"{sentence} Blocking {TARGET} breaks that content on the page"]
    page_observation = next(o for o in observations.collect(item, date(2026, 12, 19)) if o.id == "page.0")
    assert page_observation.kind == "bot_measurement" and page_observation.fact == sentence and page_observation.supports == ()
    assert f"- {sentence}" in render.comment_markdown(item, [], None, None, [])


def test_gather_live_checks_example_pages_for_false_positive_reports_only(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def pages(request: IssueRequest, domain: str) -> list[PageReference]:
        asked.append(domain)
        return [PageReference(EXAMPLE_PAGE, 200, hosts_found=3, hosts_checked=3)]

    monkeypatch.setattr(cli.live, "resolve", lambda host: [])
    monkeypatch.setattr(cli.live, "fetch_all", lambda domain: [])
    monkeypatch.setattr(cli.page_hosts, "check_pages", pages)
    allow = Evidence(issue_239(), TARGET, "edhrec-cloudflare.com")
    cli.gather_live(allow, take_screenshot=False)
    block_request = issue_239()
    block_request.kind = "block"
    block = Evidence(block_request, TARGET, "edhrec-cloudflare.com")
    cli.gather_live(block, take_screenshot=False)
    assert asked == [TARGET] and len(allow.page_references) == 1 and block.page_references == []


@pytest.mark.parametrize("response,error,reason", [
    (httpx.Response(503), "HTTP 503", "it answered HTTP 503"),
    (httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"%PDF"), "not an HTML page", "the address is not a web page"),
    (httpx.Response(302, headers={"location": "http://127.0.0.1/admin"}), "unsafe or non-public destination",
     "the host name gave no public address"),
])
def test_unreadable_example_page_resolves_nothing(
    monkeypatch: pytest.MonkeyPatch, public_hosts: None, response: httpx.Response, error: str, reason: str,
) -> None:
    calls = fake_page_network(monkeypatch, lambda request: response, {})
    pages = check_pages(issue_239(), TARGET)
    assert calls == [EXAMPLE_PAGE] and pages[0].error == error and pages[0].pointing == []
    assert describe(pages[0], TARGET) == (
        f"The reporter's example page {EXAMPLE_PAGE} could not be read, because {reason}, "
        "so its hostnames were not checked."
    )


def test_page_without_a_pointing_host_says_so_and_notes_direct_references(monkeypatch: pytest.MonkeyPatch, public_hosts: None) -> None:
    html = f'<img src="https://{TARGET}/cards/example.jpg"><img src="https://cloudflare.edhrec.com/logo.png">'
    fake_page_network(monkeypatch, lambda request: httpx.Response(200, headers={"content-type": "text/html"}, text=html), {})
    page = check_pages(issue_239(), TARGET)[0]
    assert page.direct and page.pointing == [] and page.hosts_found == 3 and page.hosts_checked == 2
    assert describe(page, TARGET) == (
        f"The reporter's example page {EXAMPLE_PAGE} references 3 hostnames; 2 were resolved and none points to {TARGET} "
        f"through a CNAME. The page references {TARGET} directly."
    )
    assert check_pages(IssueRequest(1, "allow", "t", "Alex", "No links here", TARGET, TARGET), TARGET) == []

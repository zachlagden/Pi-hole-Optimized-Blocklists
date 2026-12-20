from collections.abc import Callable, Iterator
from datetime import date
from pathlib import Path

import httpx
import pytest

from triage import __main__ as cli
from triage import ai_review, observations, published, render, signals, verdict
from triage.coverage import build_coverage
from triage.dns_chain import Chain
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.listing import ALLOWED, CLEAR, LEAVING, LISTED, UNKNOWN, listing_status
from triage.listparse import Entry
from triage.published import Published, PublishedList, search_published
from triage.repo_state import RepoMatch
from triage.sources import Source, SourceResult

HEADER = b"# Pi-hole Master Blocklist\n# Last updated: 2026-12-13 11:57:36\n# Total domains: 4\n"
GOOGLEBOT = "crawl-66-249-79-33.googlebot.com"


def client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def chunks(body: bytes, size: int) -> Iterator[bytes]:
    for start in range(0, len(body), size):
        yield body[start:start + size]


def lists(all_domains: bytes, nsfw: bytes = HEADER, size: int = 7) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "media.githubusercontent.com"
        body = all_domains if request.url.path.endswith("/all_domains.txt") else nsfw
        return httpx.Response(200, content=chunks(body, size))

    return handler


def feed(name: str, category: str, *domains: str, error: str | None = None) -> SourceResult:
    source = Source(f"https://feeds.example/{name}.txt", name, category, False)
    return SourceResult(source, [Entry(domain, False) for domain in domains], error)


def evidence(
    domain: str, kind: str = "allow", sources: list[SourceResult] | None = None,
    found: dict[str, set[str]] | None = None, whitelist: list[RepoMatch] | None = None,
    errors: dict[str, str] | None = None, category: str | None = None,
) -> Evidence:
    request = IssueRequest(234, kind, "[False Positive]", "Alex", "", domain, domain, category=category)
    item = Evidence(request, domain, domain)
    item.sources = [feed("spam404", "malicious"), feed("hagezi_tif_full", "malicious")] if sources is None else sources
    item.whitelist = whitelist or []
    item.coverage = build_coverage(domain, item.sources, [], item.whitelist)
    item.published = Published([
        PublishedList(name, (found or {}).get(name, set()), "2026-12-13", (errors or {}).get(name))
        for name in published.PUBLISHED_LISTS
    ])
    return item


@pytest.mark.parametrize("size", [1, 7, 64, 100_000])
def test_published_search_finds_exact_lines_across_chunk_boundaries(size: int) -> None:
    body = HEADER + b"0.0.0.0 notfcheats.com\n0.0.0.0 fcheats.com\r\n0.0.0.0 fcheats.com.example\n0.0.0.0 edhrec-cloudflare.com"
    found = search_published({"fcheats.com", "edhrec-cloudflare.com", "arcaleus.com", "cheats.com"}, client(lists(body, size=size)))
    assert found.lists_with("fcheats.com") == ["all_domains.txt"]
    assert found.lists_with("edhrec-cloudflare.com") == ["all_domains.txt"]
    assert found.contains("arcaleus.com") is False and found.contains("cheats.com") is False
    assert found.built == "2026-12-13" and not found.failed


def test_published_search_reads_nsfw_separately() -> None:
    found = search_published({"arcaleus.com"}, client(lists(HEADER, HEADER + b"0.0.0.0 arcaleus.com\n")))
    assert found.lists_with("arcaleus.com") == ["nsfw.txt"] and found.contains("arcaleus.com") is True


def test_failed_published_download_is_unknown_never_absent() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/nsfw.txt"):
            raise httpx.ReadTimeout("fictional stall")
        return httpx.Response(503)

    found = search_published({"arcaleus.com"}, client(handler))
    assert found.contains("arcaleus.com") is None
    assert [item.error for item in found.failed] == ["HTTP 503", "ReadTimeout"]


def test_published_search_is_byte_and_time_bounded() -> None:
    body = HEADER + b"0.0.0.0 filler.example\n" * 2000 + b"0.0.0.0 arcaleus.com\n"
    limited = search_published({"arcaleus.com"}, client(lists(body, body, size=512)), max_bytes=4096)
    assert limited.contains("arcaleus.com") is None
    assert {item.error for item in limited.lists} == {"download exceeds byte limit"}
    expired = search_published({"arcaleus.com"}, client(lists(body, body, size=512)), seconds=0)
    assert expired.contains("arcaleus.com") is None
    assert {item.error for item in expired.lists} == {"download exceeds time limit"}


def test_arcaleus_dropped_from_feeds_and_lists_is_clear_with_a_close_step() -> None:
    item = evidence("arcaleus.com")
    status = listing_status(item)
    assert status is not None and status.state == CLEAR and status.handled
    assert status.summary == (
        "Not blocked by this project now: no feed or custom list has arcaleus.com now, and it is not in the lists "
        "published on 2026-12-13. A Pi-hole that still blocks it holds an older copy of the list."
    )
    found = signals.collect(item, date(2026, 12, 19))
    assert not any(status.summary in signal.text for signal in found)
    assert verdict.build(item, found).next_step == "Reply that updating gravity (pihole -g) clears it, and close."
    status_observation = next(o for o in observations.collect(item, date(2026, 12, 19)) if o.id == "listing.status")
    assert status_observation.kind == "bot_measurement" and status_observation.supports == ("already_handled",)
    report = render.comment_markdown(item, found, None, None, [])
    assert "- **Listing status:** Not blocked by this project now: no feed or custom list has arcaleus.com now" in report
    assert "- **Suggested next step:** Reply that updating gravity (pihole -g) clears it, and close." in report
    assert report.count(status.summary) == 1
    assert "- Published lists (built 2026-12-13): `arcaleus.com` is not in `all_domains.txt`, `nsfw.txt`" in report
    assert "would be in no list" in report and "would be in: none" not in report


def test_googlebot_host_delisted_upstream_but_still_published_leaves_at_next_build() -> None:
    item = evidence(GOOGLEBOT, found={"all_domains.txt": {GOOGLEBOT}})
    status = listing_status(item)
    assert status is not None and status.state == LEAVING and status.handled
    assert status.summary == (
        f"Fixed but not published yet: no feed or custom list has {GOOGLEBOT} now, but it is still in all_domains.txt "
        "in the lists published on 2026-12-13. It leaves at the next weekly build."
    )
    assert verdict.build(item, signals.collect(item, date(2026, 12, 19))).next_step == (
        "Reply that the entry leaves at the next weekly build, and close unless the host should "
        "also be allowed to keep a feed from adding it again."
    )
    facts = [o.fact for o in observations.collect(item, date(2026, 12, 19)) if o.id.startswith("published.")]
    assert facts == [
        f"Published all_domains.txt (built 2026-12-13) contains {GOOGLEBOT}.",
        f"Published nsfw.txt (built 2026-12-13) does not contain {GOOGLEBOT}.",
    ]


def test_still_listed_false_positive_names_the_feeds_and_has_no_close_step() -> None:
    item = evidence("fcheats.com", sources=[feed("spam404", "malicious", "fcheats.com")], found={"all_domains.txt": {"fcheats.com"}})
    status = listing_status(item)
    assert status is not None and status.state == LISTED and not status.handled and status.feeds == ("spam404",)
    assert status.summary == "Still listed: spam404 list fcheats.com, and it is in all_domains.txt in the lists published on 2026-12-13."
    found = signals.collect(item, date(2026, 12, 19))
    assert verdict.build(item, found).next_step == ""
    assert "Suggested next step" not in render.comment_markdown(item, found, None, None, [])
    status_observation = next(o for o in observations.collect(item) if o.id == "listing.status")
    assert status_observation.supports == ()


def test_whitelisted_host_still_in_the_published_lists_is_leaving() -> None:
    allowed = [RepoMatch("whitelist.txt", 1033, "fcheats.com", "exact")]
    item = evidence("fcheats.com", sources=[feed("spam404", "malicious", "fcheats.com")],
                    found={"all_domains.txt": {"fcheats.com"}}, whitelist=allowed)
    status = listing_status(item)
    assert status is not None and status.state == LEAVING
    assert status.summary.startswith("Fixed but not published yet: fcheats.com is already allowed by whitelist.txt, but it is still in all_domains.txt")
    assert status.next_step == "reply that the entry leaves at the next weekly build, and close"


@pytest.mark.parametrize("errors,sources,expected", [
    ({"all_domains.txt": "ReadTimeout"}, None,
     "but whether the last build has it is unknown. The published list all_domains.txt could not be downloaded, "
     "because the server did not answer in time."),
    ({}, [feed("spam404", "malicious", error="HTTP 500")], "1 feed could not be checked (spam404)"),
    ({}, [feed("spam404", "malicious", error="HTTP 500"), feed("noisy_feed", "malicious", error="HTTP 429")],
     "2 feeds could not be checked (spam404, noisy_feed)"),
    ({}, [], "the upstream feeds could not be checked"),
])
def test_failed_checks_give_unknown_and_no_close_step(errors: dict[str, str], sources: list[SourceResult] | None, expected: str) -> None:
    item = evidence("arcaleus.com", errors=errors, sources=sources)
    status = listing_status(item)
    assert status is not None and status.state == UNKNOWN and not status.handled and not status.next_step
    assert expected in status.summary
    found = signals.collect(item, date(2026, 12, 19))
    assert verdict.build(item, found).next_step == ""
    assert "Suggested next step" not in render.comment_markdown(item, found, None, None, [])
    if errors:
        assert (
            "- Published `all_domains.txt` could not be checked, because the server did not answer in time, "
            "so whether it holds the domain is unknown"
        ) in render.comment_markdown(item, [], None, None, [])


@pytest.mark.parametrize("error,reason", [
    ("ReadTimeout", "the server did not answer in time"),
    ("ConnectError", "the bot could not connect to the server"),
    ("RemoteProtocolError", "the connection broke before the answer arrived"),
    ("HTTP 503", "it answered HTTP 503"),
    ("download exceeds time limit", "the download took longer than the bot allows"),
    ("download exceeds byte limit", "the answer was larger or slower than the bot allows"),
    ("SomeNewError", "the request failed"),
])
def test_a_failed_published_download_is_worded_plainly_and_the_error_name_stays_out_of_the_report(error: str, reason: str) -> None:
    sentence = f"The published list all_domains.txt could not be downloaded, because {reason}."
    listed = [feed("spam404", "malicious", "fcheats.com")]
    summaries = [
        status.summary for status in (
            listing_status(evidence("fcheats.com", kind, sources, errors={"all_domains.txt": error}))
            for kind in ("allow", "block") for sources in (None, listed)
        ) if status is not None
    ]
    assert len(summaries) == 4 and all(f"is unknown. {sentence}" in summary for summary in summaries)
    item = evidence("fcheats.com", errors={"all_domains.txt": error})
    found = verdict.build(item, signals.collect(item, date(2026, 12, 19)))
    report = render.comment_markdown(item, [], None, None, [])
    assert f"- **Listing status:** {found.listing}" in report and found.listing.endswith(sentence)
    assert error.startswith(("HTTP", "download")) or error not in report
    assert "Technical detail" not in report
    assert found.line().endswith(f"{sentence} Technical detail: all_domains.txt failed with {error}.")


def test_two_failed_published_downloads_are_each_named() -> None:
    item = evidence("fcheats.com", errors={"all_domains.txt": "ReadTimeout", "nsfw.txt": "HTTP 503"})
    status = listing_status(item)
    assert status is not None and status.summary.endswith(
        "The published list all_domains.txt could not be downloaded, because the server did not answer in time. "
        "The published list nsfw.txt could not be downloaded, because it answered HTTP 503."
    )
    assert verdict.build(item, []).technical == "all_domains.txt failed with ReadTimeout, nsfw.txt failed with HTTP 503"


def test_a_failed_published_download_is_logged_with_its_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "custom").mkdir()
    (tmp_path / "whitelist.txt").write_text("")
    (tmp_path / "blocklists.conf").write_text("https://feeds.example/spam404.txt|spam404|malicious\n")
    monkeypatch.setattr(cli, "scan_sources", lambda sources, targets: [feed("spam404", "malicious")])
    monkeypatch.setattr(cli.dns_chain, "resolve_host", lambda host: Chain(host))
    monkeypatch.setattr(cli.published, "search_published", lambda domains: Published([
        PublishedList("all_domains.txt", error="ReadTimeout"), PublishedList("nsfw.txt", built="2026-12-13"),
    ]))
    item = Evidence(IssueRequest(234, "allow", "[False Positive]", "Alex", "", "fcheats.com", "fcheats.com"), "fcheats.com", "fcheats.com")
    cli.gather_repo_and_sources(item, tmp_path)
    assert capsys.readouterr().err == "::warning::published list all_domains.txt could not be checked: ReadTimeout\n"
    status = listing_status(item)
    assert status is not None and status.state == UNKNOWN and "ReadTimeout" not in status.summary


def test_block_request_for_a_published_host_reads_as_already_blocked() -> None:
    item = evidence("fcheats.com", "block", [feed("spam404", "malicious", "fcheats.com")], {"all_domains.txt": {"fcheats.com"}})
    status = listing_status(item)
    assert status is not None and status.state == LISTED and status.handled
    assert status.summary == "Already blocked: spam404 list fcheats.com, and it is in all_domains.txt in the lists published on 2026-12-13."
    assert verdict.build(item, signals.collect(item, date(2026, 12, 19))).next_step == "Reply that the lists already block it, and close."
    assert next(o for o in observations.collect(item) if o.id == "listing.status").supports == ("already_handled",)


def test_block_request_covered_by_another_category_is_not_marked_handled() -> None:
    item = evidence("fcheats.com", "block", [feed("badmojr_1hosts_lite", "comprehensive", "fcheats.com")],
                    {"all_domains.txt": {"fcheats.com"}}, category="malicious")
    status = listing_status(item)
    assert status is not None and status.state == LISTED and not status.handled and not status.next_step
    assert status.summary.endswith("It is not in malicious.txt, the requested category, so people who use only that list are not covered.")


def test_block_request_states_without_a_listing() -> None:
    absent = listing_status(evidence("arcaleus.com", "block"))
    assert absent is not None and absent.state == CLEAR and not absent.handled
    assert absent.summary == "Not blocked now: no feed or custom list has arcaleus.com, and it is not in the lists published on 2026-12-13."
    allowed = listing_status(evidence("fcheats.com", "block", whitelist=[RepoMatch("whitelist.txt", 1033, "fcheats.com", "exact")]))
    assert allowed is not None and allowed.state == ALLOWED and "Blocking it needs that entry removed first" in allowed.summary
    pending = listing_status(evidence("fcheats.com", "block", [feed("spam404", "malicious", "fcheats.com")]))
    assert pending is not None and pending.handled and "joins them at the next weekly build" in pending.summary


def test_listing_status_lets_already_handled_keep_high_confidence() -> None:
    item = evidence("arcaleus.com")
    review = ai_review.Review(
        recommendation="already_handled", confidence="high", observations=observations.collect(item, date(2026, 12, 19)),
        reason_observation_ids=["listing.status"], supporting_observation_ids=["listing.status"],
    )
    published_review = ai_review.for_publication(review)
    assert published_review.recommendation == "already_handled" and published_review.confidence == "high"
    assert published_review.reasons == [ai_review.LISTING_REASON]
    assert not published_review.suggested_entry and not published_review.questions
    assert "listing.status" in ai_review.SYSTEM_PROMPT
    assert "not in the list for the requested category" in ai_review.SYSTEM_PROMPT
    block = "\n".join(render._review_block(published_review))
    assert "**Suggests:** no change needed, the lists already do what this issue asks (high confidence)" in block
    assert "Not blocked by this project now" not in block
    assert "What the site is" not in block


def test_a_decline_no_longer_rests_on_the_listing_status() -> None:
    item = evidence("arcaleus.com")
    review = ai_review.Review(
        recommendation="decline", confidence="high", observations=observations.collect(item, date(2026, 12, 19)),
        reason_observation_ids=["listing.status"], supporting_observation_ids=["listing.status"],
    )
    published_review = ai_review.for_publication(review)
    assert published_review.recommendation == "needs_info" and published_review.confidence == "low"


def test_gather_checks_the_published_lists_for_the_host_and_its_apex(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "custom").mkdir()
    (tmp_path / "whitelist.txt").write_text("")
    (tmp_path / "blocklists.conf").write_text("https://feeds.example/spam404.txt|spam404|malicious\n")
    asked: list[set[str]] = []

    def search(domains: set[str]) -> Published:
        asked.append(domains)
        return Published([PublishedList("all_domains.txt", {GOOGLEBOT}, "2026-12-13"), PublishedList("nsfw.txt")])

    monkeypatch.setattr(cli, "scan_sources", lambda sources, targets: [feed("spam404", "malicious")])
    monkeypatch.setattr(cli.dns_chain, "resolve_host", lambda host: Chain(host))
    monkeypatch.setattr(cli.published, "search_published", search)
    request = IssueRequest(235, "allow", "[False Positive]", "Alex", "", GOOGLEBOT, GOOGLEBOT)
    item = Evidence(request, GOOGLEBOT, "googlebot.com")
    cli.gather_repo_and_sources(item, tmp_path)
    assert asked == [{GOOGLEBOT, "googlebot.com"}]
    status = listing_status(item)
    assert status is not None and status.state == LEAVING

    def fail(domains: set[str]) -> Published:
        raise httpx.ConnectError("fictional outage")

    monkeypatch.setattr(cli.published, "search_published", fail)
    failed = Evidence(request, GOOGLEBOT, "googlebot.com")
    cli.gather_repo_and_sources(failed, tmp_path)
    status = listing_status(failed)
    assert failed.published is None and "published lists: ConnectError" in failed.failures[0]
    assert status is not None and status.state == UNKNOWN and status.summary.endswith("is unknown. The published lists were not checked.")


def test_the_model_is_told_whether_the_listing_check_counts_the_request_as_handled() -> None:
    handled = evidence("arcaleus.com")
    task = ai_review._user_content(handled, images={}, today=date(2026, 12, 19))[-1]["text"]
    assert task == (
        "Issue #234 is a false-positive report asking to allow arcaleus.com. The bot's listing check counts this request "
        "as already handled. Review it for the maintainer from the evidence above."
    )
    listed = evidence("fcheats.com", "allow", [feed("spam404", "malicious", "fcheats.com")], {"all_domains.txt": {"fcheats.com"}})
    task = ai_review._user_content(listed, images={}, today=date(2026, 12, 19))[-1]["text"]
    assert "The bot's listing check does not count this request as already handled." in task

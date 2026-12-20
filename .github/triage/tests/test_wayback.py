from collections.abc import Callable
from datetime import date

import httpx
import pytest

from triage import __main__ as cli
from triage import ai_review, live, observations, render, signals, wayback
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.listparse import Entry
from triage.reputation import Registration
from triage.sources import Source, SourceResult
from triage.wayback import ArchiveHistory, describe, history, year_ranges

HTTPX_CLIENT = httpx.Client
TODAY = date(2026, 12, 19)
REGISTERED = date(2025, 5, 21)
FCHEATS_CDX = [
    ["timestamp", "statuscode"], ["20101208051228", "200"], ["20110713115939", "200"], ["20120119070151", "200"],
    ["20130123200336", "200"], ["20140101233410", "200"], ["20150405053021", "200"], ["20160110224711", "200"],
    ["20180330091436", "200"], ["20250710051705", "200"], ["20260522172813", "200"],
]
FCHEATS = ArchiveHistory("fcheats.com", tuple(
    date(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:8])) for stamp, _ in FCHEATS_CDX[1:]
))


def fake_cdx(monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response]) -> list[httpx.URL]:
    calls: list[httpx.URL] = []

    def dispatch(request: httpx.Request) -> httpx.Response:
        calls.append(request.url)
        response = handler(request)
        return httpx.Response(response.status_code, headers=response.headers, stream=httpx.ByteStream(response.content))

    monkeypatch.setattr(wayback.httpx, "Client", lambda **kwargs: HTTPX_CLIENT(transport=httpx.MockTransport(dispatch)))
    monkeypatch.setattr(live, "is_public_host", lambda host: host == "web.archive.org")
    return calls


def feed(name: str, *domains: str) -> SourceResult:
    return SourceResult(Source(f"https://feeds.example/{name}.txt", name, "malicious", False), [Entry(domain, False) for domain in domains])


def evidence(sources: list[SourceResult] | None = None, registered: date | None = REGISTERED, archive: ArchiveHistory | None = FCHEATS) -> Evidence:
    request = IssueRequest(238, "allow", "[False Positive] fcheats.com", "Alex", "", "fcheats.com", "fcheats.com")
    item = Evidence(request, "fcheats.com", "fcheats.com")
    item.sources = [feed("spam404", "fcheats.com"), feed("hagezi_tif_full")] if sources is None else sources
    item.registration = Registration("fcheats.com", registered)
    item.archive = archive
    return item


def test_real_fcheats_index_gives_years_and_the_gap_before_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_cdx(monkeypatch, lambda request: httpx.Response(200, json=FCHEATS_CDX))
    found = history("fcheats.com")
    assert found == FCHEATS and found.error is None
    assert calls[0].host == "web.archive.org" and calls[0].path == "/cdx/search/cdx"
    assert dict(calls[0].params) == {
        "url": "fcheats.com", "output": "json", "fl": "timestamp,statuscode", "collapse": "timestamp:4",
        "filter": "statuscode:200", "limit": "40",
    }
    assert found.years == (2010, 2011, 2012, 2013, 2014, 2015, 2016, 2018, 2025, 2026)
    assert year_ranges(found.years) == "2010 to 2016, 2018, 2025 to 2026"
    assert found.gap_before(REGISTERED) == (2019, 2024)
    assert describe(found, REGISTERED) == (
        "The Wayback Machine has archived copies of fcheats.com that loaded, the first in 2010 and the last in 2026 "
        "(years with a copy: 2010 to 2016, 2018, 2025 to 2026). It has none from 2019 to 2024, the years before the "
        "current registration began on 2025-05-21."
    )


def test_gap_needs_three_empty_years_and_an_earlier_copy() -> None:
    assert FCHEATS.gap_before(date(2018, 6, 1)) is None
    assert FCHEATS.gap_before(date(2021, 1, 1)) is None
    assert FCHEATS.gap_before(date(2022, 1, 1)) == (2019, 2021)
    assert FCHEATS.gap_before(date(2009, 1, 1)) is None
    assert FCHEATS.gap_before(None) is None
    assert ArchiveHistory("example.com").gap_before(REGISTERED) is None
    assert "It has none" not in describe(FCHEATS, date(2010, 1, 1))


def test_single_feed_listing_of_a_re_registered_domain_gets_a_pointer_signal() -> None:
    found = signals.collect(evidence(), TODAY)
    pointer = [signal for signal in found if "re-registered" in signal.text]
    assert len(pointer) == 1 and pointer[0].lean == signals.TOWARD_ALLOW
    assert pointer[0].text == (
        "fcheats.com was re-registered on 2025-05-21 after a gap in archived copies from 2019 to 2024 "
        "(earlier copies: 2010 to 2016, 2018), so the single-feed listing by spam404 may be about an earlier site. "
        "This is a pointer, not proof"
    )


@pytest.mark.parametrize("item", [
    evidence(sources=[feed("spam404", "fcheats.com"), feed("hagezi_tif_full", "fcheats.com")]),
    evidence(sources=[feed("spam404")]),
    evidence(registered=date(2019, 1, 1)),
    evidence(registered=date(2016, 6, 1)),
    evidence(registered=None),
    evidence(archive=ArchiveHistory("fcheats.com", error="ReadTimeout")),
    evidence(archive=None),
])
def test_no_pointer_without_one_feed_a_recent_registration_and_a_gap(item: Evidence) -> None:
    assert not any("re-registered" in signal.text for signal in signals.collect(item, TODAY))


def copies(*years: int) -> ArchiveHistory:
    return ArchiveHistory("shop.example", tuple(date(year, 6, 1) for year in years))


@pytest.mark.parametrize("archive,registered,expected", [
    (copies(2026), None, "The Wayback Machine has archived copies of shop.example that loaded, all from 2026."),
    (copies(2026, 2026), date(2026, 3, 20), "The Wayback Machine has archived copies of shop.example that loaded, all from 2026."),
    (copies(2024, 2025, 2026), None, "The Wayback Machine has archived copies of shop.example that loaded for every year from 2024 to 2026."),
    (copies(2016, 2017, 2021), None,
     "The Wayback Machine has archived copies of shop.example that loaded, the first in 2016 and the last in 2021 (years with a copy: 2016 to 2017, 2021)."),
    (copies(2012), date(2025, 5, 21),
     "The Wayback Machine has archived copies of shop.example that loaded, all from 2012. "
     "It has none from 2013 to 2024, the years before the current registration began on 2025-05-21."),
    (copies(), None, "The Wayback Machine has no archived copy of shop.example that loaded."),
])
def test_archive_sentence_never_names_one_year_as_first_and_last(archive: ArchiveHistory, registered: date | None, expected: str) -> None:
    sentence = describe(archive, registered)
    assert sentence == expected
    assert "the first in 2026 and the last in 2026" not in sentence


def test_history_is_an_observation_and_a_reputation_line() -> None:
    item = evidence()
    observation = next(o for o in observations.collect(item, TODAY) if o.id == "history.wayback")
    assert observation.kind == "bot_measurement" and observation.source == "Wayback Machine capture index"
    assert observation.fact == describe(FCHEATS, REGISTERED) and observation.supports == ()
    report = render.comment_markdown(item, signals.collect(item, TODAY), None, None, [])
    assert "- The Wayback Machine has archived copies of fcheats.com that loaded, the first in 2010 and the last in 2026" in report
    assert "It has none from 2019 to 2024, the years before the current registration began on 2025-05-21" in report
    assert "- Points to allow: fcheats.com was re-registered on 2025-05-21" in report
    assert "history.wayback" in ai_review.SYSTEM_PROMPT


@pytest.mark.parametrize("response,error,reason", [
    (httpx.Response(503), "HTTP 503", "it answered HTTP 503"),
    (httpx.Response(200, text="<html>busy</html>"), "unreadable answer", "the answer could not be read"),
    (httpx.Response(200, json={"error": "busy"}), "unreadable answer", "the answer could not be read"),
    (httpx.Response(200, content=b"[" + b" " * wayback.MAX_CDX_BYTES + b"]"), "response exceeds byte limit",
     "the answer was larger or slower than the bot allows"),
])
def test_failed_index_lookup_means_not_checked(
    monkeypatch: pytest.MonkeyPatch, response: httpx.Response, error: str, reason: str,
) -> None:
    fake_cdx(monkeypatch, lambda request: response)
    found = history("fcheats.com")
    assert found.error == error and found.captures == ()
    item = evidence(archive=found)
    sentence = f"The Wayback Machine could not be checked for fcheats.com, because {reason}. Its archive history is unknown."
    assert f"- {sentence.rstrip('.')}" in render.comment_markdown(item, [], None, None, [])
    assert next(o for o in observations.collect(item, TODAY) if o.id == "history.wayback").fact == sentence


def test_slow_index_is_cut_off_by_the_time_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    def stall(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("fictional slow index")

    fake_cdx(monkeypatch, stall)
    assert history("fcheats.com").error == "ReadTimeout"
    calls = fake_cdx(monkeypatch, lambda request: httpx.Response(200, json=FCHEATS_CDX))
    assert history("fcheats.com", seconds=0).error == "request budget exhausted" and calls == []


def test_empty_index_and_malformed_rows_are_handled(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_cdx(monkeypatch, lambda request: httpx.Response(200, content=b""))
    empty = history("arcaleus.com")
    assert empty == ArchiveHistory("arcaleus.com")
    assert describe(empty, None) == "The Wayback Machine has no archived copy of arcaleus.com that loaded."
    rows = [["timestamp", "statuscode"], ["2018", "200"], [20180330091436, "200"], "junk", ["20180330091436", "200"]]
    fake_cdx(monkeypatch, lambda request: httpx.Response(200, json=rows))
    assert history("fcheats.com").captures == (date(2018, 3, 30),)


def test_gather_reputation_reads_history_for_the_registered_domain_only(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def lookup(domain: str) -> ArchiveHistory:
        asked.append(domain)
        return FCHEATS

    monkeypatch.setattr(cli.wayback, "history", lookup)
    monkeypatch.setattr(cli.reputation, "registration", lambda domain: Registration(domain, REGISTERED))
    monkeypatch.setattr(cli.reputation, "tranco_ranks", lambda path: {})
    item = evidence(archive=None)
    cli.gather_reputation(item, None)
    assert asked == ["fcheats.com"] and item.archive == FCHEATS
    hosted = evidence(archive=None)
    hosted.platform = "pages.dev"
    cli.gather_reputation(hosted, None)
    assert asked == ["fcheats.com"] and hosted.archive is None

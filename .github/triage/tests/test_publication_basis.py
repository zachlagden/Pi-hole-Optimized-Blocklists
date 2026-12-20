from datetime import date
from typing import Any

import pytest

from triage import ai_review, basis, render
from triage import observations as observation_module
from triage.coverage import Coverage
from triage.dns_chain import Chain
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.listparse import Entry
from triage.live import Fetch
from triage.observations import Observation, collect
from triage.policy import FP_PRONE_SOURCES, REPUTABLE_VT_ENGINES, REREGISTERED_WITHIN_DAYS, THREAT_INTEL_SOURCES
from triage.repo_state import RepoMatch
from triage.reputation import Registration, VirusTotal
from triage.sources import Source, SourceResult
from triage.typosquat import Lookalike
from triage.wayback import ArchiveHistory

TODAY = date(2031, 4, 11)
HOST = "api.example.com"
APEX = "example.com"
PRONE_FEED = "badmojr_1hosts_lite"
PLAIN_FEED = "spam404"
INTEL_FEED = "shadowwhisperer_malware"
PRONE_INTEL_FEED = "hagezi_tif_full"
REPUTABLE = sorted(REPUTABLE_VT_ENGINES)[0]


def feed(name: str, domain: str = HOST, error: str | None = None) -> SourceResult:
    entries = [] if error else [Entry(domain, False)]
    return SourceResult(Source(f"https://feeds.example/{name}.txt", name, "malicious", False), entries, error)


def quiet(domain: str) -> VirusTotal:
    return VirusTotal(domain, True, total=90, last_analysis=date(2031, 4, 1))


def flagged(domain: str) -> VirusTotal:
    return VirusTotal(domain, True, malicious=1, total=90, engines=[(REPUTABLE, "malicious", "phishing")])


def false_positive(feeds: tuple[str, ...] = (PRONE_FEED,), host: str = HOST, apex: str = APEX) -> Evidence:
    request = IssueRequest(7, "allow", "Acme API blocked", "Alex", "", host, host)
    item = Evidence(request, host, apex)
    item.sources = [feed(name, host) for name in feeds]
    item.virustotal = [quiet(name) for name in dict.fromkeys((host, apex))]
    item.addresses = ["203.0.113.7"]
    item.fetches = [Fetch("desktop", f"https://{host}/", [f"https://{host}/"], 404)]
    return item


def reregistered_site() -> Evidence:
    item = false_positive((PLAIN_FEED,), APEX, APEX)
    item.registration = Registration(APEX, date(2030, 2, 1))
    item.archive = ArchiveHistory(APEX, (date(2021, 5, 1), date(2022, 5, 1), date(2030, 6, 1)))
    return item


def endpoint_request(category: str = "advertising", host: str = HOST, apex: str = APEX) -> Evidence:
    request = IssueRequest(8, "block", "Acme ads", "Sam", "", host, host, category=category, evidence="Serves the ads in the Acme app.")
    item = Evidence(request, host, apex)
    item.cname = Chain(host, ("ads.acme-delivery.example",))
    item.addresses = ["203.0.113.8"]
    item.fetches = [Fetch("desktop", f"https://{host}/", [f"https://{host}/"], 404)]
    item.virustotal = [quiet(host), quiet(apex)]
    return item


def publish(item: Evidence, recommendation: str, supporting: list[str], **answer: Any) -> ai_review.Review:
    data = {"recommendation": recommendation, "confidence": "high", "supporting_observation_ids": supporting,
            "suggested_entry": item.domain} | answer
    return ai_review._parse(data, collect(item, TODAY))


def allow(item: Evidence, **answer: Any) -> ai_review.Review:
    return publish(item, "allow", ["feed.0", "vt.0"], **answer)


def block(item: Evidence, supporting: list[str] | None = None, **answer: Any) -> ai_review.Review:
    return publish(item, "block", ["cname.chain", "probe.0"] if supporting is None else supporting, **answer)


def closed(review: ai_review.Review) -> bool:
    return (review.recommendation, review.confidence, review.basis, review.suggested_entry) == ("needs_info", "low", "", "")


def test_policy_still_names_the_feeds_the_tests_rely_on() -> None:
    assert PRONE_FEED in FP_PRONE_SOURCES and PRONE_FEED not in THREAT_INTEL_SOURCES
    assert PLAIN_FEED not in FP_PRONE_SOURCES and PLAIN_FEED not in THREAT_INTEL_SOURCES
    assert INTEL_FEED in THREAT_INTEL_SOURCES
    assert PRONE_INTEL_FEED in FP_PRONE_SOURCES and PRONE_INTEL_FEED in THREAT_INTEL_SOURCES


def test_a_lone_false_positive_prone_feed_carries_an_allow_at_medium_confidence() -> None:
    review = allow(false_positive())
    assert (review.recommendation, review.confidence, review.suggested_entry) == ("allow", "medium", HOST)
    assert review.basis == (
        f"Advisory: only {PRONE_FEED} lists this host, a feed with earlier false positives in this project, "
        "and no reputable VirusTotal engine flags it or its parent domain."
    )


def test_a_basis_never_raises_the_confidence_the_model_gave() -> None:
    assert allow(false_positive(), confidence="low").confidence == "low"
    assert allow(false_positive(), confidence="medium").confidence == "medium"


def test_a_basis_caps_high_confidence_even_when_the_bot_saw_the_page() -> None:
    page = Fetch("desktop", f"https://{HOST}/", [f"https://{HOST}/"], 200, "Acme API status",
                 excerpt="Acme publishes an ordinary status page for the visitors who use its public API every day.")
    for item, answer in ((false_positive(), allow), (endpoint_request(), block)):
        item.fetches = [page]
        assert any(observation.usable_target_content for observation in collect(item, TODAY))
        assert answer(item).confidence == "medium"


def test_the_lone_feed_basis_does_not_depend_on_what_the_model_cites() -> None:
    item = false_positive()
    assert publish(item, "allow", ["rank"]).recommendation == "allow"
    assert closed(publish(item, "allow", []))
    assert closed(publish(item, "allow", ["feed.0", "report.form.0"]))


@pytest.mark.parametrize("feeds", [
    (INTEL_FEED,), (PRONE_INTEL_FEED,), (PLAIN_FEED,), (PRONE_FEED, PLAIN_FEED), (PRONE_FEED, "phishing_army"), (),
])
def test_the_lone_feed_basis_needs_exactly_one_feed_that_is_prone_and_not_threat_intel(feeds: tuple[str, ...]) -> None:
    item = false_positive(feeds)
    assert basis.lone_feed(item) is None
    assert closed(publish(item, "allow", ["vt.0"]))


@pytest.mark.parametrize("records", [
    [], [quiet(HOST)], [quiet(APEX)],
    [flagged(HOST), quiet(APEX)], [quiet(HOST), flagged(APEX)],
    [VirusTotal(HOST, False), quiet(APEX)], [quiet(HOST), VirusTotal(APEX, False, error="HTTP 429")],
])
def test_the_lone_feed_basis_needs_a_recorded_quiet_scan_of_the_host_and_its_parent(records: list[VirusTotal]) -> None:
    item = false_positive()
    item.virustotal = records
    assert basis.lone_feed(item) is None
    assert closed(publish(item, "allow", ["feed.0"]))


def test_minor_engines_alone_do_not_close_the_lone_feed_basis() -> None:
    item = false_positive()
    item.virustotal = [quiet(HOST), VirusTotal(APEX, True, suspicious=1, total=90, engines=[("Acme Scanner", "suspicious", "")])]
    assert allow(item).recommendation == "allow"


def test_a_registered_domain_needs_only_its_own_scan() -> None:
    item = false_positive(host=APEX)
    review = allow(item)
    assert review.recommendation == "allow"
    assert review.basis.endswith("no reputable VirusTotal engine flags it.")


def test_a_custom_list_entry_closes_both_allow_bases() -> None:
    for item in (false_positive(), reregistered_site()):
        item.custom = [RepoMatch("custom/malicious.txt", 4, f"||{APEX}^", "exact")]
        assert basis.collect(item, TODAY, False) == []
        assert closed(allow(item))


def test_a_feed_that_could_not_be_checked_closes_both_allow_bases() -> None:
    for item in (false_positive(), reregistered_site()):
        item.sources.append(feed(INTEL_FEED, error="HTTP 410"))
        assert basis.collect(item, TODAY, False) == []
        assert closed(publish(item, "allow", ["vt.0"]))


def test_a_cname_target_listed_by_another_feed_closes_the_lone_feed_basis() -> None:
    item = false_positive()
    item.cname_coverage = [Coverage("edge.acme-cdn.example", {"malicious.txt": [PRONE_FEED]}, False)]
    assert basis.lone_feed(item) is not None
    item.cname_coverage = [Coverage("edge.acme-cdn.example", {"malicious.txt": [INTEL_FEED]}, False)]
    assert basis.lone_feed(item) is None
    assert closed(allow(item))


def test_a_lookalike_signal_closes_the_lone_feed_basis() -> None:
    item = false_positive()
    item.lookalikes = [Lookalike("acme.example", 40, "one letter differs")]
    assert closed(allow(item))


def test_allow_bases_do_not_apply_to_a_block_request() -> None:
    item = false_positive()
    item.request.kind = "block"
    item.request.category = "malicious"
    assert basis.collect(item, TODAY, False) == []


def test_a_reregistered_domain_carries_an_allow_at_medium_confidence() -> None:
    review = allow(reregistered_site())
    assert (review.recommendation, review.confidence, review.suggested_entry) == ("allow", "medium", APEX)
    assert review.basis == (
        f"Advisory: {APEX} was registered again on 2030-02-01 after a gap in archived copies from 2023 to 2029, "
        f"only {PLAIN_FEED} lists it, and no reputable VirusTotal engine flags it, so the listing may describe an earlier site."
    )


def test_the_reregistered_basis_needs_the_signal_one_ordinary_feed_and_a_quiet_scan() -> None:
    no_gap = reregistered_site()
    no_gap.archive = ArchiveHistory(APEX, tuple(date(year, 5, 1) for year in range(2021, 2031)))
    old = reregistered_site()
    old.registration = Registration(APEX, date(2030, 2, 1))
    two_feeds = reregistered_site()
    two_feeds.sources.append(feed("phishing_army", APEX))
    intel = reregistered_site()
    intel.sources = [feed(INTEL_FEED, APEX)]
    engine = reregistered_site()
    engine.virustotal = [flagged(APEX)]
    unscanned = reregistered_site()
    unscanned.virustotal = []
    for item in (no_gap, two_feeds, intel, engine, unscanned):
        assert basis.reregistered(item, TODAY) is None
        assert closed(publish(item, "allow", ["history.wayback"]))
    late = date(2030, 2, 1).toordinal() + REREGISTERED_WITHIN_DAYS + 1
    assert basis.reregistered(old, date.fromordinal(late)) is None


@pytest.mark.parametrize("category", ["advertising", "tracking"])
def test_host_measurements_carry_an_advertising_or_tracking_block_at_medium_confidence(category: str) -> None:
    review = block(endpoint_request(category))
    assert (review.recommendation, review.confidence, review.suggested_entry) == ("block", "medium", HOST)
    assert review.basis.startswith("Advisory: this rests on the reporter's description of what the host does.")
    assert block(endpoint_request(category), suggested_entry=f"||{HOST}^").suggested_entry == f"||{HOST}^"


@pytest.mark.parametrize("supporting", [["dns"], ["probe.0"], ["cname.chain"], ["vt.0", "dns"]])
def test_any_measurement_of_the_host_itself_opens_the_endpoint_basis(supporting: list[str]) -> None:
    assert block(endpoint_request(), supporting).recommendation == "block"


@pytest.mark.parametrize("category", ["malicious", "suspicious", "nsfw", None])
def test_the_endpoint_basis_is_closed_for_other_categories(category: str | None) -> None:
    item = endpoint_request()
    item.request.category = category
    assert basis.endpoint(item, False) is None
    assert closed(block(item))


@pytest.mark.parametrize("supporting", [
    ["report.form.0"], ["cname.chain", "report.form.0"], ["vt.0"], ["rank"], ["target.host"], ["basis.endpoint"], [],
])
def test_the_endpoint_basis_needs_a_host_measurement_and_no_reporter_claim(supporting: list[str]) -> None:
    item = endpoint_request()
    item.request.body = "### Why should it be blocked?\n\nIt serves the ads in the Acme app."
    assert closed(block(item, supporting))


@pytest.mark.parametrize("entry", ["", APEX, f"||{APEX}^", "ads.other.example", "block everything"])
def test_the_endpoint_basis_needs_an_entry_that_names_the_reviewed_host(entry: str) -> None:
    assert closed(block(endpoint_request(), suggested_entry=entry))


def test_a_shared_platform_closes_the_endpoint_basis(monkeypatch: pytest.MonkeyPatch) -> None:
    by_path = endpoint_request()
    monkeypatch.setitem(observation_module.SHARED_PATH_HOSTS, HOST, "Acme file sharing")
    platform = endpoint_request(host="pages.example", apex="pages.example")
    platform.platform = "pages.example"
    for item in (by_path, platform):
        found = {observation.id for observation in collect(item, TODAY)}
        assert "scope.restriction" in found and basis.ENDPOINT not in found
        assert closed(block(item, ["dns"]))


def test_a_scope_restriction_closes_the_endpoint_basis_even_when_both_observations_exist() -> None:
    observations = [
        Observation("target.host", "bot_measurement", "validated review target", HOST),
        Observation("scope.restriction", "bot_measurement", "project shared-host policy", "Serves unrelated users.", ("decline",)),
        Observation(basis.ENDPOINT, "bot_measurement", basis.SOURCE, "Check passed.", public="Advisory: reporter's description."),
        Observation("dns", "bot_measurement", "DNS lookup", "Resolved addresses: 203.0.113.8.", host_measurement=True),
    ]
    data = {"recommendation": "block", "confidence": "medium", "supporting_observation_ids": ["dns"], "suggested_entry": HOST}
    assert closed(ai_review._parse(data, observations))
    assert ai_review._parse(data, [item for item in observations if item.id != "scope.restriction"]).recommendation == "block"


def test_a_probe_of_another_host_is_not_a_measurement_of_the_reviewed_host() -> None:
    item = endpoint_request()
    item.cname = None
    item.quoted_fetches = [Fetch("desktop", f"https://cdn.{HOST}/pixel.gif", [f"https://cdn.{HOST}/pixel.gif"], 200)]
    assert closed(block(item, ["probe.1"]))
    assert block(item, ["probe.0"]).recommendation == "block"


def test_direct_support_is_published_without_a_basis_line() -> None:
    item = false_positive()
    item.whitelist = [RepoMatch("whitelist.txt", 9, HOST, "exact")]
    review = publish(item, "allow", ["repo.allow.0"])
    assert review.recommendation == "allow" and review.basis == ""


def test_a_basis_is_not_printed_as_a_reason_and_the_report_states_it_once() -> None:
    item = false_positive()
    review = publish(item, "allow", ["feed.0", "vt.0"], reason_observation_ids=[basis.LONE_FEED, "feed.0"])
    published = "\n".join(render._review_block(review))
    assert published.count("Advisory: only") == 1
    assert published.index("**Suggests:** allow (medium confidence)") < published.index(review.basis) < published.index("**Impact:**")
    assert "The bot's own check passed" not in published
    assert f"**Suggested entry:** `{HOST}`" in published


def test_a_fallback_report_prints_no_basis_line() -> None:
    published = "\n".join(render._review_block(block(endpoint_request("malicious"))))
    assert "needs info (low confidence)" in published and "Advisory: this rests" not in published


def test_publication_is_stable_when_the_report_validates_the_review_again() -> None:
    for review in (allow(false_positive()), allow(reregistered_site()), block(endpoint_request())):
        again = ai_review.for_publication(review)
        assert (again.recommendation, again.confidence, again.basis, again.suggested_entry) == (
            review.recommendation, review.confidence, review.basis, review.suggested_entry,
        )


def test_the_prompt_tells_the_model_the_four_bases_exist() -> None:
    section = ai_review.SYSTEM_PROMPT.split("<how_your_answer_is_used>")[1].split("</how_your_answer_is_used>")[0]
    for identifier in (basis.LONE_FEED, basis.REREGISTERED, basis.ENDPOINT, basis.IMITATION):
        assert identifier in section
    assert "medium confidence at most" in section

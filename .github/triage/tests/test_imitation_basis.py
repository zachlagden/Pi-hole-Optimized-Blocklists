from datetime import date, timedelta
from typing import Any, cast

import pytest
from playwright.sync_api import Page

from triage import ai_review, basis, live, render, screenshot
from triage import observations as observation_module
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.live import Fetch
from triage.observations import collect
from triage.policy import IMITATION_MAX_AGE_DAYS, REPUTABLE_VT_ENGINES, TYPOSQUAT_POOL
from triage.repo_state import RepoMatch
from triage.reputation import Registration, VirusTotal
from triage.screenshot import Capture
from triage.typosquat import find_imitation

TODAY = date(2031, 4, 11)
HOST = "eu.west-1-console.site"
APEX = "west-1-console.site"
ENTRY = f"||{HOST}^"
ORDINARY_TEXT = "Acme sells garden furniture and delivers it across the country every week of the year."


def quiet(domain: str) -> VirusTotal:
    return VirusTotal(domain, True, total=90, last_analysis=date(2031, 4, 10))


def challenged(host: str = HOST) -> Fetch:
    return Fetch("desktop", f"https://{host}/", [f"https://{host}/"], 403, "Just a moment...", outcome="challenge")


def page(host: str = HOST, password_field: bool = False, text: str = ORDINARY_TEXT) -> Fetch:
    return Fetch(
        "desktop", f"https://{host}/", [f"https://{host}/"], 200, "Acme", excerpt=text, outcome="rendered",
        password_field=password_field,
    )


def report(host: str = HOST, apex: str = APEX, category: str | None = "malicious", age: int = 13) -> Evidence:
    request = IssueRequest(
        9, "block", "Fake sign-in page", "Sam", "", host, host, category=category,
        evidence="A fake sign-in page sent by email.",
    )
    item = Evidence(request, host, apex)
    item.imitation = find_imitation(host, {}, TYPOSQUAT_POOL)
    item.registration = Registration(apex, TODAY - timedelta(days=age))
    item.addresses = ["203.0.113.9"]
    item.fetches = [challenged(host)]
    item.virustotal = [quiet(host), quiet(apex)]
    return item


def publish(item: Evidence, recommendation: str = "block", **answer: Any) -> ai_review.Review:
    data = {
        "recommendation": recommendation, "confidence": "high",
        "supporting_observation_ids": ["registration.age", "probe.0"], "suggested_entry": f"||{item.domain}^",
    } | answer
    return ai_review._parse(data, collect(item, TODAY))


def closed(review: ai_review.Review) -> bool:
    return (review.recommendation, review.confidence, review.basis, review.suggested_entry) == ("needs_info", "low", "", "")


def test_an_imitating_name_on_a_new_domain_with_no_visible_page_carries_a_block_at_medium_confidence() -> None:
    review = publish(report())
    assert (review.recommendation, review.confidence, review.suggested_entry) == ("block", "medium", ENTRY)
    assert review.basis == (
        "Advisory: this rests on the hostname and the age of the domain, not on a harmful page the bot saw. "
        'The name imitates AWS: it combines an AWS region label, eu.west-1, with "console", '
        "but west-1-console.site is not a domain Amazon is known to use. The domain was registered "
        "13 days ago, and the bot could not load a page from the host, so it has not seen what the site shows."
    )


def test_the_imitation_basis_is_printed_once_under_the_suggestion() -> None:
    published = "\n".join(render._review_block(publish(report(), reason_observation_ids=[basis.IMITATION, "registration.age"])))
    assert published.count("Advisory: this rests on the hostname") == 1
    assert "The bot's own check passed" not in published
    assert f"**Suggested entry:** `{ENTRY}`" in published


@pytest.mark.parametrize("age", [0, 1, IMITATION_MAX_AGE_DAYS])
def test_the_imitation_basis_covers_a_domain_up_to_thirty_days_old(age: int) -> None:
    found = basis.imitation(report(age=age), TODAY, False)
    assert found is not None
    assert f"registered {'1 day' if age == 1 else f'{age} days'} ago" in found.statement


@pytest.mark.parametrize("age", [IMITATION_MAX_AGE_DAYS + 1, 400, -1])
def test_the_imitation_basis_is_closed_for_an_older_or_misdated_domain(age: int) -> None:
    item = report(age=age)
    assert basis.imitation(item, TODAY, False) is None
    assert closed(publish(item))


def test_the_imitation_basis_needs_a_registration_date() -> None:
    item = report()
    item.registration = Registration(APEX, error="RDAP HTTP 404")
    assert closed(publish(item, supporting_observation_ids=["probe.0"]))


@pytest.mark.parametrize("category", ["suspicious", "advertising", "tracking", "nsfw"])
def test_the_imitation_basis_is_only_for_a_malicious_block_request(category: str) -> None:
    assert basis.imitation(report(category=category), TODAY, False) is None
    allow = report()
    allow.request.kind = "allow"
    assert basis.imitation(allow, TODAY, False) is None
    assert basis.imitation(report(category=None), TODAY, False) is not None


def test_the_imitation_basis_needs_the_look_alike_check_to_name_a_service() -> None:
    item = report("acme-garden-furniture.com", "acme-garden-furniture.com")
    assert item.imitation is None
    assert closed(publish(item))


def test_a_whitelist_entry_closes_the_imitation_basis() -> None:
    item = report()
    item.whitelist = [RepoMatch("whitelist.txt", 9, APEX, "parent")]
    assert basis.imitation(item, TODAY, False) is None


def test_a_shared_platform_closes_the_imitation_basis(monkeypatch: pytest.MonkeyPatch) -> None:
    hosted = report("paypal-login.pages.dev", "paypal-login.pages.dev")
    hosted.platform = "pages.dev"
    assert hosted.imitation is not None and basis.imitation(hosted, TODAY, False) is None
    by_path = report()
    monkeypatch.setitem(observation_module.SHARED_PATH_HOSTS, HOST, "Acme file sharing")
    found = {observation.id for observation in collect(by_path, TODAY)}
    assert "scope.restriction" in found and basis.IMITATION not in found
    assert closed(publish(by_path))


def test_an_ordinary_page_on_the_host_closes_the_imitation_basis() -> None:
    probed = report()
    probed.fetches = [challenged(), page()]
    captured = report()
    captured.capture = Capture(None, ORDINARY_TEXT, f"https://{HOST}/", status=200, outcome="rendered")
    quoted = report()
    quoted.quoted_fetches = [page()]
    for item in (probed, captured, quoted):
        assert basis.imitation(item, TODAY, False) is None
        assert closed(publish(item))


def test_a_sign_in_form_on_the_host_keeps_the_imitation_basis_open() -> None:
    item = report()
    item.fetches = [challenged(), page(password_field=True)]
    item.capture = Capture(None, "Sign in to the console with your account ID and password to continue.", f"https://{HOST}/",
                           status=200, outcome="rendered", password_field=True)
    found = basis.imitation(item, TODAY, False)
    assert found is not None and "every page the bot loaded from the host has a password field" in found.statement
    assert publish(item).recommendation == "block"
    item.fetches.append(page())
    assert basis.imitation(item, TODAY, False) is None


def test_a_page_on_another_host_is_not_a_page_seen_on_this_one() -> None:
    item = report()
    item.fetches = [Fetch("desktop", f"https://{HOST}/", [f"https://{HOST}/", "https://www.acme-search.com/"], 200,
                          "Acme Search", excerpt=ORDINARY_TEXT, outcome="rendered")]
    assert basis.imitation(item, TODAY, False) is not None


@pytest.mark.parametrize("entry", ["", APEX, f"||{APEX}^", "signin.other.example", "block everything"])
def test_the_imitation_basis_needs_an_entry_that_names_the_reviewed_host(entry: str) -> None:
    assert closed(publish(report(), suggested_entry=entry))
    assert publish(report(), suggested_entry=HOST).suggested_entry == HOST


@pytest.mark.parametrize("supporting", [
    [], ["report.form.0"], ["probe.0", "report.form.0"], ["registration.age"], ["vt.0", "rank"], ["basis.imitation"],
])
def test_the_imitation_basis_needs_a_cited_host_measurement_and_no_reporter_claim(supporting: list[str]) -> None:
    item = report()
    item.request.body = "### Evidence / Reason\n\nA fake sign-in page sent by email."
    assert closed(publish(item, supporting_observation_ids=supporting))


@pytest.mark.parametrize("supporting", [["dns"], ["probe.0"], ["registration.age", "browser"], ["basis.imitation", "dns"]])
def test_any_measurement_of_the_host_opens_the_imitation_basis(supporting: list[str]) -> None:
    item = report()
    item.capture = Capture(None, "", f"https://{HOST}/", "browser blocked", 403, "http_error")
    assert publish(item, supporting_observation_ids=supporting).recommendation == "block"


def test_the_imitation_basis_does_not_change_an_answer_that_asks_for_more() -> None:
    review = publish(report(), "needs_info", suggested_entry="", questions=["evidence"])
    assert (review.recommendation, review.basis, review.suggested_entry) == ("needs_info", "", "")


def test_scanner_support_is_published_without_the_imitation_basis_line() -> None:
    item = report()
    engines = [(name, "malicious", "phishing") for name in sorted(REPUTABLE_VT_ENGINES)[:2]]
    item.virustotal = [VirusTotal(HOST, True, malicious=2, total=90, engines=engines), quiet(APEX)]
    review = publish(item, supporting_observation_ids=["vt.0"])
    assert review.recommendation == "block" and review.basis == ""


def test_publication_with_the_imitation_basis_is_stable_when_validated_again() -> None:
    review = publish(report())
    again = ai_review.for_publication(review)
    assert (again.recommendation, again.confidence, again.basis, again.suggested_entry) == (
        review.recommendation, review.confidence, review.basis, review.suggested_entry,
    )


@pytest.mark.parametrize("markup,expected", [
    ('<form><input name="user"><input type="password" name="pass"></form>', True),
    ("<INPUT TYPE=password>", True),
    ("<input class='field' type = 'password'>", True),
    ('<form><input type="text" name="search"></form><p>Forgot your password?</p>', False),
    ("", False),
])
def test_a_password_field_is_read_from_the_markup(markup: str, expected: bool) -> None:
    assert bool(live.PASSWORD_FIELD_RE.search(markup)) is expected


class FormPage:
    url = f"https://{HOST}/"

    def inner_text(self, selector: str, timeout: int) -> str:
        return "Sign in to the console with your account ID and password to continue."

    def screenshot(self, full_page: bool, timeout: int) -> bytes:
        return b"fictional screenshot"

    def query_selector(self, selector: str) -> object | None:
        return object() if selector == "input[type=password]" else None


def test_the_browser_capture_records_a_password_field(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(screenshot, "safe_url", lambda url: True)
    result = screenshot._capture_page(cast(Page, FormPage()), 200, None)
    assert result.password_field and result.outcome == "rendered"
    assert not Capture(None, "", "").password_field

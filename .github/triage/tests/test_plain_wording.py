from datetime import date

import pytest

from triage import ai_review, plain, render, signals
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.live import NON_PUBLIC_DESTINATION, Fetch
from triage.observations import collect
from triage.reputation import Registration, VirusTotal
from triage.screenshot import MAX_NAVIGATIONS, MAX_REQUESTS, MAX_RESOURCE, MAX_TRANSFER, Capture

TODAY = date(2031, 4, 11)
HOST = "signin.acme-portal.example.com"
APEX = "example.com"
URL = f"https://{HOST}/"
INTERNAL_WORDS = (
    "single-page capture boundary", "boundary", "budget", "http_error", "usable", "corroboration", "veto", "substring",
    "heuristic", "interception", "Playwright", "ConnectTimeout", "ReadTimeout", "collector", "—",
)
CAPTURE_ERRORS = [
    "worker creation blocked by single-page capture boundary",
    "child-frame or worker request blocked by single-page capture boundary",
    "unattributed or worker request blocked by single-page capture boundary",
    "child target blocked by single-page capture boundary",
    "unexpected page blocked by single-page capture boundary",
    "browser time budget exhausted",
    f"browser request budget exhausted ({MAX_REQUESTS} requests)",
    f"browser navigation budget exhausted ({MAX_NAVIGATIONS} navigations)",
    f"browser transfer budget exhausted ({MAX_TRANSFER:,} bytes)",
    f"browser resource exceeds byte budget ({MAX_RESOURCE:,} bytes)",
    "browser resource exceeds byte budget",
    "unsafe browser request aborted",
    "unsafe final browser URL",
    "unsafe or non-public browser destination",
    "partial capture (TimeoutError)",
    "playwright is not installed",
    "browser interception failed (Protocol error)",
    "Page.goto: net::ERR_NAME_NOT_RESOLVED at https://signin.acme-portal.example.com/",
    "Page.goto: net::ERR_CONNECTION_REFUSED at https://signin.acme-portal.example.com/",
    "Page.goto: Timeout 25000ms exceeded.",
    "an error this table has never seen",
]
REQUEST_ERRORS = [
    NON_PUBLIC_DESTINATION, "request budget exhausted", "encoded response not accepted within byte budget",
    "response exceeds byte limit", "response exceeds byte or time limit", "too many redirects", "ConnectError",
    "ConnectTimeout", "ReadTimeout", "ReadError", "RemoteProtocolError",
    "HTTP 404; source unavailable to this collector, not evidence that the reported site is offline",
    "attachment response is not an image", "image validation failed (ValueError)", "linked file is not plain text",
    "unsupported corroborating content type", "challenge or insufficient usable source content",
    "reference is a pull request, not an issue", "referenced issue unavailable (HTTPStatusError)",
    "collection budget exhausted; not inspected", "issue inspection limit reached", "unreadable answer", "HTTP 503",
    "DNS status 2", "CNAME loop", "resolves to a non-public address", "not a valid hostname", "not checked",
    "download exceeds byte limit", "download exceeds time limit",
    "an error this table has never seen",
]
CHECK_FAILURES = [
    "CNAME chain: ConnectTimeout: timed out", "source scan: ValueError: bad feed", "published lists: ReadTimeout: slow",
    f"VirusTotal {HOST}: KeyError: 'data'", "RDAP: ConnectError: refused", "Wayback Machine: ReadTimeout: slow",
    "Tranco: ConnectError: refused", "live fetch: ValueError: bad", f"fetch {URL}login: ConnectError: refused",
    "example pages: ValueError: bad", "screenshot: Error: Browser closed", "referenced materials: KeyError: 'body'",
    "reporter lookup: HTTPStatusError: 403", "screenshot: worker creation blocked by single-page capture boundary",
]


def clean(text: str) -> bool:
    return not any(word in text for word in INTERNAL_WORDS)


def challenged_report() -> Evidence:
    request = IssueRequest(
        9, "block", "Fake sign-in page", "Sam", "", HOST, HOST, category="malicious",
        evidence="A fake sign-in page sent by email.",
    )
    item = Evidence(request, HOST, APEX)
    item.registration = Registration(APEX, date(2031, 3, 29), "Acme Registrar")
    item.addresses = ["203.0.113.9"]
    item.virustotal = [VirusTotal(HOST, True, total=90, last_analysis=date(2031, 4, 10))]
    item.fetches = [
        Fetch("desktop", URL, [URL], 403, "Just a moment...", outcome="challenge"),
        Fetch("google referral", URL, [], None, error="ConnectTimeout", outcome="failed"),
    ]
    item.capture = Capture(None, "", URL, "worker creation blocked by single-page capture boundary", 403, "http_error")
    item.failures = [f"screenshot: {item.capture.error}", "RDAP: ConnectTimeout: timed out"]
    return item


@pytest.mark.parametrize("error", CAPTURE_ERRORS)
def test_every_capture_error_has_a_plain_sentence(error: str) -> None:
    text = plain.capture_problem(error)
    assert text and clean(text) and text[0].islower() and not text.endswith(".")
    assert error not in text


@pytest.mark.parametrize("error", REQUEST_ERRORS)
def test_every_request_error_has_a_plain_sentence(error: str) -> None:
    text = plain.request_problem(error)
    assert text and clean(text) and text[0].islower() and not text.endswith(".")


@pytest.mark.parametrize("failure", CHECK_FAILURES)
def test_every_failed_check_has_a_plain_line(failure: str) -> None:
    text = plain.check_failure(failure)
    assert text and clean(text) and text[0].isupper()
    assert "Error" not in text and "Timeout" not in text


def test_the_worker_error_says_what_happened_and_what_it_means() -> None:
    assert plain.capture_problem("worker creation blocked by single-page capture boundary") == (
        "the page asked for a browser feature that the bot's sandboxed browser refuses (background scripts), "
        "so the bot did not see the page as a visitor would"
    )


@pytest.mark.parametrize("count,text", [(0, "0 days"), (1, "1 day"), (13, "13 days"), (60, "60 days"),
                                        (171, "about 6 months"), (400, "about 13 months"), (6181, "about 17 years")])
def test_an_age_is_given_in_the_unit_a_reader_would_use(count: int, text: str) -> None:
    assert plain.age(count) == text


def test_a_challenged_host_is_reported_without_internal_names() -> None:
    item = challenged_report()
    found = collect(item, TODAY)
    review = ai_review._parse({
        "recommendation": "needs_info", "confidence": "medium", "impact": "medium", "questions": ["evidence"],
        "reason_observation_ids": ["registration.age", "vt.0", "dns", "probe.0", "probe.1", "browser"],
    }, found)
    report = render.comment_markdown(item, signals.collect(item, TODAY), signals.evidence_bar(item), review, [])
    assert clean(report)
    for expected in (
        "**Scanner and feed support for a block:** none. No scanner or threat feed supports a block. "
        "A screenshot of a phishing page would still be enough.",
        f"- Note: VirusTotal: no engine flagged {HOST} when it was last scanned, on 2031-04-10. "
        "That is not proof the site is safe",
        f"- {APEX} was registered on 2031-03-29, 13 days before this check.",
        f"- VirusTotal for {HOST}, last scanned on 2031-04-10: 0 of 90 engines call it malicious and 0 suspicious. "
        "No reputable engine flags it. A clean result is not proof the site is safe.",
        f"- Desktop page request of {URL}: the server answered HTTP 403 at {URL}. The answer was a bot challenge "
        "or a refusal, so the bot saw no page. That does not mean the site is offline.",
        f"- Page request as a visitor from a Google search (not as Google's crawler) of {URL}: no answer, because "
        "the server did not answer in time. That does not show the site is offline.",
        f"- Browser capture of {URL}: the site answered HTTP 403, so the bot saw no page. That does not mean the "
        "site is offline. The page asked for a browser feature that the bot's sandboxed browser refuses "
        "(background scripts), so the bot did not see the page as a visitor would.",
        "- Page request as a visitor from a Google search (not as Google's crawler): no answer, because the server "
        "did not answer in time",
        "- Page requests compared: fewer than two requests got a page, so there is nothing to compare. "
        "Bot challenges, errors and empty pages do not count",
        f"- Browser capture: the site answered HTTP 403, so the bot saw no page. That does not mean the site is "
        f"offline. Final URL `{URL}`. The page asked for a browser feature",
        "- The registration lookup failed, so the domain's age is unknown",
        "- Browser capture: the page asked for a browser feature that the bot's sandboxed browser refuses",
        "**Impact:** medium. This is the AI's estimate of how much the outcome matters, not a measured fact.",
        "- What have you already seen that shows this? A cropped screenshot or a short description is enough. "
        "Remove anything personal or confidential first. Please do not buy anything or type in real details "
        "to get more evidence.",
    ):
        assert expected in report


def test_the_model_still_reads_the_recorded_facts() -> None:
    facts = {observation.id: observation.fact for observation in collect(challenged_report(), TODAY)}
    assert facts["browser"] == (
        f"Browser outcome: http_error; HTTP status 403; final URL {URL}; "
        "error worker creation blocked by single-page capture boundary."
    )
    assert facts["probe.1"] == "Probe failed: ConnectTimeout; browser availability is not established."
    assert facts["registration.age"] == f"{APEX} registered 2031-03-29; age 13 days as of 2031-04-11."

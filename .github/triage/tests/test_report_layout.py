from dataclasses import replace
from datetime import date

import pytest

import argparse
from typing import Any

from triage import __main__ as cli
from triage import ai_review, observations, render, verdict
from triage import signals as signal_module
from triage.coverage import build_coverage
from triage.dns_chain import Chain
from triage.evidence import Evidence
from triage.discord import triage_embed
from triage.github_api import MARKER, Reporter
from triage.issue_form import IssueRequest
from triage.labels import LabelPlan
from triage.listparse import Entry
from triage.live import NON_PUBLIC_DESTINATION
from triage.materials import Material
from triage.page_hosts import PageReference
from triage.published import Published, PublishedList
from triage.repo_state import RepoMatch
from triage.reputation import VirusTotal
from triage.signals import NOTE, TOWARD_ALLOW, TOWARD_BLOCK, Signal
from triage.sources import Source, SourceResult
from triage.state import STATE_RE, TriageState

SUMMARY = (
    "Fixed but not published yet: shop.example is already allowed by whitelist.txt, but it is still in all_domains.txt "
    "in the lists published on 2031-04-06. It leaves at the next weekly build."
)
NEXT_STEP = "Reply that the entry leaves at the next weekly build, and close."


def feed(name: str, *domains: str) -> SourceResult:
    return SourceResult(Source(f"https://feeds.example/{name}.txt", name, "malicious", False), [Entry(domain, False) for domain in domains])


def allowed_but_published(kind: str = "allow") -> Evidence:
    request = IssueRequest(7, kind, "Acme shop", "alex-example", "", "shop.example", "shop.example", category="advertising")
    item = Evidence(request, "shop.example", "shop.example")
    item.sources = [feed("noisy_feed", "shop.example")]
    item.whitelist = [RepoMatch("whitelist.txt", 40, "shop.example", "exact")] if kind == "allow" else []
    item.coverage = build_coverage("shop.example", item.sources, [], item.whitelist)
    item.published = Published([PublishedList("all_domains.txt", {"shop.example"}, "2031-04-06"), PublishedList("nsfw.txt", set(), "2031-04-06")])
    return item


def positions(report: str, *needles: str) -> list[int]:
    found = [report.find(needle) for needle in needles]
    assert -1 not in found, [needle for needle, at in zip(needles, found) if at == -1]
    return found


def test_report_leads_with_the_verdict_then_the_ai_view_then_collapsed_evidence() -> None:
    item = allowed_but_published()
    signals = [Signal(NOTE, "Only one source blocks it: noisy_feed"), Signal(TOWARD_ALLOW, "shop.example has been registered since 2000-05-29")]
    review = ai_review.Review(recommendation="decline", confidence="high", observations=observations.collect(item, date(2031, 4, 11)))
    state = TriageState(domain="shop.example")
    report = render.comment_markdown(item, signals, None, review, [], ["2031-04-11: first triage, with no AI view."], state.to_marker())
    lines = report.splitlines()
    assert lines[0] == MARKER and lines[1] == "## Triage report: `shop.example`"
    assert lines[3:6] == [
        "- **Request:** allow `shop.example` (false positive report)",
        f"- **Listing status:** {SUMMARY}",
        f"- **Suggested next step:** {NEXT_STEP}",
    ]
    order = positions(report, "**Request:**", "**Listing status:**", "**Suggested next step:**", "**Signals that decide it**",
                      "### AI view (", "<details>", "#### This repository", "#### Upstream sources", "#### Reputation", "#### Live site", "<sub>")
    assert order == sorted(order)
    assert report.index("- Points to allow: shop.example has been registered") < report.index("- Note: Only one source blocks it")
    assert STATE_RE.search(lines[-1]) and lines[-2].startswith("<sub>This report collects evidence for the maintainer and changes no list.")


def test_listing_summary_is_stated_once_outside_the_ai_view() -> None:
    item = allowed_but_published()
    report = render.comment_markdown(item, [], None, None, [])
    assert report.count(SUMMARY) == 1 and report.count("Suggested next step") == 1
    evidence_block = report[report.index("<details>"):]
    assert "Listing status" not in evidence_block and SUMMARY not in evidence_block
    assert "- Already allowed by `whitelist.txt` line 40: `shop.example` (exact)" in evidence_block


def test_listing_summary_is_not_repeated_as_an_ai_reason() -> None:
    item = allowed_but_published()
    review = ai_review.Review(
        recommendation="already_handled", confidence="high", observations=observations.collect(item, date(2031, 4, 11)),
        reason_observation_ids=["listing.status", "repo.allow.0"], supporting_observation_ids=["listing.status"],
    )
    report = render.comment_markdown(item, [], None, review, [])
    assert report.count(SUMMARY) == 1 and report.index(SUMMARY) < report.index("### AI view (")
    assert "- Already allowed by whitelist.txt line 40: `shop.example` (exact)." in report
    assert ai_review.LISTING_REASON not in report
    alone = render.comment_markdown(item, [], None, replace(review, reason_observation_ids=["listing.status"]), [])
    assert alone.count(SUMMARY) == 1 and f"- {ai_review.LISTING_REASON}" in alone
    assert ai_review.NO_REASON not in alone
    none = render.comment_markdown(item, [], None, replace(review, reason_observation_ids=[]), [])
    assert f"- {ai_review.NO_REASON}" in none


def test_a_tranco_lookup_that_gave_no_ranks_reads_as_not_checked() -> None:
    item = allowed_but_published()
    assert "- Tranco rank: not in the top 1M" in render.comment_markdown(item, [], None, None, [])
    item.tranco_checked = False
    report = render.comment_markdown(item, [], None, None, [])
    assert "- Tranco rank: not checked\n" in report and "top 1M" not in report
    rank = next(observation for observation in observations.collect(item, date(2031, 4, 11)) if observation.id == "rank")
    assert "unknown, not low" in rank.fact and "top 1M" not in rank.fact
    assert rank.public_fact() == "Tranco rank: not checked."
    assert not any("Tranco" in signal.text for signal in signal_module.collect(item, date(2031, 4, 11)))


def test_gather_records_whether_the_tranco_lookup_gave_ranks(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: object) -> dict[str, int]:
        raise OSError("fictional outage")

    monkeypatch.setattr(cli.wayback, "history", lambda domain: None)
    monkeypatch.setattr(cli.reputation, "registration", lambda domain: None)
    monkeypatch.setattr(cli.reputation, "tranco_ranks", fail)
    failed = allowed_but_published()
    cli.gather_reputation(failed, None)
    assert not failed.tranco_checked and failed.failures == ["Tranco: OSError: fictional outage"]
    monkeypatch.setattr(cli.reputation, "tranco_ranks", lambda path: {"shop.example": 4197})
    ranked = allowed_but_published()
    cli.gather_reputation(ranked, None)
    assert ranked.tranco_checked and ranked.tranco_rank == 4197 and not ranked.failures


def test_block_request_names_the_host_and_category_and_keeps_the_block_support_line() -> None:
    item = allowed_but_published("block")
    report = render.comment_markdown(item, [], (False, "no automated multi-engine or threat-intel corroboration"), None, [])
    assert "- **Request:** block `shop.example` as advertising" in report
    assert (
        "**Scanner and feed support for a block:** none. No scanner or threat feed supports a block. "
        "A screenshot of a phishing page would still be enough."
    ) in report
    assert "corroboration" not in report and "veto" not in report
    assert report.index("**Scanner and feed support for a block:**") < report.index("<details>")
    supported = render.comment_markdown(item, [], (True, "2 reputable VirusTotal engines flag shop.example; listed by hagezi_tif_full"), None, [])
    assert (
        "**Scanner and feed support for a block:** yes. 2 reputable VirusTotal engines flag shop.example; "
        "listed by hagezi_tif_full."
    ) in supported


def test_at_most_four_signals_decide_and_the_rest_are_kept_in_the_evidence() -> None:
    signals = [
        Signal(NOTE, "first note"), Signal(TOWARD_ALLOW, "first allow"), Signal(NOTE, "second note"),
        Signal(TOWARD_BLOCK, "first block"), Signal(TOWARD_ALLOW, "second allow"), Signal(NOTE, "third note"),
    ]
    found = verdict.build(allowed_but_published(), signals)
    assert [signal.text for signal in found.deciding] == ["first allow", "first block", "second allow", "first note"]
    assert [signal.text for signal in found.others] == ["second note", "third note"]
    report = render.comment_markdown(allowed_but_published(), signals, None, None, [])
    head, evidence_block = report.split("<details>", 1)
    assert "- Note: first note" in head and "second note" not in head
    assert "#### Other signals\n\n- Note: second note\n- Note: third note\n" in evidence_block
    assert all(report.count(signal.text) == 1 for signal in signals)
    few = render.comment_markdown(allowed_but_published(), signals[:2], None, None, [])
    assert "Other signals" not in few
    assert "- No strong signals either way" in render.comment_markdown(allowed_but_published(), [], None, None, [])


def test_an_example_page_finding_is_stated_once() -> None:
    item = allowed_but_published()
    pointing = PageReference("https://acme.example/guide", 200, hosts_found=4, hosts_checked=4,
                             pointing=[Chain("img.acme.example", ("shop.example",))])
    plain_page = PageReference("https://acme.example/other", 200, hosts_found=3, hosts_checked=3)
    item.page_references = [pointing, plain_page]
    sentence = "img.acme.example on the reporter's example page https://acme.example/guide points to the reported host shop.example"
    other = "The reporter's example page https://acme.example/other references 3 hostnames"
    found = signal_module.collect(item, date(2031, 4, 11))
    assert any(sentence in signal.text for signal in found)
    report = render.comment_markdown(item, found, None, None, [])
    head, evidence_block = report.split("<details>", 1)
    assert report.count(sentence) == 1 and sentence in head
    assert report.count(other) == 1 and other in evidence_block.split("#### Live site")[1]
    unsignalled = render.comment_markdown(item, [], None, None, [])
    assert unsignalled.count(sentence) == 1 and sentence in unsignalled.split("#### Live site")[1]


def test_details_blocks_have_the_blank_lines_github_needs() -> None:
    item = allowed_but_published()
    item.failures = ["screenshot: browser time budget exhausted"]
    item.materials = [Material("corroboration", "https://docs.example/guide", "issue body", 200, text="Acme guide text", inspected=True, outcome="inspected")]
    history = ["2031-04-10: first triage, with no AI view.", "2031-04-11: re-run after a manual request, with no AI view."]
    lines = render.comment_markdown(item, [], None, None, ["impact: low: the AI's estimate"], history, TriageState().to_marker()).splitlines()
    opens = [index for index, line in enumerate(lines) if line == "<details>"]
    closes = [index for index, line in enumerate(lines) if line == "</details>"]
    assert len(opens) == len(closes) == 3 and all(start < end for start, end in zip(opens, closes))
    for start in opens:
        assert lines[start - 1] == "" and lines[start + 1].startswith("<summary>") and lines[start + 1].endswith("</summary>") and lines[start + 2] == ""
    for end in closes:
        assert lines[end - 1] == "" and lines[end + 1] == ""
    assert [lines[start + 1] for start in opens] == [
        "<summary>Evidence: this repository, upstream sources, reputation and live site (1 check failed)</summary>",
        "<summary>Referenced materials (1 link)</summary>",
        "<summary>Triage history (2 runs)</summary>",
    ]
    assert lines[closes[-1] + 2].startswith("<sub>") and len(lines) == closes[-1] + 4
    assert not any(line.startswith(("### ", "## ")) for line in lines[opens[0]:])


@pytest.mark.parametrize("failures,expected", [
    ([], "reputation and live site</summary>"),
    (["Tranco: fictional"], "reputation and live site (1 check failed)</summary>"),
    (["Tranco: fictional", "RDAP: fictional"], "reputation and live site (2 checks failed)</summary>"),
])
def test_evidence_summary_says_how_many_checks_failed(failures: list[str], expected: str) -> None:
    item = allowed_but_published()
    item.failures = failures
    report = render.comment_markdown(item, [], None, None, [])
    assert expected in report
    assert ("#### Checks that failed" in report) is bool(failures)


def test_a_feed_that_could_not_be_checked_counts_as_a_failed_check() -> None:
    item = allowed_but_published()
    item.sources.append(SourceResult(Source("https://feeds.example/quiet.txt", "quiet_feed", "malicious", False), [], error="HTTP 429"))
    item.failures = ["Tranco: fictional"]
    report = render.comment_markdown(item, [], None, None, [])
    assert "reputation and live site (2 checks failed)</summary>" in report
    assert "Could not check: quiet_feed (it answered HTTP 429)" in report


def test_scanner_line_only_cites_a_virustotal_lookup_the_report_has() -> None:
    item = allowed_but_published()
    item.materials = [Material("scanner", "https://scan.example/result/shop.example", "comment #9", outcome="not fetched")]
    without = render.comment_markdown(item, [], None, None, [])
    assert "- Scanner page, which the bot does not fetch. This run has no VirusTotal lookup of its own: `https://scan.example/result/shop.example`" in without
    assert "is the scanner evidence in this report" not in without
    item.virustotal = [VirusTotal("shop.example", True, total=92, last_analysis=date(2031, 4, 10))]
    assert "- Scanner page, not fetched because the bot's own VirusTotal lookup is the scanner evidence in this report: `https://scan.example/" in render.comment_markdown(item, [], None, None, [])
    item.virustotal = [VirusTotal("shop.example", False, error="HTTP 500")]
    assert "This run has no VirusTotal lookup of its own" in render.comment_markdown(item, [], None, None, [])


def test_grouped_lines_agree_in_number_with_what_they_list() -> None:
    item = allowed_but_published()
    item.virustotal = [VirusTotal("shop.example", True, total=92, last_analysis=date(2031, 4, 10))]
    item.materials = [
        Material("scanner", "https://scan.example/one", "comment #9", outcome="not fetched"),
        Material("scanner", "https://scan.example/two", "comment #9", outcome="not fetched"),
        Material("list download", "https://lists.example/all.txt", "issue body", outcome="not fetched"),
    ]
    report = render.comment_markdown(item, [], None, None, [])
    assert "- Scanner pages, not fetched because the bot's own VirusTotal lookup is the scanner evidence in this report: `https://scan.example/one`, `https://scan.example/two`" in report
    assert "- List download, not fetched because the published-list check in this report covers it: `https://lists.example/all.txt`" in report
    item.materials.append(Material("list download", "https://lists.example/nsfw.txt", "issue body", outcome="not fetched"))
    assert "- List downloads, not fetched because the published-list check in this report covers them: `https://lists.example/all.txt`, `https://lists.example/nsfw.txt`" in render.comment_markdown(item, [], None, None, [])
    assert "<summary>Referenced materials (4 links)</summary>" in render.comment_markdown(item, [], None, None, [])


def test_history_and_labels_are_collapsed_and_a_single_run_shows_no_history() -> None:
    item = allowed_but_published()
    single = render.comment_markdown(item, [], None, None, [], ["2031-04-11: first triage, with no AI view."])
    assert "Triage history" not in single and "first triage" not in single
    labelled = render.comment_markdown(item, [], None, None, ["impact: low: the AI's estimate"], ["2031-04-11: first triage, with no AI view."])
    assert "<summary>Labels set by the AI in this run</summary>" in labelled and "- impact: low: the AI's estimate" in labelled
    both = render.comment_markdown(item, [], None, None, ["needs info: fictional"], ["2031-04-10: first triage, with no AI view.", "2031-04-11: re-run after a manual request, with no AI view."])
    assert both.index("<summary>Triage history (2 runs)</summary>") < both.index("- 2031-04-10: first triage") < both.index("#### Labels set by the AI")


def test_links_that_cannot_help_the_reader_are_left_out() -> None:
    item = allowed_but_published()
    item.request.body = "See https://router.example/admin/lists?id=21 and https://shop.example/checkout and https://docs.example/guide"
    item.materials = [
        Material("corroboration", "https://router.example/admin/lists?id=21", "issue body", error=NON_PUBLIC_DESTINATION, outcome="unavailable"),
        Material("link", "https://shop.example/checkout", "issue body"),
        Material("link", "https://github.com/Acme/other/issues/24", "comment #10"),
        Material("corroboration", "https://docs.example/guide", "issue body", 200, error="response exceeds byte or time limit", outcome="unavailable"),
    ]
    report = render.comment_markdown(item, [], None, None, [])
    assert "router.example" not in report and "shop.example/checkout" not in report and "non-public" not in report
    assert "<summary>Referenced materials (2 links)</summary>" in report
    assert "- `https://github.com/Acme/other/issues/24` (comment 10): not read, because it is an issue in another repository" in report
    assert "- `https://docs.example/guide` (issue body): not read, because the answer was larger or slower than the bot allows" in report
    facts = {observation.id: observation for observation in observations.collect(item, date(2031, 4, 11))}
    assert "router.example" in facts["material.0"].fact and facts["material.0"].public_fact() == ""
    assert facts["material.3"].public_fact() != ""
    assert not any(observation.id.startswith("link.") for observation in facts.values())
    only_hidden = allowed_but_published()
    only_hidden.materials = item.materials[:2]
    assert "Referenced materials" not in render.comment_markdown(only_hidden, [], None, None, [])


def test_quoted_file_lines_keep_their_pipes_in_a_code_span() -> None:
    item = allowed_but_published()
    item.materials = [
        Material("corroboration", "https://github.com/Acme/lists/blob/abc1234567/blocklists.conf", "issue body", 200, inspected=True, outcome="inspected",
                 text="Linked line 55 of blocklists.conf at abc1234567 reads: https://feeds.example/noisy.txt / noisy_feed / malicious.",
                 quote_lead="line 55 of blocklists.conf at abc1234567", quote=("https://feeds.example/noisy.txt|noisy_feed|malicious",)),
        Material("corroboration", "https://github.com/Acme/lists/blob/abc1234567/custom.txt", "comment #9", 200, inspected=True, outcome="inspected",
                 text="Linked lines 3 to 7 of custom.txt at abc1234567.", quote_lead="lines 3 to 7 of custom.txt at abc1234567",
                 quote=("a.example", "b`.example", "c.example", "d.example", "e.example")),
    ]
    report = render.comment_markdown(item, [], None, None, [])
    assert ("- `https://github.com/Acme/lists/blob/abc1234567/blocklists.conf` (issue body): line 55 of blocklists.conf at abc1234567 reads "
            "`https://feeds.example/noisy.txt|noisy_feed|malicious`") in report
    assert " / noisy_feed / " not in report
    assert "(comment 9): lines 3 to 7 of custom.txt at abc1234567 read `a.example` and `b.example` and `c.example`, and 2 more lines" in report


class RecordingDiscord:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any], bool]] = []

    def send(self, text: str, embed: dict[str, Any], png: bytes | None = None, ping: bool = True) -> None:
        self.sent.append((text, embed, ping))


class FakeGitHub:
    def upsert_report(self, number: int, body: str) -> str:
        return f"https://example.com/issues/{number}#report"


def sent_text(lead: str, text: str | None = None, rerun: bool = False) -> str:
    discord, github = RecordingDiscord(), FakeGitHub()
    options = argparse.Namespace(dry_run=False, rerun=rerun, no_ai=True, out="unused")
    target: Any = discord
    client: Any = github
    assert cli.deliver(client, target, options, 7, "report", {"title": "#7 False positive: shop.example"}, None, LabelPlan(), text, None, None, lead) == 0
    [(content, _, ping)] = discord.sent
    assert ping is True
    return content


def test_verdict_line_states_the_request_the_listing_and_the_next_step() -> None:
    found = verdict.build(allowed_but_published(), [])
    assert found.line() == (
        f"Allow `shop.example` (false positive report). {SUMMARY} "
        "Suggested next step: reply that the entry leaves at the next weekly build, and close."
    )
    blocked = verdict.build(allowed_but_published("block"), [])
    assert blocked.line().startswith("Block `shop.example` as advertising. Already blocked: noisy_feed list shop.example")
    bare = Evidence(IssueRequest(7, "allow", "Acme shop", "alex-example", "", "shop.example", "shop.example"), "shop.example", "shop.example")
    assert verdict.build(bare, []).line() == "Allow `shop.example` (false positive report)."


def test_discord_message_leads_with_the_verdict_line_and_keeps_its_own_text() -> None:
    lead = verdict.build(allowed_but_published(), []).line()
    assert sent_text(lead) == f"{lead}\nNew issue needs your review."
    assert sent_text(lead, rerun=True) == f"{lead}\nTriage ran again on an issue."
    rerun_text = "Re-triaged after new comments from Alex. The AI view suggested decline."
    assert sent_text(lead, rerun_text, rerun=True) == f"{lead}\n{rerun_text}"
    assert sent_text("") == "New issue needs your review."


def test_discord_lead_is_capped_below_the_message_limit() -> None:
    content = sent_text("Allow `shop.example` (false positive report). " + "x" * 5000)
    assert len(content) <= cli.DISCORD_LEAD_LIMIT + len("\nNew issue needs your review.") < 2000
    assert content.endswith("\nNew issue needs your review.")


def test_reporter_signals_stay_in_the_private_discord_field() -> None:
    item = allowed_but_published()
    item.reporter = Reporter("alex-example", date(2031, 4, 1), 3, 12, ["Acme/other#24: shop.example"])
    report = render.comment_markdown(item, [], None, None, [])
    line = verdict.build(item, []).line()
    for private in ("alex-example", "days old", "public repos", "followers", "Acme/other#24", "filed elsewhere"):
        assert private not in report and private not in line
    embed = triage_embed(item, None, "https://example.com/issues/7", date(2031, 4, 11))
    private_field = next(field for field in embed["fields"] if field["name"] == "Reporter (private)")
    assert "alex-example: account 10 days old, 3 public repos, 12 followers" in private_field["value"]
    assert "Acme/other#24: shop.example" in private_field["value"]

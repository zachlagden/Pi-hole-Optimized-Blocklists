import asyncio
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from triage import buildcheck, render, sources, verdict, watch
from triage.coverage import active_custom_matches, build_coverage, custom_wildcards, overridden_above
from triage.demotion import regex_tails, wildcard_override
from triage.evidence import Evidence
from triage.issue_form import IssueRequest
from triage.listing import CLEAR, LEAVING, LISTED, listing_status
from triage.listparse import BadFilter, Entry, FeedException, parent_domains, parse_line
from triage.published import Published, PublishedList, search_published
from triage.repo_state import custom_matches, custom_matches_text
from triage.sources import Source, SourceResult, apply_whitelist

REPO = Path(__file__).resolve().parents[3]
HEADER = "# Pi-hole Master Blocklist\n# Last updated: 2026-12-20 03:53:44\n# Total domains: 6\n\n"
RULE = "# " + "=" * 76
WHITELIST = f"""# Whitelist
# Last Updated: 01/01/2026 - Initial
{RULE}
# STREAMING
{RULE}
cws.conviva.com
pings.conviva.com
*.wild.example
/^only\\.host\\.example$/
/^v[0-9]+\\.events\\.data\\.vendor\\.example$/
/(\\.|^)short\\.example$/

{RULE}
# REPORTED FALSE POSITIVES
{RULE}
# Acme player. (#11, PR #12)
player.cdn.example
"""


def abp(name: str, category: str = "comprehensive") -> Source:
    return Source(f"https://feeds.example/{name}.txt", name, category, True)


def flat(name: str, category: str = "advertising") -> Source:
    return Source(f"https://feeds.example/{name}.txt", name, category, False)


def scan(source: Source, body: str, targets: set[str]) -> SourceResult:
    async def run() -> SourceResult:
        transport = httpx.MockTransport(lambda request: httpx.Response(200, text=body))
        async with httpx.AsyncClient(transport=transport) as client:
            return await sources._scan(client, source, targets)

    return asyncio.run(run())


def write(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# Pi-hole Blocklist\n# Last updated: x\n# Total domains: {len(lines)}\n\n" + "\n".join(lines) + "\n")
    return path


def test_parent_domains_stop_above_the_public_suffix_label() -> None:
    assert parent_domains("a.b.example.com") == ["b.example.com", "example.com"]
    assert parent_domains("example.com") == []


def test_parse_line_follows_the_optimizer_rule_syntax() -> None:
    assert parse_line("||ads.example^", True) == Entry("ads.example", True)
    assert parse_line("||ads.example^", False) == Entry("ads.example", False)
    assert parse_line("||ads.example^$important", True) == Entry("ads.example", True, important=True)
    assert parse_line("||ads.example^$dnstype=A", True) is None
    assert parse_line("||ads.example^$third-party", True) is None
    assert parse_line("||ads.example^$badfilter", True) == BadFilter("||ads.example^")
    assert parse_line("ads.example$badfilter", True) == BadFilter("ads.example")
    assert parse_line("@@||cdn.example^", True) == FeedException("cdn.example")
    assert parse_line("@@||cdn.example^|", True) == FeedException("cdn.example")
    assert parse_line("@@||cdn.example^$important", True) == FeedException("cdn.example", important=True)
    assert parse_line("@@||cdn.example^$client=x", True) is None
    assert parse_line("/^ads[0-9]\\.example$/", True) is None
    assert parse_line("0.0.0.0 192.168.10.20", True) is None
    assert parse_line("192.168.10.20", True) is None


def test_abp_feed_wildcard_covers_a_host_and_a_flattened_feed_does_not() -> None:
    body = "! Title: feed\n||2mdn.net^\n||unrelated.example^\n"
    targets = {"ad.2mdn.net", "2mdn.net"}
    flagged = scan(abp("hagezi_pro"), body, targets)
    assert flagged.entries == [Entry("2mdn.net", True)]
    assert flagged.blocks("ad.2mdn.net") and flagged.blocks("2mdn.net") and not flagged.blocks("x2mdn.net")
    flattened = scan(flat("oisd_big", "comprehensive"), body, targets)
    assert flattened.entries == [Entry("2mdn.net", False)]
    assert flattened.blocks("2mdn.net") and not flattened.blocks("ad.2mdn.net")


def test_scan_skips_modifier_rules_and_rules_a_badfilter_disables() -> None:
    body = "||pl.example^$badfilter\n||links.example^\n||links.example^$badfilter\n||dns.example^$dnstype=A\n||kept.example^$important\n"
    targets = {"pl.example", "links.example", "dns.example", "kept.example"}
    result = scan(flat("adguard_dns"), body, targets)
    assert result.entries == [Entry("kept.example", False, important=True)]


def test_abp_feed_honours_its_own_exceptions_and_a_flattened_feed_ignores_them() -> None:
    body = "||example.com^\n||ads.cdn.example.com^\nads.example.com\n@@||cdn.example.com^\n"
    targets = {"example.com", "ads.example.com", "ads.cdn.example.com", "cdn.example.com"}
    result = scan(abp("flagged"), body, targets)
    assert result.entries == [Entry("example.com", False), Entry("ads.example.com", False)]
    assert result.blocks("example.com") and result.blocks("ads.example.com")
    assert not result.blocks("cdn.example.com") and not result.blocks("other.example.com")
    ignored = scan(flat("flattened"), body, targets)
    assert Entry("ads.cdn.example.com", False) in ignored.entries


def test_important_block_outranks_a_plain_exception() -> None:
    body = "||ads.example.com^$important\n||soft.example.com^\n@@||example.com^\n"
    result = scan(abp("flagged"), body, {"ads.example.com", "soft.example.com", "example.com"})
    assert result.entries == [Entry("ads.example.com", True, important=True)]


def test_scan_records_listed_hosts_under_a_target() -> None:
    body = "||conviva.com^\n0.0.0.0 cws.conviva.com\n0.0.0.0 cws-eu.conviva.com\n0.0.0.0 conviva.com.evil.example\n"
    result = scan(abp("hagezi_pro"), body, {"player.conviva.com", "conviva.com"})
    assert result.entries == [Entry("conviva.com", True)]
    assert result.listed_under == {"cws.conviva.com", "cws-eu.conviva.com"}


@pytest.mark.parametrize(("wildcard", "entry"), [
    ("conviva.com", "cws.conviva.com"),
    ("wild.example", "*.wild.example"),
    ("host.example", "/^only\\.host\\.example$/"),
    ("only.host.example", "/^only\\.host\\.example$/"),
    ("data.vendor.example", "/^v[0-9]+\\.events\\.data\\.vendor\\.example$/"),
    ("events.data.vendor.example", "/^v[0-9]+\\.events\\.data\\.vendor\\.example$/"),
    ("short.example", "/(\\.|^)short\\.example$/"),
    ("cdn.example", "player.cdn.example"),
    ("2mdn.net", None),
    ("x.only.host.example", None),
    ("other.events.data.vendor.example", None),
    ("notconviva.com", None),
])
def test_whitelist_entries_that_stop_a_wildcard_from_covering_subdomains(wildcard: str, entry: str | None) -> None:
    assert wildcard_override(wildcard, WHITELIST) == entry


def test_open_ended_pattern_protects_only_listed_hosts() -> None:
    whitelist = "/^track[0-9]\\./\nads.*\n"
    assert regex_tails("^track[0-9]\\.") is None
    assert wildcard_override("vendor.example", whitelist) is None
    assert wildcard_override("vendor.example", whitelist, {"track1.vendor.example"}) == "/^track[0-9]\\./"
    assert wildcard_override("other.example", whitelist, {"track1.vendor.example"}) is None


def test_regex_tails_name_the_fixed_domain_or_report_none() -> None:
    assert regex_tails("[a-z]\\.thumbs\\.redditmedia\\.com$") == (".thumbs.redditmedia.com",)
    assert regex_tails("(\\.|^)redd\\.it$") == ("redd.it",)
    assert regex_tails("^((www|web)\\.)?whatsapp\\.(com|net)$") == ("whatsapp.com", "whatsapp.net")
    assert regex_tails("^a\\.example\\.com$|^b\\.example\\.net$") == ("a.example.com", "b.example.net")
    assert regex_tails("[a-z]\\.thumbs\\.redditmedia\\.com") is None
    assert regex_tails("^track.*\\.com$") is None
    assert regex_tails("^a\\.example\\.com$|^track") is None
    assert regex_tails("^ads\\..*$") is None


def conviva_results() -> list[SourceResult]:
    wide = SourceResult(abp("hagezi_pro"), [Entry("conviva.com", True)], listed_under={"cws.conviva.com", "cws-eu.conviva.com"})
    listed = SourceResult(flat("adguard_dns"), [Entry("cws-eu.conviva.com", False)])
    return [wide, listed]


def test_whitelisted_host_demotes_the_wildcard_above_it() -> None:
    results = conviva_results()
    assert results[0].blocks("player.conviva.com")
    assert apply_whitelist(results, WHITELIST) == {"conviva.com": "cws.conviva.com"}
    wide, listed = results
    assert wide.overridden == {"conviva.com": "cws.conviva.com"} and listed.overridden == {}
    assert wide.blocks("conviva.com")
    assert not wide.blocks("player.conviva.com") and not wide.blocks("cws.conviva.com")
    assert listed.blocks("cws-eu.conviva.com") and not wide.blocks("cws-eu.conviva.com")


def test_wildcard_without_a_whitelisted_host_keeps_covering() -> None:
    results = [SourceResult(abp("hagezi_pro"), [Entry("2mdn.net", True)], listed_under={"ad.2mdn.net"})]
    assert apply_whitelist(results, WHITELIST) == {}
    assert results[0].blocks("ad.2mdn.net") and results[0].blocks("2mdn.net")


def test_coverage_after_demotion_keeps_the_parent_and_listed_hosts_only() -> None:
    results = conviva_results()
    apply_whitelist(results, WHITELIST)
    unlisted = build_coverage("player.conviva.com", results, [], [])
    assert unlisted.blocked_in == [] and unlisted.sources == []
    parent = build_coverage("conviva.com", results, [], [])
    assert parent.blocked_in == ["all_domains.txt", "comprehensive.txt"] and parent.sources == ["hagezi_pro"]
    listed = build_coverage("cws-eu.conviva.com", results, [], [])
    assert listed.blocked_in == ["advertising.txt", "all_domains.txt"] and listed.sources == ["adguard_dns"]
    assert overridden_above("player.conviva.com", results[0].overridden) == {"conviva.com": "cws.conviva.com"}
    assert overridden_above("conviva.com", results[0].overridden) == {}


def test_coverage_of_a_host_under_a_feed_wildcard_and_of_the_wildcards_own_domain() -> None:
    results = [SourceResult(abp("hagezi_pro"), [Entry("2mdn.net", True)]), SourceResult(flat("pgl_yoyo"), [Entry("2mdn.net", False)])]
    apply_whitelist(results, WHITELIST)
    host = build_coverage("ad.2mdn.net", results, [], [])
    assert host.by_list["comprehensive.txt"] == ["hagezi_pro"] and host.by_list["advertising.txt"] == []
    assert host.blocked_in == ["all_domains.txt", "comprehensive.txt"]
    own = build_coverage("2mdn.net", results, [], [])
    assert own.blocked_in == ["advertising.txt", "all_domains.txt", "comprehensive.txt"]
    assert own.sources == ["pgl_yoyo", "hagezi_pro"]


def test_custom_wildcard_published_today_covers_its_subdomains() -> None:
    matches = custom_matches(REPO, "events.appsflyersdk.com")
    assert [(match.path, match.entry, match.how) for match in matches] == [
        ("custom/tracking.txt", "||appsflyersdk.com^", "parent appsflyersdk.com with subdomains"),
    ]
    assert custom_wildcards(matches) == {"appsflyersdk.com"}
    whitelist = (REPO / "whitelist.txt").read_text()
    overridden = apply_whitelist([], whitelist, custom_wildcards(matches))
    assert overridden == {} and active_custom_matches(matches, overridden) == matches
    coverage = build_coverage("events.appsflyersdk.com", [], matches, [])
    assert coverage.blocked_in == ["all_domains.txt", "tracking.txt"]


def test_custom_wildcard_is_dropped_when_the_whitelist_allows_a_host_under_it() -> None:
    files = {"custom/tracking.txt": "||conviva.com^\nexact.conviva.com\n"}
    matches = custom_matches_text(files, "player.conviva.com")
    overridden = apply_whitelist([], WHITELIST, custom_wildcards(matches))
    assert overridden == {"conviva.com": "cws.conviva.com"}
    assert active_custom_matches(matches, overridden) == []
    own = custom_matches_text(files, "conviva.com")
    assert active_custom_matches(own, overridden) == own


def evidence(domain: str, kind: str, results: list[SourceResult], found: dict[str, str] | None = None) -> Evidence:
    request = IssueRequest(300, kind, "[Report]", "Alex", "", domain, domain, category="tracking")
    item = Evidence(request, domain, "conviva.com")
    item.sources = results
    overridden = apply_whitelist(results, WHITELIST)
    item.overridden = overridden_above(domain, overridden)
    item.coverage = build_coverage(domain, results, [], [])
    hits = found or {}
    item.published = Published([
        PublishedList("all_domains.txt", set(hits), "2026-12-20", None, {name: wildcard for name, wildcard in hits.items() if wildcard}),
        PublishedList("nsfw.txt", set(), "2026-12-20"),
    ])
    return item


def test_listing_explains_a_demoted_wildcard_above_an_unlisted_host() -> None:
    status = listing_status(evidence("player.conviva.com", "allow", conviva_results()))
    assert status is not None and status.state == CLEAR
    assert status.summary == (
        "Not blocked by this project now: no feed or custom list has player.conviva.com now, and it is not in the lists "
        "published on 2026-12-20. A Pi-hole that still blocks it holds an older copy of the list. `||conviva.com^` above it "
        "does not block it, because whitelist.txt has `cws.conviva.com` and the build keeps a wildcard from covering a host "
        "the whitelist allows."
    )
    blocked = listing_status(evidence("player.conviva.com", "block", conviva_results()))
    assert blocked is not None and blocked.state == CLEAR and "`||conviva.com^` above it does not block it" in blocked.summary


def test_listing_keeps_the_demoted_parent_and_its_listed_hosts_listed() -> None:
    parent = listing_status(evidence("conviva.com", "allow", conviva_results(), {"conviva.com": ""}))
    assert parent is not None and parent.state == LISTED and parent.feeds == ("hagezi_pro",)
    assert "it is in all_domains.txt in the lists" in parent.summary and "does not block it" not in parent.summary
    listed = listing_status(evidence("cws-eu.conviva.com", "allow", conviva_results(), {"cws-eu.conviva.com": ""}))
    assert listed is not None and listed.state == LISTED and listed.feeds == ("adguard_dns",)


def test_listing_names_the_published_wildcard_that_covers_a_host() -> None:
    results = [SourceResult(abp("hagezi_pro"), [Entry("2mdn.net", True)])]
    status = listing_status(evidence("ad.2mdn.net", "allow", results, {"ad.2mdn.net": "2mdn.net"}))
    assert status is not None and status.state == LISTED
    assert status.summary == (
        "Still listed: hagezi_pro list ad.2mdn.net, and it is in all_domains.txt (under `||2mdn.net^`) in the lists "
        "published on 2026-12-20."
    )
    leaving = listing_status(evidence("ad.2mdn.net", "allow", [SourceResult(abp("hagezi_pro"))], {"ad.2mdn.net": "2mdn.net"}))
    assert leaving is not None and leaving.state == LEAVING
    assert "it is still in all_domains.txt (under `||2mdn.net^`)" in leaving.summary


def test_the_report_and_the_discord_lead_print_wildcard_entries_exactly() -> None:
    results = [SourceResult(abp("hagezi_pro"), [Entry("2mdn.net", True)])]
    covered = evidence("ad.2mdn.net", "allow", results, {"ad.2mdn.net": "2mdn.net"})
    listing = "Still listed: hagezi_pro list ad.2mdn.net, and it is in all_domains.txt (under `||2mdn.net^`) in the lists published on 2026-12-20."
    assert f"- **Listing status:** {listing}\n" in render.comment_markdown(covered, [], None, None, [])
    assert verdict.build(covered, []).line() == f"Allow `ad.2mdn.net` (false positive report). {listing}"
    demoted = evidence("player.conviva.com", "allow", conviva_results())
    report = render.comment_markdown(demoted, [], None, None, [])
    status = next(line for line in report.splitlines() if line.startswith("- **Listing status:**"))
    assert "`||conviva.com^` above it does not block it, because whitelist.txt has `cws.conviva.com` and" in status
    assert " conviva.com^" not in status


def chunks(body: bytes, size: int) -> Iterator[bytes]:
    for start in range(0, len(body), size):
        yield body[start:start + size]


def published_lists(all_domains: str, size: int) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        body = all_domains if request.url.path.endswith("/all_domains.txt") else HEADER
        return httpx.Response(200, content=chunks(body.encode(), size))

    return handler


@pytest.mark.parametrize("size", [5, 64, 4096])
def test_published_search_finds_hosts_under_wildcards(size: int) -> None:
    body = HEADER + "0.0.0.0 conviva.com\n0.0.0.0 cws-eu.conviva.com\n||2mdn.net^\n||appsflyersdk.com^\n0.0.0.0 x2mdn.net\n||sub.deep.example^\n"
    wanted = {"ad.2mdn.net", "2mdn.net", "conviva.com", "player.conviva.com", "a.b.appsflyersdk.com", "deep.example", "not2mdn.net"}
    with httpx.Client(transport=httpx.MockTransport(published_lists(body, size))) as client:
        found = search_published(wanted, client)
    master = found.lists[0]
    assert master.found == {"ad.2mdn.net", "2mdn.net", "conviva.com", "a.b.appsflyersdk.com"}
    assert master.wildcards == {"ad.2mdn.net": "2mdn.net", "2mdn.net": "2mdn.net", "a.b.appsflyersdk.com": "appsflyersdk.com"}
    assert found.contains("ad.2mdn.net") is True and found.lists_with("ad.2mdn.net") == ["all_domains.txt"]
    assert found.covering("ad.2mdn.net") == {"all_domains.txt": "2mdn.net"}
    assert found.covering("conviva.com") == {} and found.contains("conviva.com") is True
    assert found.contains("player.conviva.com") is False and found.contains("deep.example") is False
    assert found.contains("not2mdn.net") is False
    assert master.described("ad.2mdn.net") == "ad.2mdn.net (under `||2mdn.net^`)"
    assert master.described("2mdn.net") == "2mdn.net (as `||2mdn.net^`)" and master.described("conviva.com") == "conviva.com"


def test_published_search_reads_a_wildcard_on_the_last_line_without_a_newline() -> None:
    body = HEADER + "0.0.0.0 first.example\n||2mdn.net^"
    with httpx.Client(transport=httpx.MockTransport(published_lists(body, 9))) as client:
        found = search_published({"ad.2mdn.net"}, client)
    assert found.covering("ad.2mdn.net") == {"all_domains.txt": "2mdn.net"}


def test_covered_in_reads_exact_entries_own_wildcards_and_parent_wildcards(tmp_path: Path) -> None:
    path = write(tmp_path / "all_domains.txt", [
        "||2mdn.net^", "0.0.0.0 conviva.com", "0.0.0.0 cws-eu.conviva.com", "||appsflyersdk.com^", "0.0.0.0 both.example", "||both.example^",
    ])
    candidates = {"2mdn.net", "www.2mdn.net", "ad.2mdn.net", "conviva.com", "www.conviva.com", "both.example", "appsflyersdk.com", "absent.example"}
    assert buildcheck.covered_in(path, candidates) == {
        "2mdn.net": "2mdn.net", "www.2mdn.net": "2mdn.net", "ad.2mdn.net": "2mdn.net", "conviva.com": "",
        "both.example": "both.example", "appsflyersdk.com": "appsflyersdk.com",
    }
    assert buildcheck.domains_in(path, {"www.2mdn.net", "www.conviva.com"}) == {"www.2mdn.net"}
    assert buildcheck.covered_in(tmp_path / "missing.txt", candidates) == {}


def flagged_build(tmp_path: Path) -> tuple[Path, Path, Path]:
    old, new, base = tmp_path / "old", tmp_path / "new", tmp_path / "base"
    write(old / "all_domains.txt", [
        "0.0.0.0 2mdn.net", "0.0.0.0 conviva.com", "0.0.0.0 cws-eu.conviva.com", "0.0.0.0 www.tracker.example",
        "0.0.0.0 tracker.example", "||appsflyersdk.com^",
    ])
    write(new / "all_domains.txt", [
        "||2mdn.net^", "0.0.0.0 conviva.com", "0.0.0.0 cws-eu.conviva.com", "||tracker.example^", "||appsflyersdk.com^",
        "||shop.example^", "||hosting.example^", "0.0.0.0 plain.example",
    ])
    write(base / "comprehensive" / "hagezi_pro.txt", ["||2mdn.net^", "||conviva.com^", "||tracker.example^", "||shop.example^", "||hosting.example^"])
    write(base / "comprehensive" / "oisd_big.txt", ["||2mdn.net^", "||tracker.example^"])
    write(base / "advertising" / "pgl_yoyo.txt", ["0.0.0.0 2mdn.net", "0.0.0.0 conviva.com", "0.0.0.0 plain.example"])
    write(base / "tracking" / "custom_tracking.txt", ["||appsflyersdk.com^"])
    return old, new, base


RANKS = {
    "2mdn.net": 109, "conviva.com": 900, "tracker.example": 40, "appsflyersdk.com": 300, "shop.example": 20,
    "site.hosting.example": 70, "plain.example": 60, "rare.example": 500_000,
}


def test_popular_changes_separate_new_covered_and_widened(tmp_path: Path) -> None:
    old, new, base = flagged_build(tmp_path)
    blocks, widened = buildcheck.popular_changes(old, new, base, RANKS)
    assert [(block.domain, block.kind, block.wildcard, block.covers, block.sources) for block in blocks] == [
        ("shop.example", buildcheck.NEW, "shop.example", ["www.shop.example"], ["hagezi_pro"]),
        ("plain.example", buildcheck.NEW, "", [], ["pgl_yoyo"]),
        ("site.hosting.example", buildcheck.COVERED, "hosting.example", [], ["hagezi_pro"]),
        ("www.site.hosting.example", buildcheck.COVERED, "hosting.example", [], ["hagezi_pro"]),
    ]
    assert [(block.domain, block.covers, block.sources) for block in widened] == [
        ("tracker.example", [], ["hagezi_pro", "oisd_big"]),
        ("2mdn.net", ["www.2mdn.net"], ["hagezi_pro", "oisd_big"]),
    ]
    assert buildcheck.new_popular_blocks(old, new, base, RANKS) == blocks


def test_demoted_wildcard_and_an_unchanged_custom_wildcard_are_not_findings(tmp_path: Path) -> None:
    old, new, base = flagged_build(tmp_path)
    blocks, widened = buildcheck.popular_changes(old, new, base, RANKS)
    names = {block.domain for block in blocks + widened}
    assert "conviva.com" not in names and "www.conviva.com" not in names
    assert "appsflyersdk.com" not in names and "www.appsflyersdk.com" not in names


def test_summary_names_wildcards_and_counts_widened_domains(tmp_path: Path) -> None:
    old, new, base = flagged_build(tmp_path)
    blocks, widened = buildcheck.popular_changes(old, new, base, RANKS)
    report = buildcheck.BuildReport(1000, 1001, [], blocks, {}, widened=widened)
    lines = buildcheck.summary(report).splitlines()
    assert "- shop.example (#20) in all_domains.txt as ||shop.example^, which also blocks www.shop.example, from hagezi_pro" in lines
    assert "- plain.example (#60) in all_domains.txt, from pgl_yoyo" in lines
    assert "- site.hosting.example (#70) in all_domains.txt under ||hosting.example^, from hagezi_pro" in lines
    assert lines[-3:] == [
        "Widened from an exact entry to a wildcard, so subdomains are now blocked too: 2 popular domains (hagezi_pro 2, oisd_big 2).",
        "Highest ranked: tracker.example (#40), 2mdn.net (#109).",
        "For 1 of them a popular host under the domain, such as its www name, was not blocked before.",
    ]
    assert report.needs_attention and [block.domain for block in report.single_source] == [block.domain for block in blocks]


def test_widening_alone_is_reported_without_a_ping_and_capped() -> None:
    widened = [
        buildcheck.NewBlock(f"tracker{index}.example", index + 1, ["all_domains.txt"], ["hagezi_pro"], kind=buildcheck.WIDENED, wildcard=f"tracker{index}.example")
        for index in range(3630)
    ]
    report = buildcheck.BuildReport(1000, 990, [], [], {}, widened=widened)
    text = buildcheck.summary(report)
    assert not report.needs_attention and report.single_source == []
    assert "3,630 popular domains (hagezi_pro 3,630)." in text
    assert "tracker9.example (#10) and 3,620 more." in text and "tracker10.example" not in text
    assert len(text) < 1000 and text.endswith("No feed problems, and nothing that looks like a new false positive.")


def test_single_feed_groups_are_capped_with_a_count() -> None:
    blocks = [buildcheck.NewBlock(f"site{index}.example", index + 1, ["all_domains.txt"], ["hagezi_pro"]) for index in range(40)]
    lines = buildcheck.summary(buildcheck.BuildReport(1000, 1040, [], blocks, {})).splitlines()
    assert "- site24.example (#25) in all_domains.txt, from hagezi_pro" in lines and "- and 15 more" in lines
    assert not any(line.startswith("- site25.example") for line in lines)


def false_positive_repo(root: Path) -> Path:
    root.mkdir()
    (root / "whitelist.txt").write_text(WHITELIST + "\n# Acme shop. (#13, PR #14)\nshop.vendor.example\n\n# Acme pay. (#15, PR #16)\n/^pay\\.vendor\\.example$/\n")
    (root / "blocklists.conf").write_text(
        "https://feeds.example/wide.txt|wide_feed|comprehensive|abp\nhttps://feeds.example/flat.txt|flat_feed|advertising\n"
    )
    return root


def test_weekly_false_positive_count_includes_hosts_a_feed_wildcard_covers(tmp_path: Path) -> None:
    repo = false_positive_repo(tmp_path / "repo")
    base = tmp_path / "base"
    write(base / "comprehensive" / "wide_feed.txt", ["||vendor.example^", "||cdn.example^"])
    write(base / "advertising" / "flat_feed.txt", ["0.0.0.0 vendor.example", "0.0.0.0 cdn.example"])
    assert buildcheck.false_positives_per_feed(repo, base) == {"wide_feed": 3}


def test_scorecard_counts_hosts_a_feed_wildcard_covers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = false_positive_repo(tmp_path / "repo")

    def fake_scan(sources_: list[Source], targets: set[str]) -> list[SourceResult]:
        assert {"shop.vendor.example", "vendor.example", "player.cdn.example", "cdn.example"} <= targets
        return [
            SourceResult(sources_[0], [Entry("vendor.example", True), Entry("cdn.example", True)]),
            SourceResult(sources_[1], [Entry("vendor.example", False), Entry("cdn.example", False)]),
        ]

    monkeypatch.setattr(watch, "scan_sources", fake_scan)
    lines = watch.scorecard(repo).text.splitlines()
    assert lines[0] == "Of 3 whitelisted false-positive reports, these feeds still list domains from some:"
    assert lines[1] == "- wide_feed: 3 reports (pay.vendor.example, player.cdn.example, shop.vendor.example)"
    assert len(lines) == 3 and "wide_feed reached 3+" in lines[2]

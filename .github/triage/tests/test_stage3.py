from pathlib import Path

import pytest

from triage import buildcheck, policy, watch
from triage.listparse import Entry
from triage.sources import Source, SourceResult

REPO = Path(__file__).resolve().parents[3]
RULE = "# " + "=" * 76
WHITELIST = f"""{RULE}
# GOOGLE SERVICES
{RULE}
clients.example

{RULE}
# REPORTED FALSE POSITIVES
{RULE}
# Domains reported by users as incorrectly blocked by upstream sources.

# Acme shop. Only Noisy Feed lists it. (#11, PR #12)
shop.example

# Acme storage hosts, second report after shop.example (#11). Flagged only by
# Noisy Feed. (#13, PR #14)
one.storage.example
two.storage.example

# Acme University. Noisy Feed blocks the whole domain. (maintainer review, PR #15)
/^uni\\.example$/

# Acme news. Listed only by Quiet Feed. (reported in PR #16)
news.example

# Acme tools, subdomains only. (#17, PR #18)
*.tools.example
/(\\.|^)pattern\\.example$/

{RULE}
# REGEX PATTERNS
{RULE}
/^regex\\.example$/
"""
CONF = """https://feeds.example/noisy.txt|noisy_feed|malicious
https://feeds.example/quiet.txt|quiet_feed|advertising
https://feeds.example/clean.txt|clean_feed|tracking
https://feeds.example/missing.txt|missing_feed|tracking
https://raw.githubusercontent.com/zachlagden/Pi-hole-Optimized-Blocklists/main/custom/malicious.txt|custom_malicious|malicious|abp
"""


def test_remediation_candidates_match_the_marked_entries_only():
    found = watch.remediation_candidates(REPO)
    assert {"halaalstyle.com", "kfhomeloans.com", "ozkocinsaat.com.tr"} <= set(found)
    assert "ringgo-portal.ink" not in found and "my-ringgo.com" not in found


def test_reported_false_positives_reads_only_that_section():
    reports = watch.reported_false_positives(REPO)
    assert reports["click-tt.de"] == "#83"
    assert reports["chat.z.ai"] == "#54" and reports["genspark.ai"] == "#52"
    assert reports["myaddr.io"] == reports["myaddr.tools"] == reports["myaddr.dev"] == "#84"
    assert "rei.com" in reports and "clients.google.com" not in reports


def test_feed_problems_flag_failed_empty_and_shrunk_feeds():
    counts = {"ok": 1000, "gone": None, "empty": 0, "shrunk": 400, "new": 50}
    previous = {"ok": 1100, "shrunk": 1000}
    problems = {p.name: p.problem for p in buildcheck.feed_problems(counts, previous)}
    assert set(problems) == {"gone", "empty", "shrunk"}
    assert "1,000 to 400" in problems["shrunk"]
    assert buildcheck.next_stats(counts, previous)["gone"] == 0 and buildcheck.next_stats(counts, previous)["shrunk"] == 400


def write(path: Path, total: int, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# Pi-hole Master Blocklist\n# Last updated: x\n# Total domains: {total}\n\n" + "\n".join(lines) + "\n")


def test_new_popular_blocks_and_hold(tmp_path):
    old, new, base = tmp_path / "old", tmp_path / "new", tmp_path / "base"
    write(old / "all_domains.txt", 1000, ["0.0.0.0 ads.example", "0.0.0.0 bank.example"])
    write(new / "all_domains.txt", 850, ["0.0.0.0 ads.example", "0.0.0.0 bank.example", "0.0.0.0 shop.example", "0.0.0.0 www.news.example", "0.0.0.0 cdn.shop.example"])
    write(base / "malicious" / "noisy_feed.txt", 3, ["0.0.0.0 shop.example"])
    ranks = {"bank.example": 10, "shop.example": 20, "news.example": 30, "rare.example": 500_000}
    blocks = buildcheck.new_popular_blocks(old, new, base, ranks)
    assert [(b.domain, b.sources) for b in blocks] == [("shop.example", ["noisy_feed"]), ("www.news.example", [])]
    churn = buildcheck.BuildReport(1000, 850, [], blocks, {})
    assert not churn.hold and churn.big_shrink and churn.needs_attention
    assert "upstream pruning" in buildcheck.summary(churn) and "shop.example (#20)" in buildcheck.summary(churn)
    broken = buildcheck.BuildReport(1000, 850, [buildcheck.FeedProblem("hagezi_pro", "download failed")], [], {})
    assert broken.hold and "Held" in buildcheck.summary(broken)
    assert not buildcheck.BuildReport(1000, 950, [], [], {}).needs_attention
    corroborated = buildcheck.NewBlock("ads.example", 5, ["all_domains.txt"], ["a", "b"])
    quiet = buildcheck.BuildReport(1000, 990, [], [corroborated], {})
    assert not quiet.needs_attention and "likely correct" in buildcheck.summary(quiet)


def test_reviewed_hits_are_grouped_and_only_doubtful_ones_ping():
    fp = buildcheck.NewBlock("uni.example", 50, ["all_domains.txt"], ["hagezi_pro"], "likely_fp", "University homepage")
    fine = buildcheck.NewBlock("ads.example", 60, ["all_domains.txt"], ["hagezi_pro"], "likely_correct", "Ad redirect domain")
    quiet = buildcheck.BuildReport(1000, 995, [], [fine], {})
    assert not quiet.needs_attention
    loud = buildcheck.BuildReport(1000, 995, [], [fine, fp], {})
    text = buildcheck.summary(loud)
    assert loud.needs_attention
    assert text.index("Likely false positives") < text.index("uni.example") < text.index("likely correct") < text.index("ads.example")
    unreviewed = buildcheck.BuildReport(1000, 995, [], [buildcheck.NewBlock("x.example", 70, ["nsfw.txt"], ["oisd_nsfw"])], {})
    assert unreviewed.needs_attention and "Not reviewed" in buildcheck.summary(unreviewed)


def test_visible_text_drops_scripts_and_tags():
    from triage.live import visible_text
    page = b"<html><script>var x=1</script><style>p{}</style><h1>Univ &amp; Co</h1><p>Welcome</p></html>"
    assert visible_text(page) == "Univ & Co Welcome"


def test_healthy_shrink_summary_does_not_claim_publication() -> None:
    report = buildcheck.BuildReport(1000, 850, [], [], {})
    text = buildcheck.summary(report)
    assert "Publication can proceed if the remaining build steps succeed" in text
    assert "Committed" not in text and "published" not in text.lower()


def sample_repo(root: Path) -> Path:
    root.mkdir()
    (root / "whitelist.txt").write_text(WHITELIST)
    (root / "blocklists.conf").write_text(CONF)
    return root


def sample_feeds(base: Path) -> Path:
    write(base / "malicious" / "noisy_feed.txt", 6, [
        "0.0.0.0 shop.example", "0.0.0.0 one.storage.example", "0.0.0.0 two.storage.example", "0.0.0.0 uni.example",
        "0.0.0.0 ads.shop.example", "0.0.0.0 pattern.example",
    ])
    write(base / "advertising" / "quiet_feed.txt", 3, ["0.0.0.0 news.example", "0.0.0.0 shop.example", "0.0.0.0 regex.example"])
    write(base / "tracking" / "clean_feed.txt", 1, ["0.0.0.0 tracker.example"])
    write(base / "malicious" / "custom_malicious.txt", 2, ["||shop.example^", "||news.example^"])
    return base


def test_reported_false_positives_groups_domains_by_report_and_reads_exact_regexes(tmp_path: Path) -> None:
    assert watch.reported_false_positives(sample_repo(tmp_path / "repo")) == {
        "shop.example": "#11",
        "one.storage.example": "#13",
        "two.storage.example": "#13",
        "uni.example": "uni.example",
        "news.example": "news.example",
    }


def test_reported_false_positives_cover_entries_whose_feed_is_named_in_prose() -> None:
    reports = watch.reported_false_positives(REPO)
    one_hosts_lite = ["pubapi.ticketmaster.com", "edhrec-cloudflare.com", "deporvillage.fr", "click-tt.de"]
    assert [reports[domain] for domain in one_hosts_lite] == ["#236", "#239", "deporvillage.fr", "#83"]
    assert reports["fcheats.com"] == "#238"
    assert reports["ulm.ac.id"] == "ulm.ac.id"
    assert not any(name.startswith("/") or "*" in name for name in reports)


def test_reports_per_feed_counts_separate_reports_and_ranks_feeds() -> None:
    reports = {"shop.example": "#11", "one.storage.example": "#13", "two.storage.example": "#13", "news.example": "news.example"}
    listed = {
        "quiet_feed": {"news.example"},
        "clean_feed": set(),
        "noisy_feed": {"shop.example", "one.storage.example", "two.storage.example"},
        "tied_feed": {"shop.example"},
    }
    assert watch.reports_per_feed(reports, listed) == [("noisy_feed", 2), ("quiet_feed", 1), ("tied_feed", 1)]


def test_weekly_false_positive_counts_use_parsed_feed_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, base = sample_repo(tmp_path / "repo"), sample_feeds(tmp_path / "base")
    assert policy.WEEKLY_FALSE_POSITIVE_MIN == 2
    assert buildcheck.false_positives_per_feed(repo, base) == {"noisy_feed": 3, "quiet_feed": 2}
    monkeypatch.setattr(buildcheck, "WEEKLY_FALSE_POSITIVE_MIN", 3)
    assert buildcheck.false_positives_per_feed(repo, base) == {"noisy_feed": 3}
    assert buildcheck.false_positives_per_feed(repo, tmp_path / "no-feeds") == {}


def test_weekly_summary_lists_feeds_with_repeated_false_positives(tmp_path: Path) -> None:
    repo, base = sample_repo(tmp_path / "repo"), sample_feeds(tmp_path / "base")
    old, new = tmp_path / "old", tmp_path / "new"
    write(old / "all_domains.txt", 1000, ["0.0.0.0 ads.example"])
    write(new / "all_domains.txt", 1001, ["0.0.0.0 ads.example"])
    report = buildcheck.check(repo, old, new, base, tmp_path / "feed-stats.json", {})
    assert report.false_positives == {"noisy_feed": 3, "quiet_feed": 2}
    assert not report.hold
    assert [problem.name for problem in report.feed_problems] == ["missing_feed"]
    lines = buildcheck.summary(report).splitlines()
    assert "Whitelisted false positives still listed per feed: noisy_feed 3, quiet_feed 2" in lines
    quiet = buildcheck.BuildReport(1000, 1001, [], [], {}, false_positives={"noisy_feed": 3})
    assert not quiet.needs_attention
    assert buildcheck.summary(quiet).splitlines()[1:] == [
        "Whitelisted false positives still listed per feed: noisy_feed 3",
        "No feed problems, and nothing that looks like a new false positive.",
    ]
    assert "false positives still listed" not in buildcheck.summary(buildcheck.BuildReport(1000, 1001, [], [], {}))


def test_scorecard_and_weekly_summary_share_one_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, base = sample_repo(tmp_path / "repo"), sample_feeds(tmp_path / "base")

    def scan(sources: list[Source], targets: set[str]) -> list[SourceResult]:
        assert targets == {"shop.example", "one.storage.example", "two.storage.example", "storage.example", "uni.example", "news.example"}
        return [
            SourceResult(source, [Entry(domain, False) for domain in sorted(buildcheck.domains_in(base / source.category / f"{source.name}.txt", targets))])
            for source in sources
            if not source.is_repo_custom
        ]

    monkeypatch.setattr(watch, "scan_sources", scan)
    finding = watch.scorecard(repo)
    lines = finding.text.splitlines()
    assert lines[0] == "Of 4 whitelisted false-positive reports, these feeds still list domains from some:"
    assert lines[1] == "- noisy_feed: 3 reports (one.storage.example, shop.example, two.storage.example, uni.example)"
    assert lines[2] == "- quiet_feed: 2 reports (news.example, shop.example)"
    assert lines[3] == "**noisy_feed reached 3+ separate false-positive reports. Consider reviewing or removing.**"
    assert finding.urgent and len(lines) == 4

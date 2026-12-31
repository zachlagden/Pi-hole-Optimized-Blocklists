from pathlib import Path
from typing import cast

import httpx
import pytest

from tests.general_fakes import BUILD, HEADS_UP, MIRROR, MIRROR_URL, OLD, TODAY, GeneralGitHub, Web, list_text, mirrored_pages, repo
from triage import general_facts, general_steps
from triage.general_evidence import GeneralEvidence, gather, named_lists
from triage.general_review import LISTS, OTHER, SOURCE, WEBSITE, View
from triage.github_api import GitHub, Repository
from triage.issue_form import IssueRequest
from triage.source_check import SourceCheck, names_host

LIST_URL = "https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/all_domains.txt"
NAMES = ("pro", "tif", "fake", "roku", "ads")


def request(body: str = HEADS_UP, title: str = "Just a heads up") -> IssueRequest:
    return IssueRequest(7, "other", title, "alex-example", body, "", None)


def collected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pages: dict, body: str = HEADS_UP, missing: bool = True) -> GeneralEvidence:
    Web(monkeypatch, {LIST_URL: "# Last updated: 2031-04-06 01:00:00\n# Total domains: 1000\n0.0.0.0 a.example.com\n", **pages})
    return gather(request(body), repo(tmp_path), cast(GitHub, GeneralGitHub(missing=missing)))


def lines(source: SourceCheck) -> str:
    return "\n".join(general_facts.source_lines(source, TODAY))


def test_a_moved_source_is_measured_on_both_addresses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    evidence = collected(monkeypatch, tmp_path, mirrored_pages())
    [source] = evidence.sources
    assert (source.name, len(source.feeds), source.total) == ("Tidewater DNS Lists", 5, 8)
    assert source.lists == ["comprehensive.txt", "malicious.txt", "tracking.txt", "advertising.txt", "all_domains.txt"]
    assert (source.offered_host, source.offered_named_by_source) == (MIRROR, True)
    assert [feed.name for feed in source.newer_there] == ["tidewater_tif"]
    assert general_facts.affected_line(source) == (
        "5 of the 8 feeds in `blocklists.conf` come from it. Their entries go into `comprehensive.txt`, `malicious.txt`, "
        "`tracking.txt`, `advertising.txt` and `all_domains.txt`."
    )
    assert general_facts.source_lines(source, TODAY) == [
        "All 5 feeds download now from `cdn.jsdelivr.net`. Their headers are dated 2031-04-10 (1 day ago).",
        "GitHub has no public repository at `tidewater/dns-lists` now (HTTP 404). `cdn.jsdelivr.net` serves copies of it, "
        "so the build can keep getting an old file with no error.",
        f"The issue names `{MIRROR}` as another address. It has all 5 files. By the dates in the headers, 1 is newer than the "
        "copies in use and 4 are of the same date.",
        "The files there state 650 entries, and the copies in use state 500. The largest difference is in `tidewater_tif`, "
        "with 250 there and 100 in use.",
        f"The source's own README names `{MIRROR}`.",
    ]
    assert general_steps.source_step(source) == f"Change the address of these 5 feeds in `blocklists.conf` to `{MIRROR}`."
    assert evidence.failures == []


def test_an_unknown_mirror_comes_with_a_warning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pages = mirrored_pages() | {"https://cdn.jsdelivr.net/gh/tidewater/dns-lists@latest/README.md": "Nothing about mirrors."}
    [source] = collected(monkeypatch, tmp_path, pages).sources
    assert source.offered_named_by_source is False
    warning = "The bot cannot tell who runs that host, so check that the source's maintainer names it."
    assert f"The source's own README does not name `{MIRROR}`. {warning}" in lines(source)
    assert general_steps.source_step(source) == (
        f"First check that the source's maintainer names `{MIRROR}`, because the bot cannot tell who runs it. "
        f"If so, change the address of these 5 feeds in `blocklists.conf` to `{MIRROR}`."
    )
    del pages["https://cdn.jsdelivr.net/gh/tidewater/dns-lists@latest/README.md"]
    [source] = collected(monkeypatch, tmp_path, pages).sources
    assert source.offered_named_by_source is None and "could not check whether the source names" in lines(source)


def test_a_mirror_without_the_files_is_not_suggested(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pages = {url: page for url, page in mirrored_pages().items() if not url.startswith(f"https://{MIRROR}/adblock")}
    [source] = collected(monkeypatch, tmp_path, pages).sources
    assert source.offered_host == "" and source.empty_hosts == [MIRROR]
    assert f"The issue names `{MIRROR}`, and the bot found none of these feeds' files there." in lines(source)
    assert MIRROR not in general_steps.source_step(source)


def test_a_mirror_with_some_files_cannot_replace_all(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pages = mirrored_pages()
    del pages[MIRROR_URL.format(name="ads")]
    [source] = collected(monkeypatch, tmp_path, pages).sources
    assert f"The issue names `{MIRROR}` as another address. It has 4 of the 5 files." in lines(source)
    assert "has 4 of the 5 files, so it cannot replace all of them" in general_steps.source_step(source)


def test_an_address_the_project_already_uses_needs_no_change(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = repo(tmp_path)
    pages = {MIRROR_URL.format(name=name): list_text("11 Apr 2031", 10) for name in NAMES}
    Web(monkeypatch, {LIST_URL: "0.0.0.0 a.example.com", **pages})
    conf = root / "blocklists.conf"
    conf.write_text(conf.read_text().replace("https://cdn.jsdelivr.net/gh/tidewater/dns-lists@latest/", f"https://{MIRROR}/"))
    [source] = gather(request(), root, cast(GitHub, GeneralGitHub(missing=False))).sources
    assert source.loaded_host == MIRROR and source.offered_host == ""
    assert f"The issue names `{MIRROR}`, and this project already loads feeds from that host." in lines(source)
    assert general_steps.source_step(source) == (
        f"No change to the feeds is needed. `blocklists.conf` already uses `{MIRROR}`, and those feeds download."
    )
    assert source.repositories == [Repository("tidewater/dns-lists", True, pushed="2031-04-10")]
    assert general_steps.measured_high(SOURCE, GeneralEvidence(request(), sources=[source])) == ""


def test_feeds_that_do_not_download_are_named_with_the_reason(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pages = {OLD.format(name=name): list_text("10 Apr 2031", 100) for name in NAMES[:3]}
    evidence = collected(monkeypatch, tmp_path, pages, "Tidewater files are missing", missing=False)
    [source] = evidence.sources
    assert lines(source).startswith(
        "2 of 5 feeds from `cdn.jsdelivr.net` did not download when the bot tried: `tidewater_roku` and `tidewater_ads`. "
        "The reason was that it answered HTTP 404. "
    )
    assert general_steps.source_step(source) == "Find a new address for the 2 feeds that did not download, or remove them from `blocklists.conf`."
    assert "5 of the 8 feeds" in general_steps.measured_high(SOURCE, evidence)


def test_a_healthy_source_gets_no_change_and_no_measured_impact(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pages = {OLD.format(name=name): list_text("10 Apr 2031", 100) for name in NAMES}
    evidence = collected(monkeypatch, tmp_path, pages, "Will Tidewater stop?", missing=False)
    assert general_steps.source_step(evidence.sources[0]).startswith("The feeds download and nothing the bot measured shows a problem")
    assert general_steps.measured_high(SOURCE, evidence) == ""


def test_a_source_without_a_stated_count_falls_back_to_the_last_build(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    big = "||filler.example.com^\n" * 20_000
    [source] = collected(monkeypatch, tmp_path, {OLD.format(name="pro"): big}, "Tidewater").sources
    [pro] = [feed for feed in source.feeds if feed.name == "tidewater_pro"]
    assert pro.current.entries is None and pro.current_entries == 90


def test_lists_and_the_build_are_checked_and_a_link_that_was_refused_is_named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    evidence = collected(monkeypatch, tmp_path, mirrored_pages())
    assert evidence.build == BUILD and list(evidence.lists) == ["all_domains.txt"] and evidence.website is None
    assert general_facts.project_lines(evidence, TODAY) == [
        "The [last list build](https://github.com/Acme/lists/actions/runs/1) succeeded on 2031-04-06 (5 days ago).",
        "`all_domains.txt` downloads from this project's address now, and its header says it was built on 2031-04-06 (5 days ago) with 1,000 entries.",
    ]
    assert general_facts.unread_lines(evidence) == [
        "The bot could not read `https://www.reddit.com/r/lists/s/abc`, because it answered HTTP 403. Open it by hand to see what it says."
    ]


def test_named_lists_and_the_website_are_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert named_lists("nsfw.txt and NSFW_ABP.txt, then nsfw.txt again") == ["nsfw.txt", "nsfw_abp.txt"]
    assert named_lists("custom_malicious.txt") == ["all_domains.txt"]
    pages: dict = {"https://lists.zachlagden.uk/": httpx.Response(503, text="no available server")}
    evidence = collected(monkeypatch, tmp_path, pages, "malicious.txt fails and https://lists.zachlagden.uk/ is down, http://private.example/a")
    assert not evidence.lists["malicious.txt"].available and evidence.website is not None
    text = "\n".join(general_facts.project_lines(evidence, TODAY))
    assert evidence.unread == [] and [item.url for item in evidence.materials] == ["http://private.example/a"]
    assert "`malicious.txt` did not download from this project's address when the bot tried, because it answered HTTP 404." in text
    assert "The website `lists.zachlagden.uk` did not answer normally when the bot tried, because it answered HTTP 503." in text
    assert general_steps.next_step(View(LISTS, missing=["steps"]), LISTS, evidence) == "Check `malicious.txt`, which did not download for the bot either."
    assert general_steps.next_step(View(WEBSITE), WEBSITE, evidence).startswith("Check the website's server")
    assert "a published list did not download" in general_steps.measured_high(LISTS, evidence)


def test_a_check_that_breaks_leaves_the_rest_of_the_evidence(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def broken(*args: object) -> None:
        raise httpx.ConnectError("fictional")

    monkeypatch.setattr(GeneralGitHub, "last_build", broken)
    monkeypatch.setattr(GeneralGitHub, "public_repository", broken)
    evidence = collected(monkeypatch, tmp_path, mirrored_pages())
    assert evidence.build is None and evidence.sources[0].repositories == [] and evidence.lists
    assert [failure.split(":")[0] for failure in evidence.failures] == ["GitHub repository tidewater/dns-lists", "last build"]
    assert general_facts.build_line(None, TODAY) == "The bot could not read the result of the last weekly build."


def test_the_github_client_reads_a_repository_and_the_last_build() -> None:
    asked: list[str] = []

    def handle(call: httpx.Request) -> httpx.Response:
        asked.append(str(call.url))
        if call.url.path.endswith("/runs"):
            return httpx.Response(200, json={"workflow_runs": [{"conclusion": "failure", "run_started_at": "2031-04-06T00:10:00Z", "html_url": "https://example.com/run"}]})
        if "gone" in call.url.path:
            return httpx.Response(404, json={})
        return httpx.Response(200, json={"archived": True, "pushed_at": "2031-01-02T03:04:05Z"})

    github = GitHub("fictional-token", "Acme/lists", read_only=True)
    github.client.close()
    github.client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(handle))
    assert github.public_repository("tidewater/dns-lists") == Repository("tidewater/dns-lists", True, True, "2031-01-02")
    assert github.public_repository("tidewater/gone") == Repository("tidewater/gone", False)
    build = github.last_build()
    assert build is not None and (build.conclusion, build.ran) == ("failure", "2031-04-06")
    assert asked[-1] == "https://api.example/repos/Acme/lists/actions/workflows/update-blocklists.yml/runs?branch=main&status=completed&per_page=1"
    evidence = GeneralEvidence(request(), build=build)
    assert general_steps.next_step(View(LISTS), LISTS, evidence) == "Read the log of the last list build, which failed."
    assert general_steps.fallback_topic("general", evidence) == OTHER


@pytest.mark.parametrize(("host", "named"), [
    ("lists.tidewater.example", True),
    ("tidewater.example", False),
    ("water.example", False),
    ("lists.tidewater.exam", False),
])
def test_a_readme_names_a_host_only_when_the_whole_name_matches(host: str, named: bool) -> None:
    text = "Use [the mirror](https://Lists.Tidewater.example/new) or lists.tidewater.example."
    assert names_host(text, host) is named

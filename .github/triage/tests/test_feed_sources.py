from pathlib import Path

import httpx
import pytest

from tests.general_fakes import MIRROR, OLD, Web, list_text, repo
from triage import feed_copies, live
from triage.feed_copies import FeedCopy, Layout, find_layout, layouts, loaded_hosts_named, offered_links, read_copy
from triage.feed_groups import feed_groups, file_path, named_groups, repository_of
from triage.list_header import header_count, header_date
from triage.live import RequestBudget
from triage.sources import load_sources

REPO = Path(__file__).resolve().parents[3]


def read(url: str, budget: RequestBudget | None = None) -> FeedCopy:
    with feed_copies.list_client() as client:
        return read_copy(client, url, budget or RequestBudget())


@pytest.mark.parametrize("line,expected", [
    ("! Last modified: 31 Dec 2030 15:03 UTC", "2030-12-31"),
    ("# last updated:           Tue, 29 Dec 2030 11:22:49 GMT", "2030-12-29"),
    ("! Last modified: 2030-12-31T14:08:46.895Z", "2030-12-31"),
    ("# TimeUpdated: 2030-12-28T13:10:00+00:00", "2030-12-28"),
    ("# List generation date: 2030-12-27T14:29:01+01:00", "2030-12-27"),
    ("# Updated: 12/18/2030  08:32 (8:32 AM CST)", "2030-12-18"),
    ("# Updated: 18/12/2030", "2030-12-18"),
    ("# Updated: 07/12/2030", ""),
    ("# Updated 30DEC30 from https://lists.example", "2030-12-30"),
    ("# Date: December 5, 2030", "2030-12-05"),
    ("# Version: 13July2030v1", "2030-07-13"),
    ("! Version: 2030.1231.1503.55", "2030-12-31"),
    ("# Last updated: 2030-13-45", ""),
    ("# Host file updated daily, last seen 2030-01-01", ""),
    ("0.0.0.0 updated.2030-01-01.example.com", ""),
])
def test_the_date_is_read_from_the_header_formats_feeds_use(line: str, expected: str) -> None:
    assert header_date(line) == expected


def test_a_stated_date_wins_over_a_version_number() -> None:
    assert header_date("! Version: 2030.0101.0000\n! Last modified: 02 Feb 2030") == "2030-02-02"


@pytest.mark.parametrize("line,expected", [
    ("! Number of entries: 242583", 242583), ("# entries:                3572", 3572), ("# Domain count: 42,531", 42531),
    ("# Number of unique domains: 76,855", 76855), ("# Total domains: 1489929", 1489929),
    ("# Number of source websites: 873", None), ("! Number of entries: " + "9" * 30, None),
])
def test_the_entry_count_is_read_from_the_header(line: str, expected: int | None) -> None:
    assert header_count(line) == expected


def test_feeds_are_grouped_by_source_and_take_their_name_from_the_readme(tmp_path: Path) -> None:
    groups = {group.name: group for group in feed_groups(repo(tmp_path))}
    assert set(groups) == {"Tidewater DNS Lists", "Harbour", "acme_adult"}
    assert len(groups["Tidewater DNS Lists"].feeds) == 5
    assert groups["Tidewater DNS Lists"].repositories == ("tidewater/dns-lists",)
    assert groups["acme_adult"].repositories == ("acme-lists/adult",)


@pytest.mark.parametrize("text,expected", [
    ("Tidewater has moved", ["Tidewater DNS Lists"]),
    ("TIDEWATER's account is gone", ["Tidewater DNS Lists"]),
    ("new address https://tidewater-mirror.example", ["Tidewater DNS Lists"]),
    ("tidewater_tif fails", ["Tidewater DNS Lists"]),
    ("https://github.com/tidewater/dns-lists is a 404", ["Tidewater DNS Lists"]),
    ("lists.harbour-example.org is down", ["Harbour"]),
    ("Harbour and Tidewater both stopped", ["Tidewater DNS Lists", "Harbour"]),
    ("jsDelivr serves old files", ["cdn.jsdelivr.net"]),
    ("the tidewaters rise", []),
    ("the custom malicious list", []),
    ("my Pi-hole is slow", []),
])
def test_names_and_links_are_matched_to_sources(tmp_path: Path, text: str, expected: list[str]) -> None:
    assert [group.name for group in named_groups(text, feed_groups(repo(tmp_path)))] == expected


def test_every_upstream_feed_in_the_repository_belongs_to_one_group_that_its_name_finds() -> None:
    groups = feed_groups(REPO)
    upstream = [source for source in load_sources(REPO) if not source.is_repo_custom]
    assert sorted(feed.name for group in groups for feed in group.feeds) == sorted(source.name for source in upstream)
    for source in upstream:
        assert any(source in group.feeds for group in named_groups(f"{source.name} is gone", groups))
    assert named_groups("Please publish the lists in AdGuard Home format", groups) == []


def test_repository_and_file_path_are_read_from_code_hosts() -> None:
    assert repository_of(OLD.format(name="pro")) == "tidewater/dns-lists"
    assert file_path(OLD.format(name="pro")) == ["adblock", "pro.txt"]
    assert repository_of("https://raw.githubusercontent.com/acme-lists/adult/main/hosts") == "acme-lists/adult"
    assert file_path("https://raw.githubusercontent.com/acme-lists/adult/main/hosts") == ["hosts"]
    assert repository_of("https://lists.harbour-example.org/hosts.txt") == ""


def test_links_offered_as_a_replacement_leave_out_known_places() -> None:
    text = (
        "See https://www.reddit.com/r/lists/s/abc and https://github.com/tidewater and https://www.virustotal.com/x, "
        f"use https://{MIRROR}/adblock/pro.txt or second-mirror-example.org or third-mirror-example.org, not cdn.jsdelivr.net"
    )
    assert offered_links(text, ["cdn.jsdelivr.net"]) == [f"https://{MIRROR}/adblock/pro.txt", "https://second-mirror-example.org/"]
    assert loaded_hosts_named(f"use https://{MIRROR}/x", [MIRROR]) == [MIRROR]
    assert loaded_hosts_named("https://cdn.jsdelivr.net/gh/a/b", ["cdn.jsdelivr.net"]) == []


@pytest.mark.parametrize("link,expected", [
    (f"https://{MIRROR}", [Layout(f"https://{MIRROR}/", 2), Layout(f"https://{MIRROR}/", 1)]),
    (f"https://{MIRROR}/lists/", [Layout(f"https://{MIRROR}/lists/", 2), Layout(f"https://{MIRROR}/lists/", 1)]),
    (f"https://{MIRROR}/x/adblock/tif.txt?raw=1", [Layout(f"https://{MIRROR}/x/", 2)]),
    (f"https://{MIRROR}/tif.txt", [Layout(f"https://{MIRROR}/", 1)]),
])
def test_the_folder_of_a_replacement_is_worked_out_from_the_link(tmp_path: Path, link: str, expected: list[Layout]) -> None:
    feeds = load_sources(repo(tmp_path))[:5]
    assert layouts(link, feeds) == expected
    assert expected[0].address(feeds[0]).endswith("pro.txt")


def test_a_flat_mirror_is_found_after_the_nested_folder_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    web = Web(monkeypatch, {f"https://{MIRROR}/tif.txt": list_text("11 Apr 2031", 7)})
    feeds = load_sources(repo(tmp_path))[:5]
    with feed_copies.list_client() as client:
        layout, found = find_layout(client, f"https://{MIRROR}", feeds, RequestBudget())
    assert layout == Layout(f"https://{MIRROR}/", 1) and found["tidewater_tif"].entries == 7
    assert len(web.asked) == 4


def test_only_the_start_of_a_large_feed_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    text = list_text("11 Apr 2031", 1_000_238) + "||filler.example.com^\n" * 20_000
    Web(monkeypatch, {"https://big.example/a.txt": text, "https://plain.example/b.txt": "0.0.0.0 a.example.com\n" * 20_000})
    copy = read("https://big.example/a.txt")
    assert (copy.available, copy.dated, copy.entries) == (True, "2031-04-11", 1_000_238)
    plain = read("https://plain.example/b.txt")
    assert (plain.available, plain.dated, plain.entries) == (True, "", None)
    with httpx.Client() as client:
        response = live.bounded_get(client, "https://big.example/a.txt", max_body=1000, start_only=True)
        refused = live.bounded_get(client, "https://big.example/a.txt", max_body=1000)
    assert response.truncated and len(response.body) == 1000 and response.error is None
    assert refused.error == "response exceeds byte limit" and refused.body == b"" and not refused.truncated


def test_a_small_feed_without_a_stated_count_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    Web(monkeypatch, {"https://small.example/a.txt": "# Acme list\n0.0.0.0 a.example.com\n||b.example.com^\nc.example.com\nc.example.com\n"})
    assert read("https://small.example/a.txt").entries == 3


@pytest.mark.parametrize("url,page,error", [
    ("https://gone.example/a.txt", httpx.Response(404, text="no"), "HTTP 404"),
    ("https://site.example/a.txt", httpx.Response(200, html="<!DOCTYPE html><p>ads.example.com</p>"), "not a blocklist file"),
    ("https://empty.example/a.txt", httpx.Response(200, text=""), "not a blocklist file"),
    ("https://private.example/a.txt", list_text("11 Apr 2031", 5), "unsafe or non-public destination"),
    ("https://hop.example/a.txt", httpx.Response(302, headers={"location": "http://private.example/a.txt"}), "unsafe or non-public destination"),
    ("https://user:pass@open.example/a.txt", list_text("11 Apr 2031", 5), "unsafe or non-public destination"),
    ("https://open.example:8443/a.txt", list_text("11 Apr 2031", 5), "unsafe or non-public destination"),
])
def test_a_copy_that_is_not_a_public_list_file_is_refused(monkeypatch: pytest.MonkeyPatch, url: str, page: httpx.Response | str, error: str) -> None:
    Web(monkeypatch, {url: page})
    copy = read(url)
    assert not copy.available and copy.error == error


def test_the_request_budget_is_shared_by_every_file(monkeypatch: pytest.MonkeyPatch) -> None:
    web = Web(monkeypatch, {"https://open.example/a.txt": list_text("11 Apr 2031", 5)})
    budget = RequestBudget(remaining=1)
    assert read("https://open.example/a.txt", budget).available
    assert read("https://open.example/a.txt", budget).error == "request budget exhausted"
    assert len(web.asked) == 1

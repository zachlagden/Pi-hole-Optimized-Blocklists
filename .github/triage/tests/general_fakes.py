from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from triage import live
from triage.github_api import BuildRun, Repository, ThreadComment

HTTPX_CLIENT = httpx.Client
TODAY = date(2031, 4, 11)
OLD = "https://cdn.jsdelivr.net/gh/tidewater/dns-lists@latest/adblock/{name}.txt"
CONF = "\n".join([
    "# Fictional sources",
    *(f"{OLD.format(name=name)}|tidewater_{name}|{category}|abp" for name, category in (
        ("pro", "comprehensive"), ("tif", "malicious"), ("fake", "malicious"), ("roku", "tracking"), ("ads", "advertising"),
    )),
    "https://lists.harbour-example.org/hosts.txt|harbour_hosts|advertising",
    "https://raw.githubusercontent.com/acme-lists/adult/main/hosts|acme_adult|nsfw",
    "https://raw.githubusercontent.com/zachlagden/Pi-hole-Optimized-Blocklists/main/custom/malicious.txt|custom_malicious|malicious|abp",
])
README = """# Lists

## Choose a list

Most setups need one list.

## How it works

The build runs every Sunday.

## Sources

| List | Source | Feeds used | Licence |
|---|---|---|---|
| `malicious.txt` | [Tidewater DNS Lists](https://github.com/tidewater/dns-lists) | TIF, Fake | MIT |
| `comprehensive.txt` | [Tidewater DNS Lists](https://github.com/tidewater/dns-lists) | Pro | MIT |
| `advertising.txt` | [Harbour](https://harbour-example.org) | Hosts | MIT |

## Star history

Nothing here.
"""
MIRROR = "tidewater-mirror.example"
MIRROR_URL = f"https://{MIRROR}/adblock/{{name}}.txt"
HEADS_UP = (
    "### Description\n\nhttps://www.reddit.com/r/lists/s/abc\n\n### Steps to Reproduce\n\nre route to his new lists "
    f"https://{MIRROR}\n\n### Expected Behaviour\n\nhttps://{MIRROR}\n"
)
BUILD = BuildRun("success", "2031-04-06", "https://github.com/Acme/lists/actions/runs/1")


def repo(root: Path) -> Path:
    (root / "blocklists.conf").write_text(CONF)
    (root / "README.md").write_text(README)
    (root / "CONTRIBUTING.md").write_text("# Contributing\n\n## Report a bug\n\nUse the bug form.\n")
    (root / ".github" / "triage").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "triage" / "feed-stats.json").write_text('{"tidewater_pro": 90, "harbour_hosts": 40}')
    return root


def list_text(dated: str, entries: int) -> str:
    return f"[Adblock Plus]\n! Title: Fictional list\n! Last modified: {dated} 10:00 UTC\n! Number of entries: {entries}\n||ads.example.com^\n"


class Web:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, pages: dict[str, httpx.Response | str]) -> None:
        self.pages = pages
        self.asked: list[str] = []
        monkeypatch.setattr(httpx, "Client", self.client)
        monkeypatch.setattr(live, "is_public_host", lambda host: not host.startswith("private."))

    def respond(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(str(request.url))
        page = self.pages.get(str(request.url), httpx.Response(404, text="not found"))
        if isinstance(page, str):
            page = httpx.Response(200, text=page, headers={"content-type": "text/plain"})
        return httpx.Response(page.status_code, headers=page.headers, stream=httpx.ByteStream(page.content))

    def client(self, **kwargs: Any) -> httpx.Client:
        return HTTPX_CLIENT(transport=httpx.MockTransport(self.respond))


class GeneralGitHub:
    repository = "Acme/lists"

    def __init__(self, raw: dict[str, Any] | None = None, missing: bool = True, comments: list[ThreadComment] | None = None) -> None:
        self.raw = raw or {}
        self.missing = missing
        self.comments_seen = comments or []
        self.previous: dict[str, Any] | None = None
        self.writes: list[tuple[Any, ...]] = []

    def public_repository(self, slug: str) -> Repository:
        return Repository(slug, not self.missing, pushed="" if self.missing else "2031-04-10")

    def last_build(self) -> BuildRun:
        return BUILD

    def issue(self, number: int) -> dict[str, Any]:
        return self.raw

    def report(self, number: int) -> dict[str, Any] | None:
        return self.previous

    def comment(self, number: int, comment_id: int) -> dict[str, Any]:
        return {"user": {"login": "sam-example"}, "body": "A reply", "html_url": "https://example.com/issues/7#c"}

    def thread(self, issue: dict[str, Any]) -> list[ThreadComment]:
        return self.comments_seen

    def edit_labels(self, number: int, add: set[str], remove: set[str]) -> None:
        self.writes.append(("labels", add, remove))

    def edit_title(self, number: int, title: str) -> None:
        self.writes.append(("title", title))

    def upsert_report(self, number: int, body: str) -> str:
        self.writes.append(("report", body))
        self.previous = {"body": body}
        return "https://example.com/issues/7#issuecomment-1"


def mirrored_pages() -> dict[str, httpx.Response | str]:
    names = ("pro", "tif", "fake", "roku", "ads")
    old = {OLD.format(name=name): list_text("10 Apr 2031", 100) for name in names}
    new = {MIRROR_URL.format(name=name): list_text("11 Apr 2031" if name == "tif" else "10 Apr 2031", 250 if name == "tif" else 100) for name in names}
    return {
        **old, **new,
        "https://cdn.jsdelivr.net/gh/tidewater/dns-lists@latest/README.md": f"Use the mirror at https://{MIRROR}/ when GitHub is down.",
        f"https://{MIRROR}": httpx.Response(200, html="<html><body><p>" + "The Tidewater lists live here now. " * 4 + "</p></body></html>"),
        "https://www.reddit.com/r/lists/s/abc": httpx.Response(403, text="blocked"),
    }

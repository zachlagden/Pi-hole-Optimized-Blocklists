import os
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any
from urllib.parse import quote

import httpx

from triage.email_reply import strip_email_reply

API = "https://api.github.com"
MARKER = "<!-- issue-triage-report -->"
BUILD_WORKFLOW = "update-blocklists.yml"


@dataclass
class Reporter:
    login: str
    created: date | None = None
    public_repos: int = 0
    followers: int = 0
    other_filings: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class Repository:
    slug: str
    found: bool
    archived: bool = False
    pushed: str = ""


@dataclass(frozen=True)
class BuildRun:
    conclusion: str
    ran: str
    url: str


@dataclass(frozen=True)
class ThreadComment:
    id: int
    author: str
    role: str
    body: str


def _role(comment: dict, issue_author: str) -> str:
    if comment.get("author_association") == "OWNER":
        return "maintainer"
    if comment["user"]["login"] == issue_author:
        return "reporter"
    return "someone else"


def is_bot_comment(comment: dict) -> bool:
    user = comment.get("user") or {}
    return user.get("login") == "github-actions[bot]" and user.get("type") == "Bot"


def is_report(comment: dict) -> bool:
    return is_bot_comment(comment) and MARKER in (comment.get("body") or "")


def is_command(comment: dict) -> bool:
    return comment.get("author_association") == "OWNER" and (comment.get("body") or "").lstrip().startswith("/")


def is_buried(comments: list[dict], report: dict) -> bool:
    later = comments[comments.index(report) + 1 :]
    return any(c["user"].get("type") != "Bot" and c.get("author_association") != "OWNER" for c in later)


class ReadOnlyViolation(Exception):
    pass


def refuse_write(request: httpx.Request) -> None:
    if request.method not in {"GET", "HEAD"}:
        raise ReadOnlyViolation(f"a read-only run tried to send {request.method} {request.url.path}")


class GitHub:
    def __init__(self, token: str, repository: str, read_only: bool = False) -> None:
        self.repository = repository
        self.client = httpx.Client(
            base_url=API,
            timeout=30,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            event_hooks={"request": [refuse_write]} if read_only else None,
        )

    @classmethod
    def from_env(cls, read_only: bool = False) -> "GitHub":
        repository = os.environ.get("GITHUB_REPOSITORY", "zachlagden/Pi-hole-Optimized-Blocklists")
        return cls(os.environ["GITHUB_TOKEN"], repository, read_only)

    def _get(self, path: str, **params: Any) -> Any:
        response = self.client.get(path, params=params or None)
        response.raise_for_status()
        return response.json()

    def open_issues(self, label: str) -> list[dict]:
        issues = self._get(f"/repos/{self.repository}/issues", state="open", labels=label, per_page=100)
        return [issue for issue in issues if "pull_request" not in issue]

    def issue(self, number: int) -> dict:
        return self._get(f"/repos/{self.repository}/issues/{number}")

    def comment(self, number: int, comment_id: int) -> dict:
        return self._get(f"/repos/{self.repository}/issues/comments/{comment_id}")

    def comments(self, number: int) -> list[dict]:
        found: list[dict] = []
        for page in range(1, 11):
            batch = self._get(f"/repos/{self.repository}/issues/{number}/comments", per_page=100, page=page)
            found += batch
            if len(batch) < 100:
                break
        return found

    def report(self, number: int) -> dict | None:
        return next((c for c in self.comments(number) if is_report(c)), None)

    def pull_request(self, number: int) -> dict:
        return self._get(f"/repos/{self.repository}/pulls/{number}")

    def main_sha(self) -> str:
        return str(self._get(f"/repos/{self.repository}/git/ref/heads/main")["object"]["sha"])

    def public_repository(self, slug: str) -> Repository:
        response = self.client.get(f"/repos/{slug}")
        if response.status_code == 404:
            return Repository(slug, False)
        response.raise_for_status()
        data = response.json()
        return Repository(slug, True, bool(data.get("archived")), str(data.get("pushed_at") or "")[:10])

    def last_build(self) -> BuildRun | None:
        path = f"/repos/{self.repository}/actions/workflows/{BUILD_WORKFLOW}/runs"
        runs = self._get(path, branch="main", status="completed", per_page=1).get("workflow_runs") or []
        if not runs:
            return None
        return BuildRun(str(runs[0].get("conclusion") or "unknown"), str(runs[0].get("run_started_at") or "")[:10], str(runs[0]["html_url"]))

    def pending_issues(self) -> list[dict]:
        found: list[dict] = []
        for page in range(1, 11):
            batch = self._get(f"/repos/{self.repository}/issues", state="all", sort="updated", direction="desc", per_page=100, page=page)
            found.extend(issue for issue in batch if "pull_request" not in issue)
            if len(batch) < 100:
                break
        return found

    def thread(self, issue: dict) -> list[ThreadComment]:
        author = (issue.get("user") or {}).get("login", "")
        return [
            ThreadComment(
                id=c["id"],
                author=c["user"]["login"],
                role=_role(c, author),
                body=strip_email_reply(c.get("body") or ""),
            )
            for c in self.comments(issue["number"])
            if c["user"].get("type") != "Bot" and not is_command(c)
        ]

    def upsert_report(self, number: int, body: str) -> str:
        comments = self.comments(number)
        existing = next((c for c in comments if is_report(c)), None)
        if existing and not is_buried(comments, existing):
            response = self.client.patch(f"/repos/{self.repository}/issues/comments/{existing['id']}", json={"body": body})
            response.raise_for_status()
            return response.json()["html_url"]
        response = self.client.post(f"/repos/{self.repository}/issues/{number}/comments", json={"body": body})
        response.raise_for_status()
        if existing:
            deleted = self.client.delete(f"/repos/{self.repository}/issues/comments/{existing['id']}")
            if deleted.status_code != 404:
                deleted.raise_for_status()
        return response.json()["html_url"]

    def edit_comment(self, comment_id: int, body: str) -> None:
        response = self.client.patch(f"/repos/{self.repository}/issues/comments/{comment_id}", json={"body": body})
        response.raise_for_status()

    def edit_title(self, number: int, title: str) -> None:
        response = self.client.patch(f"/repos/{self.repository}/issues/{number}", json={"title": title})
        response.raise_for_status()

    def edit_labels(self, number: int, add: set[str], remove: set[str]) -> None:
        for name in sorted(remove):
            response = self.client.delete(f"/repos/{self.repository}/issues/{number}/labels/{quote(name, safe='')}")
            if response.status_code != 404:
                response.raise_for_status()
        if add:
            response = self.client.post(f"/repos/{self.repository}/issues/{number}/labels", json={"labels": sorted(add)})
            response.raise_for_status()

    def reporter(self, login: str, domain: str | None) -> Reporter:
        try:
            user = self._get(f"/users/{login}")
        except httpx.HTTPError as error:
            return Reporter(login, error=str(error))
        reporter = Reporter(
            login=login,
            created=datetime.fromisoformat(user["created_at"].replace("Z", "+00:00")).date(),
            public_repos=user.get("public_repos", 0),
            followers=user.get("followers", 0),
        )
        if domain:
            reporter.other_filings = self._other_filings(domain)
        return reporter

    def _other_filings(self, domain: str) -> list[str]:
        query = f'"{domain}" is:issue -repo:{self.repository}'
        try:
            found = self._get("/search/issues", q=query, per_page=20)
        except httpx.HTTPError:
            return []
        filings = []
        for item in found.get("items", []):
            repo = item["repository_url"].removeprefix(f"{API}/repos/")
            filings.append(f"{repo}#{item['number']} by {item['user']['login']} on {item['created_at'][:10]}")
        return filings

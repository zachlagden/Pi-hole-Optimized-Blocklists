import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TypeVar

from triage.feed_copies import HEAD_BYTES, FeedCopy, list_client, read_copy
from triage.feed_groups import feed_groups, host_of, named_groups
from triage.github_api import BuildRun, GitHub
from triage.issue_form import IssueRequest
from triage.live import NON_PUBLIC_DESTINATION, RequestBudget, bounded_get
from triage.materials import Material, collect_materials
from triage.published import PUBLISHED_URL
from triage.source_check import SourceCheck, check_source
from triage.sources import load_sources

T = TypeVar("T")
MAX_SOURCES = 3
MAX_UNREAD = 4
WEBSITE = "lists.zachlagden.uk"
WEBSITE_RE = re.compile(r"lists\.zachlagden\.uk|\bzach'?s[\s-]+lists?\b", re.IGNORECASE)
LIST_RE = re.compile(r"\b(all_domains|comprehensive|advertising|tracking|malicious|suspicious|nsfw_abp|nsfw)\.txt\b", re.IGNORECASE)
DEFAULT_LIST = "all_domains.txt"


@dataclass
class GeneralEvidence:
    request: IssueRequest
    repository: str = ""
    sources: list[SourceCheck] = field(default_factory=list)
    build: BuildRun | None = None
    lists: dict[str, FeedCopy] = field(default_factory=dict)
    website: FeedCopy | None = None
    materials: list[Material] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)

    @property
    def unread(self) -> list[Material]:
        refused = [material for material in self.materials if material.error and not material.inspected]
        return [material for material in refused if material.error != NON_PUBLIC_DESTINATION][:MAX_UNREAD]


def issue_text(request: IssueRequest) -> str:
    return "\n\n".join([request.title, request.body, *(comment.body for comment in request.thread)])


def named_lists(text: str) -> list[str]:
    return list(dict.fromkeys(f"{match.group(1).lower()}.txt" for match in LIST_RE.finditer(text))) or [DEFAULT_LIST]


def check_lists(names: list[str]) -> dict[str, FeedCopy]:
    with list_client() as client:
        budget = RequestBudget()
        return {name: read_copy(client, PUBLISHED_URL.format(name=name), budget) for name in names}


def check_website() -> FeedCopy:
    address = f"https://{WEBSITE}/"
    with list_client() as client:
        response = bounded_get(client, address, max_body=HEAD_BYTES, budget=RequestBudget(), start_only=True)
    failed = response.error or ("" if response.status == 200 else f"HTTP {response.status}")
    return FeedCopy(address, response.status, error=failed)


def _is_website_page(material: Material) -> bool:
    return material.kind != "list download" and host_of(material.url) == WEBSITE


def gather(request: IssueRequest, repo_root: Path, github: GitHub) -> GeneralEvidence:
    evidence = GeneralEvidence(request, github.repository)
    text = issue_text(request)

    def attempt(label: str, action: Callable[[], T], default: T) -> T:
        try:
            return action()
        except Exception as error:
            evidence.failures.append(f"{label}: {type(error).__name__}: {error}")
            print(f"::warning::{label} failed: {type(error).__name__}: {error}", file=sys.stderr)
            return default

    total = len(load_sources(repo_root))
    for group in named_groups(text, feed_groups(repo_root))[:MAX_SOURCES]:
        action = partial(check_source, group, text, total, github, repo_root, evidence.failures)
        checked: SourceCheck | None = attempt(f"source check {group.name}", action, None)
        evidence.sources += [checked] if checked else []
    evidence.build = attempt("last build", github.last_build, None)
    evidence.lists = attempt("published lists", lambda: check_lists(named_lists(text)), {})
    if WEBSITE_RE.search(text):
        evidence.website = attempt("website", check_website, None)
    materials: list[Material] = attempt("referenced materials", lambda: collect_materials(request, github), [])
    evidence.materials = [item for item in materials if evidence.website is None or not _is_website_page(item)]
    return evidence

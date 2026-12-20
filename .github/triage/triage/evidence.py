from dataclasses import dataclass, field

from triage.coverage import Coverage
from triage.dns_chain import Chain
from triage.github_api import Reporter
from triage.issue_form import IssueRequest
from triage.live import Fetch
from triage.materials import Material
from triage.page_hosts import PageReference
from triage.published import Published
from triage.repo_state import RepoMatch
from triage.reputation import Registration, VirusTotal
from triage.screenshot import Capture
from triage.sources import SourceResult
from triage.typosquat import Imitation, Lookalike
from triage.wayback import ArchiveHistory


@dataclass
class Evidence:
    request: IssueRequest
    domain: str
    apex: str
    platform: str | None = None
    custom: list[RepoMatch] = field(default_factory=list)
    whitelist: list[RepoMatch] = field(default_factory=list)
    overridden: dict[str, str] = field(default_factory=dict)
    sources: list[SourceResult] = field(default_factory=list)
    coverage: Coverage | None = None
    apex_coverage: Coverage | None = None
    published: Published | None = None
    cname: Chain | None = None
    cname_coverage: list[Coverage] = field(default_factory=list)
    page_references: list[PageReference] = field(default_factory=list)
    virustotal: list[VirusTotal] = field(default_factory=list)
    registration: Registration | None = None
    archive: ArchiveHistory | None = None
    tranco_rank: int | None = None
    apex_tranco_rank: int | None = None
    tranco_checked: bool = True
    addresses: list[str] = field(default_factory=list)
    fetches: list[Fetch] = field(default_factory=list)
    quoted_fetches: list[Fetch] = field(default_factory=list)
    cloaking: str | None = None
    capture: Capture | None = None
    lookalikes: list[Lookalike] = field(default_factory=list)
    imitation: Imitation | None = None
    reporter: Reporter | None = None
    failures: list[str] = field(default_factory=list)
    materials: list[Material] = field(default_factory=list)

    @property
    def listing_sources(self) -> list[SourceResult]:
        return [result for result in self.sources if result.entries]

    @property
    def blocking_sources(self) -> list[str]:
        return [result.source.name for result in self.sources if result.blocks(self.domain)]

    @property
    def cname_hops(self) -> tuple[str, ...]:
        return self.cname.hops if self.cname else ()

    @property
    def cname_blocked(self) -> list[Coverage]:
        return [coverage for coverage in self.cname_coverage if coverage.blocked_in]

    @property
    def failed_sources(self) -> list[SourceResult]:
        return [result for result in self.sources if result.error]

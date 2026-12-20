import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from triage.listparse import extract_entry, parent_domains
from triage.policy import FEED_DROP_RATIO, HOLD_SHRINK_RATIO, NEW_FP_RANK, WEEKLY_FALSE_POSITIVE_MIN
from triage.sources import load_sources
from triage.watch import reported_false_positives, reports_per_feed

TOTAL_RE = re.compile(r"^# Total domains: (\d+)", re.MULTILINE)
CHECKED_LISTS = ["all_domains.txt", "nsfw.txt"]
NEW = "new"
COVERED = "covered"
WIDENED = "widened"
EXACT = ""
GROUP_SHOWN = 25
WIDENED_SHOWN = 10
WIDENED_FEEDS_SHOWN = 4
COVERS_SHOWN = 3


@dataclass
class FeedProblem:
    name: str
    problem: str


@dataclass
class NewBlock:
    domain: str
    rank: int
    lists: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    verdict: str = ""
    reason: str = ""
    kind: str = NEW
    wildcard: str = ""
    covers: list[str] = field(default_factory=list)

    @property
    def cleared(self) -> bool:
        return self.verdict == "likely_correct"

    @property
    def where(self) -> str:
        lists = ", ".join(self.lists)
        if self.kind == COVERED:
            return f"{lists} under ||{self.wildcard}^"
        if not self.wildcard:
            return lists
        hosts = ", ".join(self.covers[:COVERS_SHOWN]) + (f" and {len(self.covers) - COVERS_SHOWN} more" if len(self.covers) > COVERS_SHOWN else "")
        return f"{lists} as ||{self.wildcard}^" + (f", which also blocks {hosts}" if hosts else "")


@dataclass
class BuildReport:
    old_total: int
    new_total: int
    feed_problems: list[FeedProblem]
    new_blocks: list[NewBlock]
    counts: dict[str, int]
    review_note: str = ""
    false_positives: dict[str, int] = field(default_factory=dict)
    widened: list[NewBlock] = field(default_factory=list)

    @property
    def shrink(self) -> float:
        return 1 - self.new_total / self.old_total if self.old_total else 0.0

    @property
    def big_shrink(self) -> bool:
        return self.shrink > HOLD_SHRINK_RATIO

    @property
    def hold(self) -> bool:
        return self.big_shrink and bool(self.feed_problems)

    @property
    def single_source(self) -> list[NewBlock]:
        return [block for block in self.new_blocks if len(block.sources) <= 1]

    @property
    def needs_attention(self) -> bool:
        return self.big_shrink or bool(self.feed_problems) or any(not block.cleared for block in self.single_source)


def list_total(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open() as handle:
        match = TOTAL_RE.search(handle.read(4096))
    return int(match.group(1)) if match else 0


def count_entries(path: Path) -> int:
    with path.open(errors="replace") as handle:
        return sum(1 for line in handle if extract_entry(line, allow_wildcards=True))


def feed_counts(repo_root: Path, base_dir: Path) -> dict[str, int | None]:
    counts: dict[str, int | None] = {}
    for source in load_sources(repo_root):
        if source.is_repo_custom:
            continue
        path = base_dir / source.category / f"{source.name}.txt"
        counts[source.name] = count_entries(path) if path.exists() else None
    return counts


def feed_problems(counts: dict[str, int | None], previous: dict[str, int]) -> list[FeedProblem]:
    problems = []
    for name, count in counts.items():
        before = previous.get(name)
        if count is None:
            problems.append(FeedProblem(name, "download failed, so it was left out of this build"))
        elif count == 0:
            problems.append(FeedProblem(name, "downloaded but empty"))
        elif before and count < before * FEED_DROP_RATIO:
            problems.append(FeedProblem(name, f"shrank from {before:,} to {count:,} entries"))
    return problems


def ancestor_index(candidates: set[str]) -> dict[str, list[str]]:
    index: dict[str, list[str]] = {}
    for candidate in candidates:
        for parent in parent_domains(candidate):
            index.setdefault(parent, []).append(candidate)
    return index


def covered_in(path: Path, candidates: set[str], index: dict[str, list[str]] | None = None) -> dict[str, str]:
    found: dict[str, str] = {}
    if not path.exists():
        return found
    index = ancestor_index(candidates) if index is None else index
    with path.open(errors="replace") as handle:
        for line in handle:
            parts = line.split()
            if not parts:
                continue
            name = parts[-1].strip("|^").lower()
            if name not in candidates and name not in index:
                continue
            entry = extract_entry(line, allow_wildcards=True)
            if entry is None:
                continue
            if entry.domain in candidates and (entry.subdomains or found.get(entry.domain) != entry.domain):
                found[entry.domain] = entry.domain if entry.subdomains else EXACT
            if entry.subdomains:
                for candidate in index.get(entry.domain, ()):
                    found.setdefault(candidate, entry.domain)
    return found


def domains_in(path: Path, candidates: set[str]) -> set[str]:
    return set(covered_in(path, candidates))


def popular_candidates(ranks: dict[str, int]) -> dict[str, int]:
    popular = {domain: rank for domain, rank in ranks.items() if rank <= NEW_FP_RANK}
    return popular | {f"www.{domain}": rank for domain, rank in popular.items()}


def change_kind(domain: str, before: str | None, after: str) -> str | None:
    if before is None:
        return NEW if after in (EXACT, domain) else COVERED
    return WIDENED if before == EXACT and after == domain else None


def popular_changes(old_dir: Path, new_dir: Path, base_dir: Path, ranks: dict[str, int]) -> tuple[list[NewBlock], list[NewBlock]]:
    popular = popular_candidates(ranks)
    candidates = set(popular)
    index = ancestor_index(candidates)
    found: dict[str, NewBlock] = {}
    for name in CHECKED_LISTS:
        before = covered_in(old_dir / name, candidates, index)
        for domain, wildcard in covered_in(new_dir / name, candidates, index).items():
            if kind := change_kind(domain, before.get(domain), wildcard):
                found.setdefault(domain, NewBlock(domain, popular[domain], kind=kind, wildcard=wildcard)).lists.append(name)
    for domain, block in sorted(found.items()):
        if block.kind == COVERED and block.wildcard in found:
            found[block.wildcard].covers.append(domain)
            del found[domain]
    for path in sorted(base_dir.glob("*/*.txt")):
        for domain, wildcard in covered_in(path, set(found)).items():
            if found[domain].kind != WIDENED or wildcard != EXACT:
                found[domain].sources.append(path.stem)
    ranked = sorted(found.values(), key=lambda block: (block.rank, block.domain))
    return [block for block in ranked if block.kind != WIDENED], [block for block in ranked if block.kind == WIDENED]


def new_popular_blocks(old_dir: Path, new_dir: Path, base_dir: Path, ranks: dict[str, int]) -> list[NewBlock]:
    return popular_changes(old_dir, new_dir, base_dir, ranks)[0]


def false_positives_per_feed(repo_root: Path, base_dir: Path) -> dict[str, int]:
    reports = reported_false_positives(repo_root)
    listed = {
        source.name: domains_in(base_dir / source.category / f"{source.name}.txt", set(reports))
        for source in load_sources(repo_root)
        if not source.is_repo_custom
    }
    return {name: count for name, count in reports_per_feed(reports, listed) if count >= WEEKLY_FALSE_POSITIVE_MIN}


def load_previous(stats_path: Path) -> dict[str, int]:
    return json.loads(stats_path.read_text()) if stats_path.exists() else {}


def next_stats(counts: dict[str, int | None], previous: dict[str, int]) -> dict[str, int]:
    return {name: count if count else previous.get(name, 0) for name, count in sorted(counts.items())}


def check(repo_root: Path, old_dir: Path, new_dir: Path, base_dir: Path, stats_path: Path, ranks: dict[str, int]) -> BuildReport:
    previous = load_previous(stats_path)
    counts = feed_counts(repo_root, base_dir)
    old_total = list_total(old_dir / "all_domains.txt")
    new_blocks, widened = popular_changes(old_dir, new_dir, base_dir, ranks) if old_total else ([], [])
    return BuildReport(
        old_total=old_total,
        new_total=list_total(new_dir / "all_domains.txt"),
        feed_problems=feed_problems(counts, previous),
        new_blocks=new_blocks,
        counts=next_stats(counts, previous),
        false_positives=false_positives_per_feed(repo_root, base_dir),
        widened=widened,
    )


def widened_lines(widened: list[NewBlock]) -> list[str]:
    if not widened:
        return []
    feeds = Counter(source for block in widened for source in block.sources)
    by_feed = ", ".join(f"{name} {count:,}" for name, count in feeds.most_common(WIDENED_FEEDS_SHOWN))
    shown = ", ".join(f"{block.domain} (#{block.rank:,})" for block in widened[:WIDENED_SHOWN])
    rest = len(widened) - WIDENED_SHOWN
    noun = "domain" if len(widened) == 1 else "domains"
    with_hosts = sum(1 for block in widened if block.covers)
    lines = [
        f"Widened from an exact entry to a wildcard, so subdomains are now blocked too: {len(widened):,} popular {noun}"
        + (f" ({by_feed})." if by_feed else "."),
        f"Highest ranked: {shown}" + (f" and {rest:,} more." if rest > 0 else "."),
    ]
    if with_hosts:
        lines.append(f"For {with_hosts:,} of them a popular host under the domain, such as its www name, was not blocked before.")
    return lines


def summary(report: BuildReport) -> str:
    lines = [f"all_domains: {report.old_total:,} → {report.new_total:,} ({-report.shrink:+.1%})."]
    if report.hold:
        lines.append(f"**Held:** the list shrank by more than {HOLD_SHRINK_RATIO:.0%} while feeds were failing, so this week's lists were NOT committed. Users keep last week's.")
    elif report.big_shrink:
        lines.append(f"The list shrank by more than {HOLD_SHRINK_RATIO:.0%} with healthy feeds, so it may be upstream pruning. Publication can proceed if the remaining build steps succeed.")
    if report.feed_problems:
        lines.append("**Feed problems:**")
        lines += [f"- {problem.name}: {problem.problem}" for problem in report.feed_problems]
    if report.false_positives:
        counts = ", ".join(f"{name} {count}" for name, count in report.false_positives.items())
        lines.append(f"Whitelisted false positives still listed per feed: {counts}")
    single = report.single_source
    groups = [
        ("likely_fp", "**Likely false positives, please check:**"),
        ("unclear", "**Unclear, worth a look:**"),
        ("", "**Not reviewed:**"),
        ("likely_correct", "Reviewed, likely correct:"),
    ]
    if single:
        lines.append(f"Newly blocked popular sites from a single feed (Tranco top {NEW_FP_RANK:,}):")
    for verdict, heading in groups:
        members = [block for block in single if block.verdict == verdict]
        if not members:
            continue
        lines.append(heading)
        for block in members[:GROUP_SHOWN]:
            reason = f": {block.reason}" if block.reason else ""
            lines.append(f"- {block.domain} (#{block.rank:,}) in {block.where}, from {', '.join(block.sources) or 'unknown feed'}{reason}")
        if len(members) > GROUP_SHOWN:
            lines.append(f"- and {len(members) - GROUP_SHOWN:,} more")
    if report.review_note:
        lines.append(report.review_note)
    corroborated = [block for block in report.new_blocks if len(block.sources) > 1]
    if corroborated:
        names = ", ".join(block.domain for block in corroborated[:8])
        lines.append(f"Also newly blocked by several feeds (likely correct): {names}" + (" and more" if len(corroborated) > 8 else ""))
    lines += widened_lines(report.widened)
    if not report.needs_attention:
        lines.append("No feed problems, and nothing that looks like a new false positive.")
    return "\n".join(lines)

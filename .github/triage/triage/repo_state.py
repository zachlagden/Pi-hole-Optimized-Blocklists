import re
from dataclasses import dataclass
from pathlib import Path

from triage.domains import clean_domain
from triage.listparse import entry_blocks, extract_entry


@dataclass(frozen=True)
class RepoMatch:
    path: str
    line: int
    entry: str
    how: str


def block_reach(match: RepoMatch) -> str:
    if match.how != "exact":
        return match.how
    entry = extract_entry(match.entry, allow_wildcards=True)
    return "this host and its subdomains" if entry is not None and entry.subdomains else "this host only"


def custom_matches(repo_root: Path, domain: str) -> list[RepoMatch]:
    return custom_matches_text({f"custom/{path.name}": path.read_text() for path in sorted((repo_root / "custom").glob("*.txt"))}, domain)


def custom_matches_text(files: dict[str, str], domain: str) -> list[RepoMatch]:
    matches: list[RepoMatch] = []
    for path, text in sorted(files.items()):
        if not path.startswith("custom/"):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            entry = extract_entry(line, allow_wildcards=True)
            if entry is None or not entry_blocks(entry, domain):
                continue
            how = "exact" if entry.domain == domain else f"parent {entry.domain} with subdomains"
            matches.append(RepoMatch(path, number, line.strip(), how))
    return matches


def whitelist_pattern(line: str) -> re.Pattern[str] | None:
    try:
        if line.startswith("/") and line.endswith("/") and len(line) > 2:
            return re.compile(line[1:-1])
        if "*" in line:
            return re.compile("^" + line.replace(".", r"\.").replace("*", ".*") + "$")
    except re.error:
        return None
    return None


def _whitelist_hit(line: str, domain: str) -> str | None:
    pattern = whitelist_pattern(line)
    if pattern is not None:
        return "pattern" if pattern.search(domain) else None
    entry = clean_domain(line)
    if entry == domain:
        return "exact"
    if entry and domain.endswith("." + entry):
        return f"subdomain of {entry}"
    return None


def whitelist_matches(repo_root: Path, domain: str) -> list[RepoMatch]:
    return whitelist_matches_text((repo_root / "whitelist.txt").read_text(), domain)


def whitelist_matches_text(text: str, domain: str) -> list[RepoMatch]:
    matches: list[RepoMatch] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if how := _whitelist_hit(line, domain):
            matches.append(RepoMatch("whitelist.txt", number, line, how))
    return matches

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

from triage.domains import clean_domain
from triage.listparse import extract_entry
from triage.repo_state import RepoMatch, whitelist_pattern

LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
TRAILING_CHOICE_RE = re.compile(r"\((?:\?:)?([a-z0-9-]+(?:\|[a-z0-9-]+)*)\)$")
FIXED_DOMAIN_RE = re.compile(r"[a-z0-9-]+\.[a-z0-9-]+$")
EXACT_HOST_RE = re.compile(r"\^(?:[a-z0-9-]|\\\.)+\$")
SAMPLE_LABELS = ("a", "0", "a0", "0a", "a-0", "www")


def whitelist_entries(text: str) -> list[str]:
    return [line for raw in text.splitlines() if (line := raw.split("#", 1)[0].strip())]


def is_regex(entry: str) -> bool:
    return entry.startswith("/") and entry.endswith("/") and len(entry) > 2


def alternatives(pattern: str) -> list[str]:
    parts: list[str] = []
    depth, in_class, start, index = 0, False, 0, 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            parts.append(pattern[start:index])
            start = index + 1
        index += 1
    return parts + [pattern[start:]]


def _literal_tails(alternative: str) -> list[str]:
    if not alternative.endswith("$") or alternative.endswith("\\$"):
        return []
    body = alternative[:-1]
    endings = [""]
    if choice := TRAILING_CHOICE_RE.search(body):
        endings = choice.group(1).split("|")
        body = body[:choice.start()]
    tail = ""
    index = len(body)
    while index > 0:
        char = body[index - 1]
        escaped = index > 1 and body[index - 2] == "\\"
        if char == "." and escaped:
            tail = "." + tail
            index -= 2
        elif char in LABEL_CHARS and not escaped:
            tail = char + tail
            index -= 1
        else:
            break
    return [tail + ending for ending in endings]


@lru_cache(maxsize=1024)
def regex_tails(pattern: str) -> tuple[str, ...] | None:
    tails: list[str] = []
    for alternative in alternatives(pattern):
        found = _literal_tails(alternative)
        if not found or not all(FIXED_DOMAIN_RE.search(tail) for tail in found):
            return None
        tails += found
    return tuple(tails)


def _regex_reaches_under(pattern: str, wildcard: str) -> bool:
    tails = regex_tails(pattern)
    if tails is None:
        return False
    under = "." + wildcard
    if any(tail.endswith(under) for tail in tails):
        return True
    if not any(under.endswith(tail) for tail in tails):
        return False
    try:
        compiled = re.compile(pattern)
    except re.error:
        return False
    if any(compiled.search(label + under) for label in SAMPLE_LABELS):
        return True
    return under in tails and not EXACT_HOST_RE.fullmatch(pattern)


def _entry_reaches_under(entry: str, wildcard: str) -> bool:
    if is_regex(entry):
        return _regex_reaches_under(entry[1:-1], wildcard)
    if "*" in entry:
        base = entry[2:].lower().rstrip(".")
        return entry.startswith("*.") and "*" not in base and (base == wildcard or base.endswith("." + wildcard))
    return entry.lower().rstrip(".").endswith("." + wildcard)


@dataclass(frozen=True)
class CompiledWhitelist:
    exact: dict[str, str]
    patterns: tuple[tuple[str, re.Pattern[str]], ...]
    entries: tuple[str, ...]

    def allowing_entry(self, domain: str) -> str | None:
        labels = domain.split(".")
        for index in range(len(labels)):
            if entry := self.exact.get(".".join(labels[index:])):
                return entry
        return next((entry for entry, pattern in self.patterns if pattern.search(domain)), None)


@lru_cache(maxsize=8)
def compile_whitelist(text: str) -> CompiledWhitelist:
    exact: dict[str, str] = {}
    patterns: list[tuple[str, re.Pattern[str]]] = []
    entries = whitelist_entries(text)
    for entry in entries:
        if is_regex(entry) or "*" in entry:
            if (pattern := whitelist_pattern(entry)) is not None:
                patterns.append((entry, pattern))
        elif domain := clean_domain(entry):
            exact.setdefault(domain, entry)
    return CompiledWhitelist(exact, tuple(patterns), tuple(entries))


def wildcard_override(wildcard: str, whitelist: str, listed: Iterable[str] = ()) -> str | None:
    compiled = compile_whitelist(whitelist)
    if own := compiled.allowing_entry(wildcard):
        return own
    for entry in compiled.entries:
        if _entry_reaches_under(entry, wildcard):
            return entry
    for host in sorted(listed):
        if host.endswith("." + wildcard) and (allowing := compiled.allowing_entry(host)):
            return allowing
    return None


def custom_wildcard(match: RepoMatch) -> str | None:
    entry = extract_entry(match.entry, allow_wildcards=True)
    return entry.domain if entry and entry.subdomains and match.how != "exact" else None


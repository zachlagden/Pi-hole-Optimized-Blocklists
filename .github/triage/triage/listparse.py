import ipaddress
import re
from dataclasses import dataclass

from triage.domains import is_valid_domain

IP_DOMAIN_RE = re.compile(r"^\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+(\S+)$")
COMMENT_RE = re.compile(r"[#!].*$")


@dataclass(frozen=True)
class Entry:
    domain: str
    subdomains: bool
    important: bool = False


@dataclass(frozen=True)
class FeedException:
    domain: str
    important: bool = False


@dataclass(frozen=True)
class BadFilter:
    rule: str


@dataclass(frozen=True)
class Rule:
    exception: bool
    pattern: str
    modifiers: tuple[str, ...]

    @property
    def badfilter(self) -> bool:
        return "badfilter" in self.modifiers

    @property
    def important(self) -> bool:
        return "important" in self.modifiers

    @property
    def only_important(self) -> bool:
        return all(modifier == "important" for modifier in self.modifiers)

    @property
    def text(self) -> str:
        kept = sorted(modifier for modifier in self.modifiers if modifier != "badfilter")
        return ("@@" if self.exception else "") + self.pattern.lower() + ("$" + ",".join(kept) if kept else "")


def parent_domains(domain: str) -> list[str]:
    labels = domain.split(".")
    return [".".join(labels[index:]) for index in range(1, len(labels) - 1)]


def is_ip_literal(text: str) -> bool:
    if not text.rpartition(".")[2].isdigit():
        return False
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _make(domain: str, subdomains: bool, important: bool = False) -> Entry | None:
    normalized = domain.lower().rstrip(".")
    if "*" in normalized or is_ip_literal(normalized) or not is_valid_domain(normalized):
        return None
    return Entry(normalized, subdomains, important)


def _strip(line: str) -> str:
    line = line.strip()
    if not line or line[0] in "#!":
        return ""
    return COMMENT_RE.sub("", line).strip() if "#" in line or "!" in line else line


def _plain(line: str, allow_wildcards: bool) -> Entry | None:
    if line.startswith("||") and line.endswith("^"):
        return _make(line[2:-1], allow_wildcards)
    if line.startswith("*."):
        return _make(line[2:], allow_wildcards)
    if " " not in line and "/" not in line and "?" not in line:
        return _make(line, False)
    return None


def _split_rule(line: str) -> Rule | None:
    exception = line.startswith("@@")
    rest = line[2:] if exception else line
    if rest.startswith("/"):
        return None
    pattern, _, modifiers = rest.partition("$")
    return Rule(exception, pattern, tuple(part.strip().lower() for part in modifiers.split(",") if part.strip()))


def _anchored(pattern: str) -> str | None:
    return pattern[2:-1] if pattern.startswith("||") and pattern.endswith("^") else None


def rule_text(line: str) -> str | None:
    line = _strip(line)
    if not line or IP_DOMAIN_RE.match(line):
        return None
    rule = _split_rule(line)
    return rule.text if rule else None


def parse_line(line: str, allow_wildcards: bool) -> Entry | FeedException | BadFilter | None:
    line = _strip(line)
    if not line:
        return None
    if line[0].isdigit() and (match := IP_DOMAIN_RE.match(line)):
        return _make(match.group(1), False)
    if "$" not in line and not line.startswith("@@"):
        return _plain(line, allow_wildcards)
    rule = _split_rule(line)
    if rule is None:
        return None
    if rule.badfilter:
        return BadFilter(rule.text)
    if rule.exception:
        anchored = _anchored(rule.pattern.removesuffix("|"))
        entry = _make(anchored, False) if anchored and rule.only_important else None
        return FeedException(entry.domain, rule.important) if entry else None
    anchored = _anchored(rule.pattern)
    return _make(anchored, allow_wildcards, rule.important) if anchored is not None and rule.only_important else None


def extract_entry(line: str, allow_wildcards: bool) -> Entry | None:
    parsed = parse_line(line, allow_wildcards)
    return parsed if isinstance(parsed, Entry) else None


def entry_blocks(entry: Entry, domain: str) -> bool:
    if entry.domain == domain:
        return True
    return entry.subdomains and domain.endswith("." + entry.domain)

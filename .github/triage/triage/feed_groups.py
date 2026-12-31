import re
from dataclasses import dataclass
from os.path import commonprefix
from pathlib import Path
from urllib.parse import urlsplit

from triage.domains import registrable, registrable_label
from triage.sources import Source, load_sources

CODE_HOSTS = {"github.com", "raw.githubusercontent.com", "media.githubusercontent.com", "gitlab.com", "cdn.jsdelivr.net"}
CDN_WORDS = {"cdn.jsdelivr.net": "jsdelivr"}
COMMON_WORDS = {"custom", "phishing", "polish", "pgl"}
OTHER_PRODUCTS_RE = re.compile(r"\badguard[\s_-]*home\b", re.IGNORECASE)
README_ROW_RE = re.compile(r"^\|[^|\n]*\|\s*\[(?P<name>[^\]\n]+)\]\((?P<url>[^)\s]+)\)", re.MULTILINE)
WORD_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class FeedGroup:
    name: str
    feeds: tuple[Source, ...]
    repositories: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()

    @property
    def hosts(self) -> list[str]:
        return list(dict.fromkeys(host_of(feed.url) for feed in self.feeds))


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def path_segments(url: str) -> list[str]:
    return [segment for segment in urlsplit(url).path.split("/") if segment]


def repository_of(url: str) -> str:
    segments = path_segments(url)
    if host_of(url) == "cdn.jsdelivr.net" and segments[:1] == ["gh"]:
        segments = segments[1:]
    elif host_of(url) not in {"github.com", "raw.githubusercontent.com"}:
        return ""
    return f"{segments[0]}/{segments[1].split('@')[0]}" if len(segments) > 1 else ""


def file_path(url: str) -> list[str]:
    segments = path_segments(url)
    if host_of(url) == "cdn.jsdelivr.net":
        return segments[3:]
    return segments[3:] if host_of(url) == "raw.githubusercontent.com" else segments


def _joined(text: str) -> str:
    return "".join(WORD_RE.findall(text.lower()))


def _feed_aliases(feed: Source) -> list[str]:
    host = host_of(feed.url)
    owner = repository_of(feed.url).split("/")[0]
    aliases = [feed.name, feed.name.split("_")[0], owner]
    if host not in CODE_HOSTS:
        aliases += [registrable(host), registrable_label(host)]
    return [alias for alias in aliases if alias and alias.lower() not in COMMON_WORDS]


def _readme_rows(readme: str, aliases: list[str]) -> list[tuple[str, str]]:
    wanted = {_joined(alias) for alias in aliases}
    rows = [(match["name"], match["url"]) for match in README_ROW_RE.finditer(readme)]
    return [(name, url) for name, url in rows if any(alias in _joined(name + url) for alias in wanted)]


def _shared_name(names: list[str]) -> str:
    return " ".join(commonprefix([name.split() for name in dict.fromkeys(names)])) if names else ""


def _repositories(urls: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(found for url in urls if (found := repository_of(url))))


def _group(prefix: str, feeds: list[Source], readme: str) -> FeedGroup:
    aliases = list(dict.fromkeys(alias for feed in feeds for alias in _feed_aliases(feed)))
    rows = _readme_rows(readme, aliases)
    name = _shared_name([name for name, _ in rows])
    repositories = _repositories([feed.url for feed in feeds]) or _repositories([url for _, url in rows])
    fallback = feeds[0].name if len(feeds) == 1 else prefix
    return FeedGroup(name or fallback, tuple(feeds), repositories, tuple(dict.fromkeys([*aliases, *([name] if name else [])])))


def feed_groups(repo_root: Path) -> list[FeedGroup]:
    readme_path = repo_root / "README.md"
    readme = readme_path.read_text() if readme_path.exists() else ""
    by_prefix: dict[str, list[Source]] = {}
    for source in load_sources(repo_root):
        if not source.is_repo_custom:
            by_prefix.setdefault(source.name.split("_")[0], []).append(source)
    return [_group(prefix, feeds, readme) for prefix, feeds in by_prefix.items()]


def _names(text: str, alias: str) -> bool:
    words = WORD_RE.findall(alias.lower())
    pattern = r"(?<![a-z0-9])" + r"[\W_]{0,3}".join(re.escape(word) for word in words) + r"(?![a-z0-9])"
    return bool(words) and re.search(pattern, text) is not None


def named_groups(text: str, groups: list[FeedGroup]) -> list[FeedGroup]:
    searched = OTHER_PRODUCTS_RE.sub(" ", text).lower()
    found = [group for group in groups if any(_names(searched, alias) for alias in group.aliases)]
    if found:
        return found
    for host, word in CDN_WORDS.items():
        feeds = tuple(feed for group in groups for feed in group.feeds if host_of(feed.url) == host)
        if feeds and _names(searched, word):
            return [FeedGroup(host, feeds)]
    return []

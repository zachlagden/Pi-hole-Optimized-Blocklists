import re
from dataclasses import dataclass
from pathlib import Path

DOCUMENTS = ("README.md", "CONTRIBUTING.md")
HEADING_RE = re.compile(r"^#{2,4}\s+(.+?)\s*$")
GRAPHIC_RE = re.compile(r"(?s)<!-- graphic:\w+:start -->.*?<!-- graphic:\w+:end -->")
TAG_RE = re.compile(r"(?s)<[^>\n]*>")
LINK_RE = re.compile(r"\[([^\]\n]+)\]\([^)\s]+\)")
MAX_SECTION = 3000
SKIPPED = {"star history", "sponsors", "licence"}


@dataclass(frozen=True)
class DocsSection:
    document: str
    title: str
    text: str = ""

    @property
    def anchor(self) -> str:
        return re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", self.title.lower()))

    @property
    def id(self) -> str:
        return f"{self.document}#{self.anchor}"

    def link(self, repository: str) -> str:
        return f"[{self.title}](https://github.com/{repository}/blob/main/{self.id}) in {self.document}"


def _readable(text: str) -> str:
    return LINK_RE.sub(r"\1", TAG_RE.sub("", GRAPHIC_RE.sub("", text))).strip()[:MAX_SECTION]


def sections_of(document: str, text: str) -> list[DocsSection]:
    found: list[tuple[str, list[str]]] = []
    fenced = False
    for line in text.splitlines():
        fenced ^= line.lstrip().startswith("```")
        heading = None if fenced else HEADING_RE.match(line)
        if heading:
            found.append((heading.group(1), []))
        elif found:
            found[-1][1].append(line)
    sections = [DocsSection(document, title, _readable("\n".join(lines))) for title, lines in found]
    return [section for section in sections if section.text and section.title.lower() not in SKIPPED]


def docs_sections(repo_root: Path) -> list[DocsSection]:
    paths = [(name, repo_root / name) for name in DOCUMENTS]
    return [section for name, path in paths if path.exists() for section in sections_of(name, path.read_text())]

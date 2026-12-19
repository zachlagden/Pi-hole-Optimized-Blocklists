import re

from triage.publication_safety import trim_sentences

UNSAFE_MD_RE = re.compile(r"[<>`|\[\]]")


def safe(text: str, limit: int = 160) -> str:
    value = " ".join(UNSAFE_MD_RE.sub("", text or "").replace("@", "@\u200b").split())
    return trim_sentences(value, limit)


def code(text: str, limit: int = 160) -> str:
    value = " ".join((text or "").replace("`", "").split())[:limit]
    return f"`{value}`" if value else ""

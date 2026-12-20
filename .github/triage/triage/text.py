from triage.publication_safety import public_text


def safe(text: str, limit: int = 160, entries: bool = False) -> str:
    return public_text(text or "", limit, entries)


def code(text: str, limit: int = 160) -> str:
    value = " ".join((text or "").replace("`", "").split())[:limit]
    return f"`{value}`" if value else ""

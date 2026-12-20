import re
from typing import Any

from triage.domains import is_valid_domain

SENTENCE_END_RE = re.compile(r"[.!?](?=\s|$)")
UNSAFE_MD_RE = re.compile(r"[<>`|\[\]]")
ENTRY_SPAN_RE = re.compile(r"`(\|\|[A-Za-z0-9.-]+\^|(?:\*\.)?[A-Za-z0-9.-]+|/[^\s`<>]+/)`")
SAFE_QUESTION = (
    "What have you already seen that shows this? A cropped screenshot or a short description is enough. "
    "Remove anything personal or confidential first. Please do not buy anything or type in real details "
    "to get more evidence."
)


def trim_sentences(text: str, limit: int) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    ends = [match.end() for match in SENTENCE_END_RE.finditer(text[:limit])]
    if ends:
        return text[:ends[-1]]
    prefix = text[:max(0, limit - 1)]
    boundary = prefix.rfind(" ")
    return prefix[:boundary].rstrip() + "…" if boundary > 0 else "…"


QUESTION_TEXT = {
    "evidence": SAFE_QUESTION,
    "serving_hostnames": (
        "Which exact hostnames load the ads or receive the tracking requests? Your Pi-hole query log lists them "
        "while the app or page is open. Share only the hostnames, with anything personal removed."
    ),
    "what_broke": (
        "What stopped working, and in which app or on which site? A short description is enough. "
        "Remove all personal and confidential information."
    ),
}


def safe_questions(questions: list[str], needs_info: bool = False) -> list[str]:
    return [SAFE_QUESTION] if questions or needs_info else []


def fixed_questions(topics: list[str], needs_info: bool = False) -> list[str]:
    chosen = [QUESTION_TEXT[topic] for topic in dict.fromkeys(topics) if topic in QUESTION_TEXT]
    return chosen or safe_questions([], needs_info)


SCOPE_KEYS = {
    "domain": "domain", "the domain and all its subdomains": "domain", "each domain and all its subdomains": "domain",
    "exact": "exact", "this exact host only": "exact", "these exact hosts only": "exact",
    "subdomains": "subdomains", "its subdomains only": "subdomains", "their subdomains only": "subdomains",
}
SCOPE_TEXT = {
    "domain": "each domain named here and all its subdomains",
    "exact": "only the exact hosts named here",
    "subdomains": "only the subdomains of each domain named here, not the domain itself",
}


def deterministic_reporter_reply(context: dict[str, Any], audience: str = "unknown", limit: int = 1200) -> str:
    domains = context.get("domains")
    entries = context.get("entries_written")
    scope = SCOPE_KEYS.get(str(context.get("scope", "")))
    pr = context.get("pull_request")
    timing = context.get("timing_sentence")
    if (not isinstance(domains, list) or not domains or scope is None
            or not all(isinstance(domain, str) and is_valid_domain(domain) for domain in domains)
            or not isinstance(entries, list) or len(entries) != len(domains)
            or not isinstance(pr, str) or not re.fullmatch(r"#[1-9][0-9]*", pr)
            or not isinstance(timing, str) or not timing.endswith(".") or len(timing) > 300
            or re.search(r"[<>`\[\]@\r\n]", timing)):
        return ""
    expected = [
        "/^" + domain.replace(".", r"\.") + "$/" if scope == "exact" else
        f"*.{domain}" if scope == "subdomains" else domain
        for domain in domains
    ]
    if entries != expected:
        return ""
    listed = ", ".join(f"`{domain}`" for domain in domains)
    verb = "was" if len(domains) == 1 else "were"
    change = f"{listed} {verb} added to this project's allowlist in {pr}. The entry covers {SCOPE_TEXT[scope]}."
    feeds = context.get("upstream_feeds_that_blocked_it", [])
    feed_sentence = ""
    if isinstance(feeds, list) and feeds and all(
        isinstance(feed, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,79}", feed) for feed in feeds
    ):
        feed_sentence = "These upstream feeds listed the reported domain: " + ", ".join(feeds) + ". "
    audience_sentence = {
        "owner": "After that build, people who use these lists can reach the site again.",
        "visitor": "If you run a Pi-hole yourself, you can allow the same domain there in the meantime.",
    }.get(audience, "Nothing else in the lists changed.")
    message = f"Thanks for the report. {change} {feed_sentence}{timing} {audience_sentence}"
    if len(message) > limit:
        change = f"The requested entries were added to this project's allowlist in {pr}. They cover {SCOPE_TEXT[scope]}."
        message = f"Thanks for the report. {change} {timing} {audience_sentence}"
    return message if len(message) <= limit else ""


def safe_data(data: object) -> str:
    import json

    return json.dumps(data, ensure_ascii=False, default=str).replace("<", "\\u003c").replace(">", "\\u003e")


def _inert(text: str) -> str:
    return UNSAFE_MD_RE.sub("", text).replace("@", "@\u200b")


def _closed_spans(text: str) -> str:
    if text.count("`") % 2 == 0:
        return text
    return text[:text.rindex("`")].rstrip() + "…"


def public_text(text: str, limit: int = 600, entries: bool = False) -> str:
    parts = ENTRY_SPAN_RE.split(text) if entries else [text]
    kept = "".join(f"`{part}`" if index % 2 else _inert(part) for index, part in enumerate(parts))
    return _closed_spans(trim_sentences(" ".join(kept.split()), limit))

import re
from functools import lru_cache
from pathlib import Path

import tldextract

MAX_DOMAIN_LENGTH = 253
DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$"
)
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def is_valid_domain(domain: str) -> bool:
    if not domain or domain == "localhost" or domain.endswith(".local"):
        return False
    if len(domain) > MAX_DOMAIN_LENGTH:
        return False
    return bool(DOMAIN_RE.match(domain))


def clean_domain(raw: str) -> str | None:
    text = raw.strip().strip("`'\"<>").strip()
    if not text:
        return None
    text = SCHEME_RE.sub("", text)
    text = re.split(r"[/?#\s]", text, maxsplit=1)[0]
    text = text.rsplit("@", 1)[-1]
    text = re.sub(r":\d+$", "", text)
    text = text.removeprefix("||").removesuffix("^").removeprefix("*.")
    text = text.strip(".").lower()
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return text if is_valid_domain(text) else None


@lru_cache(maxsize=1)
def _extractor() -> tldextract.TLDExtract:
    cache_dir = Path.home() / ".cache" / "issue-triage" / "tldextract"
    return tldextract.TLDExtract(cache_dir=str(cache_dir), include_psl_private_domains=True)


def registrable(domain: str) -> str:
    parts = _extractor()(domain)
    if parts.domain and parts.suffix:
        return f"{parts.domain}.{parts.suffix}"
    return domain


def has_public_suffix(domain: str) -> bool:
    parts = _extractor()(domain)
    return bool(parts.domain and parts.suffix)


def registrable_label(domain: str) -> str:
    return _extractor()(domain).domain or domain.split(".")[0]


def split_suffix(domain: str) -> tuple[str, str]:
    parts = _extractor()(domain)
    name = ".".join(part for part in (parts.subdomain, parts.domain) if part)
    return name, parts.suffix


def self_and_parents(domain: str) -> list[str]:
    base = registrable(domain)
    labels = domain.split(".")
    chain = [".".join(labels[i:]) for i in range(len(labels))]
    if base in chain:
        return chain[: chain.index(base) + 1]
    return chain[:-1] or [domain]


def shared_platform(domain: str) -> str | None:
    parts = _extractor()(domain)
    return parts.suffix if parts.is_private else None


@lru_cache(maxsize=1)
def _public_extractor() -> tldextract.TLDExtract:
    cache_dir = Path.home() / ".cache" / "issue-triage" / "tldextract"
    return tldextract.TLDExtract(cache_dir=str(cache_dir), include_psl_private_domains=False)


@lru_cache(maxsize=1)
def _platform_suffixes() -> frozenset[str]:
    public = _public_extractor().tlds
    every = (suffix.removeprefix("*.").removeprefix("!") for suffix in _extractor().tlds)
    return frozenset(every) - frozenset(public)


def hosted_platform(domain: str) -> str | None:
    suffixes = _platform_suffixes()
    if domain in suffixes:
        return domain
    tail = f".{domain}"
    return min((suffix for suffix in suffixes if suffix.endswith(tail)), key=len, default=None)

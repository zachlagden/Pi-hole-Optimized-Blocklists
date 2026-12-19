import json
import re
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

from triage.domains import clean_domain
from triage.policy import SCANNER_GUI_HOSTS
from triage.reputation import _registrar_name

BLOB_RE = re.compile(r"/([^/]+)/([^/]+)/blob/([^/]+)/(.+)")
ANCHOR_RE = re.compile(r"L(\d{1,7})(?:-L(\d{1,7}))?")
CONTEXT_LINES = 3
MAX_QUOTED_LINES = 12
MAX_LINE_CHARS = 160
RDAP_TYPES = {"application/rdap+json", "application/json"}
RDAP_EVENTS = (("registration", "registered"), ("expiration", "expires"), ("last changed", "last changed"))
VIRUSTOTAL_NOTE = "The bot's own VirusTotal lookup covers this."
SCANNER_NOTE = (
    "Scanner result pages need a browser session, so the bot does not fetch them. "
    "Its own VirusTotal lookup is the scanner evidence in this report."
)
LIST_NOTE = "The published-list check in this report covers this download."


@dataclass(frozen=True)
class RawFile:
    url: str
    name: str
    ref: str
    first: int | None = None
    last: int | None = None


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _within(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def github_raw(url: str, anchor: str = "") -> RawFile | None:
    parts = urlsplit(url)
    match = BLOB_RE.fullmatch(parts.path)
    if parts.scheme != "https" or _host(url) != "github.com" or match is None:
        return None
    owner, repo, ref, path = match.groups()
    lines = ANCHOR_RE.fullmatch(anchor)
    first = int(lines.group(1)) if lines else None
    last = int(lines.group(2)) if lines and lines.group(2) else first
    if first is not None and last is not None and last < first:
        last = first
    return RawFile(
        f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}", path.rsplit("/", 1)[-1], ref[:10], first, last,
    )


def _clip(line: str) -> str:
    return " ".join(line.replace("|", " / ").split())[:MAX_LINE_CHARS]


def quote_lines(text: str, raw: RawFile, limit: int) -> str:
    if raw.first is None or raw.last is None:
        return (f"Start of {raw.name} at {raw.ref}: " + " ".join(text.split()))[:limit]
    lines = text.splitlines()
    if raw.first < 1 or raw.first > len(lines):
        return f"{raw.name} at {raw.ref} has {len(lines)} lines, so linked line {raw.first} does not exist."
    last = min(raw.last, len(lines), raw.first + MAX_QUOTED_LINES - 1)
    spread = CONTEXT_LINES if last == raw.first else 0
    start, end = max(1, raw.first - spread), min(len(lines), last + spread)
    linked = f"line {raw.first}" if last == raw.first else f"lines {raw.first} to {last}"
    quoted = "; ".join(f"{number}: {_clip(lines[number - 1])}" for number in range(start, end + 1))
    around = f" Lines {start} to {end}" if spread else " They read"
    head = f"Linked {linked} of {raw.name} at {raw.ref}"
    if last == raw.first:
        head += f" reads: {_clip(lines[raw.first - 1])}."
    else:
        head += "."
    return f"{head}{around}: {quoted}"[:limit]


def _verbatim(line: str) -> str:
    return " ".join(line.split())[:MAX_LINE_CHARS]


def linked_lines(text: str, raw: RawFile) -> tuple[str, tuple[str, ...]]:
    lines = text.splitlines()
    if raw.first is None or raw.last is None or raw.first < 1 or raw.first > len(lines):
        return "", ()
    last = min(raw.last, len(lines), raw.first + MAX_QUOTED_LINES - 1)
    where = f"line {raw.first}" if last == raw.first else f"lines {raw.first} to {last}"
    return f"{where} of {raw.name} at {raw.ref}", tuple(_verbatim(lines[number - 1]) for number in range(raw.first, last + 1))


def _event_date(value: object) -> str:
    try:
        return date.fromisoformat(str(value)[:10]).isoformat()
    except ValueError:
        return ""


def rdap_summary(body: bytes) -> str | None:
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("objectClassName") != "domain":
        return None
    events = data.get("events")
    dates = {
        str(event.get("eventAction")): _event_date(event.get("eventDate"))
        for event in (events if isinstance(events, list) else []) if isinstance(event, dict)
    }
    facts = [f"{label} {dates[action]}" for action, label in RDAP_EVENTS if dates.get(action)]
    if not facts:
        return None
    try:
        entities = data.get("entities")
        registrar = _registrar_name(entities if isinstance(entities, list) else [])
    except (AttributeError, IndexError, KeyError, TypeError):
        registrar = ""
    if registrar:
        facts.append(f"registrar {_clip(registrar)}")
    statuses = data.get("status")
    status = ", ".join(_clip(str(item))[:40] for item in (statuses if isinstance(statuses, list) else [])[:5])
    if status:
        facts.append(f"status {status}")
    name = clean_domain(str(data.get("ldhName") or "")) or "the linked domain"
    return f"RDAP registration record for {name}: " + ", ".join(facts) + "."


def scanner_note(url: str) -> str | None:
    host = _host(url)
    if _within(host, "virustotal.com"):
        return VIRUSTOTAL_NOTE
    return SCANNER_NOTE if any(_within(host, scanner) for scanner in SCANNER_GUI_HOSTS) else None


def is_list_download(url: str, repository: str) -> bool:
    parts = urlsplit(url)
    host = _host(url)
    path = parts.path.lower()
    if host == "lists.zachlagden.uk":
        return path.startswith("/lists/")
    own = f"/{repository.lower()}/"
    return host in {"media.githubusercontent.com", "raw.githubusercontent.com"} and own in path and "/lists/" in path

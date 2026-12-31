import re
from datetime import date

MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
MONTH = "|".join(MONTHS)
MAX_HEADER_LINES = 60
DATE_LABEL_RE = re.compile(
    r"(?P<label>(?:list )?generation date|last modified|last updated?|timeupdated|updated?|generated(?: on| at)?|date|version)\b\s*:?\s*(?P<value>.+)",
    re.IGNORECASE,
)
COUNT_RE = re.compile(
    r"(?:number of (?:entries|unique domains|domains|rules)|total (?:number of )?(?:entries|domains)|entries|domain count)\s*:\s*(?P<count>\d[\d,. ]*)",
    re.IGNORECASE,
)
ISO_RE = re.compile(r"(?<!\d)(?P<y>20\d\d)[-./](?P<m>\d\d)[-./](?P<d>\d\d)(?!\d)")
COMPACT_RE = re.compile(r"(?<!\d)(?P<y>20\d\d)\.?(?P<m>\d\d)(?P<d>\d\d)(?!\d)")
DAY_FIRST_RE = re.compile(rf"(?<!\d)(?P<d>\d{{1,2}})\s*(?P<m>{MONTH})[a-z]*\.?,?\s*(?P<y>20\d\d|\d\d)(?!\d)", re.IGNORECASE)
MONTH_FIRST_RE = re.compile(rf"\b(?P<m>{MONTH})[a-z]*\.?\s+(?P<d>\d{{1,2}}),?\s+(?P<y>20\d\d)(?!\d)", re.IGNORECASE)
SLASH_RE = re.compile(r"(?<!\d)(?P<a>\d{1,2})/(?P<b>\d{1,2})/(?P<y>20\d\d)(?!\d)")


def header_lines(text: str) -> list[str]:
    lines = [line.strip() for line in text.splitlines()[:MAX_HEADER_LINES]]
    return [line.lstrip("!#; \t") for line in lines if line.startswith(("!", "#", ";"))]


def _date(year: str, month: int, day: int) -> str:
    try:
        return date(int(year) + (2000 if len(year) == 2 else 0), month, day).isoformat()
    except ValueError:
        return ""


def _slash_date(value: str) -> str:
    match = SLASH_RE.search(value)
    if match is None:
        return ""
    first, second = int(match["a"]), int(match["b"])
    if first > 12:
        return _date(match["y"], second, first)
    return _date(match["y"], first, second) if second > 12 else ""


def read_date(value: str) -> str:
    for pattern in (ISO_RE, DAY_FIRST_RE, MONTH_FIRST_RE, COMPACT_RE):
        if match := pattern.search(value):
            month = match["m"].lower()
            return _date(match["y"], MONTHS.index(month) + 1 if month in MONTHS else int(month), int(match["d"]))
    return _slash_date(value)


def header_date(text: str) -> str:
    version = ""
    for line in header_lines(text):
        match = DATE_LABEL_RE.match(line)
        found = read_date(match["value"]) if match else ""
        if match and found and match["label"].lower() != "version":
            return found
        version = version or found
    return version


def header_count(text: str) -> int | None:
    match = next((match for line in header_lines(text) if (match := COUNT_RE.match(line))), None)
    digits = re.sub(r"\D", "", match["count"]) if match else ""
    return int(digits) if digits and len(digits) <= 9 else None

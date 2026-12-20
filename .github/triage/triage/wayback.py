import json
import time
from dataclasses import dataclass
from datetime import date, datetime
from urllib.parse import quote

import httpx

from triage.live import RequestBudget, bounded_get
from triage.plain import request_problem

CDX_URL = (
    "https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp,statuscode"
    "&collapse=timestamp:4&filter=statuscode:200&limit=40"
)
CDX_SECONDS = 10.0
MAX_CDX_BYTES = 64_000
MIN_GAP_YEARS = 3
USER_AGENT = "issue-triage archive history check"


@dataclass(frozen=True)
class ArchiveHistory:
    domain: str
    captures: tuple[date, ...] = ()
    error: str | None = None

    @property
    def years(self) -> tuple[int, ...]:
        return tuple(sorted({capture.year for capture in self.captures}))

    def gap_before(self, registered: date | None) -> tuple[int, int] | None:
        if registered is None:
            return None
        earlier = [year for year in self.years if year < registered.year]
        if not earlier:
            return None
        start, end = earlier[-1] + 1, registered.year - 1
        return (start, end) if end - start + 1 >= MIN_GAP_YEARS else None


def year_ranges(years: tuple[int, ...]) -> str:
    ranges: list[list[int]] = []
    for year in years:
        if ranges and year == ranges[-1][1] + 1:
            ranges[-1][1] = year
        else:
            ranges.append([year, year])
    return ", ".join(str(first) if first == last else f"{first} to {last}" for first, last in ranges)


def describe(history: ArchiveHistory, registered: date | None) -> str:
    if history.error:
        return (
            f"The Wayback Machine could not be checked for {history.domain}, because {request_problem(history.error)}. "
            "Its archive history is unknown."
        )
    years = history.years
    if not years:
        return f"The Wayback Machine has no archived copy of {history.domain} that loaded."
    held = f"The Wayback Machine has archived copies of {history.domain} that loaded"
    if len(years) == 1:
        text = f"{held}, all from {years[0]}."
    elif years[-1] - years[0] + 1 == len(years):
        text = f"{held} for every year from {years[0]} to {years[-1]}."
    else:
        text = f"{held}, the first in {years[0]} and the last in {years[-1]} (years with a copy: {year_ranges(years)})."
    if gap := history.gap_before(registered):
        text += f" It has none from {gap[0]} to {gap[1]}, the years before the current registration began on {registered}."
    return text


def _captures(rows: object) -> tuple[date, ...]:
    found: list[date] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, list) or not row or not isinstance(row[0], str):
            continue
        try:
            found.append(datetime.strptime(row[0][:8], "%Y%m%d").date())
        except ValueError:
            continue
    return tuple(sorted(found))


def history(domain: str, seconds: float = CDX_SECONDS) -> ArchiveHistory:
    budget = RequestBudget(remaining=2, deadline=time.monotonic() + seconds)
    with httpx.Client(timeout=seconds, follow_redirects=False, trust_env=False, headers={"User-Agent": USER_AGENT}) as client:
        response = bounded_get(client, CDX_URL.format(domain=quote(domain)), max_body=MAX_CDX_BYTES, max_redirects=1, budget=budget)
    if response.error:
        return ArchiveHistory(domain, error=response.error)
    if response.status != 200:
        return ArchiveHistory(domain, error=f"HTTP {response.status}")
    try:
        rows = json.loads(response.body or b"[]")
    except ValueError:
        return ArchiveHistory(domain, error="unreadable answer")
    if not isinstance(rows, list):
        return ArchiveHistory(domain, error="unreadable answer")
    return ArchiveHistory(domain, _captures(rows))

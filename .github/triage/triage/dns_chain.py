import ipaddress
import json
import time
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from triage.domains import is_valid_domain
from triage.live import RequestBudget, bounded_get

RESOLVERS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
MAX_HOPS = 8
MAX_ANSWER_BYTES = 64_000
LOOKUP_SECONDS = 10.0
RECORD_A = 1
RECORD_CNAME = 5
STATUS_OK = 0
STATUS_NO_SUCH_NAME = 3
USER_AGENT = "issue-triage DNS check"


@dataclass(frozen=True)
class Chain:
    host: str
    hops: tuple[str, ...] = ()
    addresses: tuple[str, ...] = ()
    error: str | None = None

    @property
    def names(self) -> tuple[str, ...]:
        return (self.host, *self.hops)

    @property
    def arrow(self) -> str:
        return " → ".join(self.names)


def _name(value: object) -> str:
    name = str(value or "").rstrip(".").lower()
    return name if is_valid_domain(name) else ""


def _is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _records(data: object) -> list[dict[str, object]]:
    answers = data.get("Answer") if isinstance(data, dict) else None
    return [answer for answer in answers if isinstance(answer, dict)] if isinstance(answers, list) else []


def parse_answer(host: str, data: object) -> Chain:
    status = data.get("Status") if isinstance(data, dict) else None
    if status not in {STATUS_OK, STATUS_NO_SUCH_NAME}:
        return Chain(host, error=f"DNS status {status}")
    aliases: dict[str, str] = {}
    addresses: dict[str, list[str]] = {}
    for record in _records(data):
        name = _name(record.get("name"))
        if record.get("type") == RECORD_CNAME and name and (target := _name(record.get("data"))):
            aliases.setdefault(name, target)
        elif record.get("type") == RECORD_A and name:
            addresses.setdefault(name, []).append(str(record.get("data") or ""))
    hops: list[str] = []
    current = host
    while current in aliases and len(hops) < MAX_HOPS:
        current = aliases[current]
        if current == host or current in hops:
            return Chain(host, error="CNAME loop")
        hops.append(current)
    found = tuple(sorted(addresses.get(current, [])))
    if not all(_is_public(address) for address in found):
        return Chain(host, error="resolves to a non-public address")
    return Chain(host, tuple(hops), found)


def resolve_chain(host: str, client: httpx.Client, budget: RequestBudget) -> Chain:
    if not is_valid_domain(host):
        return Chain(host, error="not a valid hostname")
    error = "not checked"
    for resolver in RESOLVERS:
        response = bounded_get(
            client, f"{resolver}?name={quote(host)}&type=A", max_body=MAX_ANSWER_BYTES, max_redirects=0, budget=budget,
        )
        if response.error or response.status != 200:
            error = response.error or f"HTTP {response.status}"
            continue
        try:
            return parse_answer(host, json.loads(response.body))
        except ValueError:
            error = "unreadable DNS answer"
    return Chain(host, error=error)


def dns_client() -> httpx.Client:
    return httpx.Client(
        timeout=5, follow_redirects=False, trust_env=False,
        headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
    )


def resolve_chains(hosts: list[str], seconds: float = LOOKUP_SECONDS) -> list[Chain]:
    budget = RequestBudget(remaining=len(hosts) * len(RESOLVERS), deadline=time.monotonic() + seconds)
    with dns_client() as client:
        return [resolve_chain(host, client, budget) for host in hosts]


def resolve_host(host: str) -> Chain:
    return resolve_chains([host])[0]

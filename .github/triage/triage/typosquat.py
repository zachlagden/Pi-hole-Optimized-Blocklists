import re
from dataclasses import dataclass

from triage.domains import registrable, registrable_label, shared_platform, split_suffix
from triage.services import AWS_REGION_WORDS, CNAME_TARGET_SUFFIXES, SERVICES, Service

MIN_BRAND_LENGTH = 5
MAX_JOINED_PIECES = 3
REGION_RE = re.compile(
    r"(?<![a-z0-9])(?:us|eu|ap|sa|ca|me|af|il|mx|cn)[._-]?(?:gov[._-]?)?"
    r"(?:northeast|northwest|southeast|southwest|north|south|east|west|central)[._-]?[1-9](?![a-z0-9])"
)
SERVICE_NAMES = frozenset(name for service in SERVICES for name in service.names)
SERVICE_WORDS = frozenset(word for service in SERVICES for word in service.words) | AWS_REGION_WORDS


@dataclass(frozen=True)
class Lookalike:
    brand: str
    rank: int
    reason: str


@dataclass(frozen=True)
class Imitation:
    service: str
    reason: str


def edit_distance(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    before_previous: list[int] = []
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            best = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and left_char == right[j - 2] and left[i - 2] == right_char:
                best = min(best, before_previous[j - 2] + 1)
            current.append(best)
        before_previous, previous = previous, current
    return previous[-1]


def _reason(label: str, brand_label: str) -> str | None:
    if len(brand_label) < MIN_BRAND_LENGTH or label == brand_label:
        return None
    limit = 1 if len(brand_label) < 10 else 2
    if abs(len(label) - len(brand_label)) <= limit and edit_distance(label, brand_label) <= limit:
        return "one or two characters away"
    tokens = label.replace("_", "-").split("-")
    if brand_label in tokens and len(tokens) > 1:
        return "brand name plus extra words"
    return None


def find_lookalikes(domain: str, ranks: dict[str, int], pool: int, limit: int = 5) -> list[Lookalike]:
    own = registrable(domain)
    own_rank = ranks.get(own)
    if own_rank is not None and own_rank <= pool:
        return []
    label = registrable_label(domain)
    found: list[Lookalike] = []
    for brand, rank in ranks.items():
        if rank > pool or brand == own:
            continue
        if reason := _reason(label, brand.split(".")[0]):
            found.append(Lookalike(brand, rank, reason))
    return sorted(found, key=lambda item: item.rank)[:limit]


def _split_compound(piece: str) -> tuple[str, str] | None:
    for name in SERVICE_NAMES:
        if piece.startswith(name) and piece[len(name):] in SERVICE_WORDS:
            return name, piece[len(name):]
        if piece.endswith(name) and piece[:-len(name)] in SERVICE_WORDS:
            return name, piece[:-len(name)]
    return None


def _terms(labels: list[str]) -> dict[str, bool]:
    found: dict[str, bool] = {}
    for position, label in enumerate(labels):
        registered = position == len(labels) - 1
        pieces = [piece for piece in re.split(r"[-_]", label) if piece]
        terms = [
            "".join(pieces[start:start + count])
            for count in range(1, MAX_JOINED_PIECES + 1) for start in range(len(pieces) - count + 1)
        ]
        for piece in pieces:
            terms += _split_compound(piece) or ()
        for term in terms:
            found[term] = found.get(term, False) or registered
    return found


@dataclass(frozen=True)
class _Host:
    apex: str
    name: str
    suffix: str
    on_platform: bool

    @property
    def labels(self) -> list[str]:
        return self.name.split(".")


def _under(name: str, parents: tuple[str, ...]) -> bool:
    return any(name == parent or name.endswith("." + parent) for parent in parents)


def _owned(service: Service, host: _Host) -> bool:
    if host.apex in service.domains or host.suffix in service.suffixes or _under(host.suffix, service.domains):
        return True
    return not host.on_platform and host.labels[-1] in service.owned_labels


def _stranger(service: Service, host: _Host) -> str:
    return f"but {host.apex} is not a domain {service.owner} is known to use"


def _spelled_out(service: Service, host: _Host) -> str | None:
    subdomain = "." + ".".join(host.labels[:-1]) + "."
    address = next((address for address in service.spelled_out if f".{address}." in subdomain), None)
    return f"it spells out {address}, {_stranger(service, host)}" if address else None


def _region(service: Service, host: _Host, terms: dict[str, bool]) -> str | None:
    if service.name != "AWS":
        return None
    match = REGION_RE.search(host.name)
    words = sorted(word for word in AWS_REGION_WORDS if word in terms)
    if match is None or not words:
        return None
    registered_from = host.name.rfind(".") + 1
    if match.end() <= registered_from and not any(terms[word] for word in words):
        return None
    return f'it combines an AWS region label, {match.group(0)}, with "{words[0]}", {_stranger(service, host)}'


def _named(service: Service, host: _Host, terms: dict[str, bool]) -> str | None:
    names = [name for name in service.names if name in terms]
    words = sorted(word for word in service.words if word in terms)
    if not names or not words or not any(terms[term] for term in names + words):
        return None
    return f'it combines "{names[0]}" with "{words[0]}", {_stranger(service, host)}'


def find_imitation(domain: str, ranks: dict[str, int], pool: int) -> Imitation | None:
    apex = registrable(domain)
    name, suffix = split_suffix(domain)
    own_rank = ranks.get(apex)
    if not name or not suffix or (own_rank is not None and own_rank <= pool) or _under(domain, CNAME_TARGET_SUFFIXES):
        return None
    host = _Host(apex, name, suffix, shared_platform(domain) is not None)
    terms = _terms(host.labels)
    for service in SERVICES:
        if _owned(service, host):
            continue
        spelled_out = _spelled_out(service, host) if own_rank is None else None
        reason = spelled_out or _region(service, host, terms) or _named(service, host, terms)
        if reason:
            return Imitation(service.name, reason)
    return None

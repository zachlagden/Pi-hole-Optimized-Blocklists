from dataclasses import dataclass

from triage.evidence import Evidence
from triage.listing import listing_status
from triage.signals import NOTE, TOWARD_ALLOW, TOWARD_BLOCK, Signal
from triage.text import safe

MAX_DECIDING = 4
LEAN_LABEL = {TOWARD_BLOCK: "Points to block", TOWARD_ALLOW: "Points to allow", NOTE: "Note"}


@dataclass(frozen=True)
class Verdict:
    request: str
    listing: str = ""
    next_step: str = ""
    deciding: tuple[Signal, ...] = ()
    others: tuple[Signal, ...] = ()

    def line(self) -> str:
        parts = [f"{self.request[:1].upper()}{self.request[1:]}."]
        if self.listing:
            parts.append(self.listing)
        if self.next_step:
            parts.append(f"Suggested next step: {self.next_step[:1].lower()}{self.next_step[1:]}")
        return " ".join(parts)


def signal_text(signal: Signal) -> str:
    return f"{LEAN_LABEL[signal.lean]}: {safe(signal.text, 600)}"


def request_text(evidence: Evidence) -> str:
    request = evidence.request
    if request.kind == "block":
        return f"block `{evidence.domain}` as {request.category or 'malicious'}"
    return f"allow `{evidence.domain}` (false positive report)"


def _sentence(step: str) -> str:
    step = step.strip()
    if not step:
        return ""
    return step[:1].upper() + step[1:] + ("" if step.endswith((".", "!", "?")) else ".")


def _split(signals: list[Signal]) -> tuple[tuple[Signal, ...], tuple[Signal, ...]]:
    ranked = sorted(range(len(signals)), key=lambda index: (signals[index].lean == NOTE, index))
    return tuple(signals[index] for index in ranked[:MAX_DECIDING]), tuple(signals[index] for index in ranked[MAX_DECIDING:])


def build(evidence: Evidence, signals: list[Signal]) -> Verdict:
    status = listing_status(evidence)
    deciding, others = _split(signals)
    return Verdict(
        request=request_text(evidence),
        listing=safe(status.summary, 600) if status else "",
        next_step=_sentence(safe(status.next_step, 300)) if status else "",
        deciding=deciding,
        others=others,
    )

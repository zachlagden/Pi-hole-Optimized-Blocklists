import re

from triage import report_sections, verdict
from triage.ai_review import MODEL_NAME, UNAVAILABLE_NOTICE, Review, for_publication
from triage.evidence import Evidence
from triage.github_api import MARKER
from triage.issue_form import domain_source_text
from triage.publication_safety import trim_sentences
from triage.report_sections import (
    live_lines,
    material_lines,
    registration_lines,
    repository_lines,
    source_rows,
    virustotal_lines,
)
from triage.signals import Signal
from triage.signals import provider_flags as _provider_flags
from triage.text import safe
from triage.verdict import LEAN_LABEL, signal_text

FOOTER = (
    "<sub>This report collects evidence for the maintainer and changes no list. Upstream results reflect today's feeds, "
    "and the published-list lines reflect the last weekly build. The triage runs again when the issue is edited or "
    "someone adds useful information.</sub>"
)
MATERIALS_NOTE = (
    "Links from the issue and its comments. What they say is not verified, and a related issue or source is not "
    "evidence for blocking by association."
)
SUGGESTION_TEXT = {
    "already_handled": "no change needed, the lists already do what this issue asks",
    "needs_info": "needs info",
}

__all__ = ["MARKER", "comment_markdown", "evidence_note", "facts_text", "first_sentence", "label_lines", "live_lines", "safe"]


def facts_text(evidence: Evidence, signals: list[Signal], bar: tuple[bool, str] | None) -> str:
    sections = [
        ("Repository", repository_lines(evidence)),
        ("Upstream sources that list it or a parent", [row.strip("| ").replace(" | ", ", ") for row in source_rows(evidence)] or ["none"]),
        ("Reputation", virustotal_lines(evidence) + registration_lines(evidence)),
        ("Live site", live_lines(evidence)),
        ("Referenced materials (source claims remain unverified)", material_lines(evidence)),
        ("Signals", [f"{LEAN_LABEL[s.lean]}: {safe(s.text, 600)}" for s in signals] or ["none"]),
    ]
    if bar is not None:
        sections.append(("Automated block corroboration", [("met: " if bar[0] else "not met: ") + safe(bar[1], 600)]))
    return "\n".join(f"{title}:\n" + "\n".join(f"- {line}" for line in lines) for title, lines in sections)


def suggestion_text(recommendation: str) -> str:
    return SUGGESTION_TEXT.get(recommendation, recommendation.replace("_", " "))


def _review_block(review: Review | None) -> list[str]:
    if review is None:
        return []
    heading = [f"### AI view ({MODEL_NAME}, advisory only)", ""]
    if review.error:
        return heading + [UNAVAILABLE_NOTICE, ""]
    review = for_publication(review)
    lines = heading + [
        f"**Suggests:** {suggestion_text(review.recommendation)} ({review.confidence} confidence)",
        "",
    ]
    if review.basis:
        lines += [review.basis, ""]
    lines += [
        f"**Impact:** {review.impact or 'unclear'}. {review.impact_reason}",
        "",
    ]
    if review.site:
        lines += [f"**What the site is:** {review.site}", ""]
    lines += [f"- {reason}" for reason in review.reasons]
    if review.suggested_entry:
        lines += ["", f"**Suggested entry:** `{review.suggested_entry.replace('`', '')}`"]
    if review.questions:
        lines += ["", "**Questions for the reporter:**"] + [f"- {q}" for q in review.questions]
    return lines + [""]


def _bullets(lines: list[str]) -> list[str]:
    return [f"- {line}" for line in lines] + [""]


def _section(title: str, lines: list[str]) -> list[str]:
    return [f"#### {title}", ""] + _bullets(lines)


def _details(summary: str, body: list[str]) -> list[str]:
    return ["<details>", f"<summary>{summary}</summary>", ""] + body + ["</details>", ""]


def label_lines(notes: list[str]) -> list[str]:
    if not notes:
        return []
    return _section("Labels set by the AI", [safe(note, 300) for note in notes])


def _verdict_lines(evidence: Evidence, found: verdict.Verdict, bar: tuple[bool, str] | None) -> list[str]:
    facts = [f"**Request:** {found.request}"]
    if found.listing:
        facts.append(f"**Listing status:** {found.listing}")
    if found.next_step:
        facts.append(f"**Suggested next step:** {found.next_step}")
    lines = _bullets(facts)
    if note := domain_source_text(evidence.request):
        lines += [safe(note, 600), ""]
    lines += ["**Signals that decide it**", ""]
    lines += _bullets([signal_text(signal) for signal in found.deciding] or ["No strong signals either way"])
    if bar is not None:
        lines += [f"**Automated block corroboration:** {'met' if bar[0] else 'not met'}. {safe(bar[1], 600)}", ""]
    return lines


def _evidence_details(evidence: Evidence, found: verdict.Verdict) -> list[str]:
    body: list[str] = []
    if found.others:
        body += _section("Other signals", [signal_text(signal) for signal in found.others])
    body += _section("This repository", repository_lines(evidence))
    body += ["#### Upstream sources", ""]
    rows = source_rows(evidence)
    if rows:
        body += ["| Source | Category | Entry | Effect on this domain |", "|---|---|---|---|"] + rows + [""]
    else:
        body += [f"None of the {len(evidence.sources)} upstream sources list it or a parent domain.", ""]
    if evidence.failed_sources:
        failed = ", ".join(f"{r.source.name} ({safe(r.error or '', 40)})" for r in evidence.failed_sources)
        body += [f"Could not check: {failed}", ""]
    body += _section("Reputation", virustotal_lines(evidence) + registration_lines(evidence))
    stated = [signal_text(signal) for signal in found.deciding + found.others]
    body += _section("Live site", [line for line in live_lines(evidence) if not any(line in text for text in stated)])
    if evidence.failures:
        body += _section("Checks that failed", [safe(failure, 200) for failure in evidence.failures])
    count = len(evidence.failures) + len(evidence.failed_sources)
    failed_note = f" ({count} {'check' if count == 1 else 'checks'} failed)" if count else ""
    return _details(f"Evidence: this repository, upstream sources, reputation and live site{failed_note}", body)


def _material_details(evidence: Evidence) -> list[str]:
    lines = material_lines(evidence)
    if not lines:
        return []
    shown = sum(report_sections.is_shown(material, evidence.domain) for material in evidence.materials)
    return _details(f"Referenced materials ({shown} {'link' if shown == 1 else 'links'})", [MATERIALS_NOTE, ""] + _bullets(lines))


def _run_details(history: list[str] | None, label_notes: list[str]) -> list[str]:
    runs = [safe(entry, 300) for entry in history] if history and len(history) > 1 else []
    if not runs and not label_notes:
        return []
    body = _bullets(runs) if runs else []
    body += label_lines(label_notes)
    title = f"Triage history ({len(runs)} runs)" if runs else "Labels set by the AI in this run"
    return _details(title, body)


def comment_markdown(
    evidence: Evidence,
    signals: list[Signal],
    bar: tuple[bool, str] | None,
    review: Review | None,
    label_notes: list[str],
    history: list[str] | None = None,
    state_marker: str = "",
) -> str:
    found = verdict.build(evidence, signals)
    lines = [MARKER, f"## Triage report: `{evidence.domain}`", ""]
    lines += _verdict_lines(evidence, found, bar)
    lines += _review_block(review)
    lines += _evidence_details(evidence, found)
    lines += _material_details(evidence)
    lines += _run_details(history, label_notes)
    lines += [FOOTER]
    if state_marker:
        lines.append(state_marker)
    return "\n".join(lines)


def evidence_note(evidence: Evidence) -> str:
    parts = []
    for vt in evidence.virustotal:
        if vt.found and vt.malicious + vt.suspicious:
            names = ", ".join(vt.reputable_hits[:4])
            parts.append(f"VT {vt.malicious + vt.suspicious}/{vt.total} for {vt.domain}" + (f" incl. {names}" if names else ""))
    created = evidence.registration.created if evidence.registration else None
    if created and not evidence.platform:
        parts.append(f"registered {created}")
    parts += [flag for flag in _provider_flags(evidence)]
    return "; ".join(parts)


def first_sentence(text: str, limit: int = 180) -> str:
    text = (text or "").replace("&lt;", "<").replace("&gt;", ">").strip()
    ending = re.search(r"[.!?](?=\s|$)", text)
    sentence = text[:ending.end()] if ending else text
    return trim_sentences(sentence, limit).rstrip(".")

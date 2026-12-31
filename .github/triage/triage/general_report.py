from dataclasses import dataclass
from datetime import date

from triage import general_steps
from triage.ai_review import IMPACT_NOTE, MODEL_NAME, UNAVAILABLE_NOTICE
from triage.discord import plain_embed
from triage.evidence import Evidence
from triage.feed_copies import FeedCopy
from triage.general_evidence import GeneralEvidence
from triage.general_facts import affected_line, build_line, joined, project_lines, source_lines, unread_lines, website_line
from triage.general_review import FEATURE, LISTS, MISSING_TEXT, OTHER, PROJECT, QUESTION, SOURCE, WEBSITE, View
from triage.github_api import MARKER
from triage.plain import check_failure
from triage.render import _bullets, _details
from triage.report_sections import material_lines
from triage.source_check import SourceCheck
from triage.text import code, safe

FOOTER = (
    "<sub>This report collects facts for the maintainer and changes no list. The maintainer decides and writes any reply. "
    "The triage runs again when the issue is edited or someone adds useful information.</sub>"
)
FEEDS_NOTE = "The bot read the start of each file, which holds its date and its number of entries."
LINKS_NOTE = "Links from the issue and its comments. What they say is not verified."
LIST_DOWNLOADS = "Download addresses of the published lists, which the bot does not open as pages"
SUBJECTS = {
    LISTS: "the published lists",
    WEBSITE: "the Zach's Lists website",
    PROJECT: "the project",
    FEATURE: "a feature request",
    QUESTION: "a question",
    OTHER: "a general issue",
}
ABOUT = {
    LISTS: "the published lists or the weekly build",
    WEBSITE: "the Zach's Lists website",
    PROJECT: "the project itself, such as its docs, its bot or its forms",
    FEATURE: "a change the reporter would like",
    QUESTION: "a question about the project",
    OTHER: "something none of the usual subjects covers",
}
DOCS_TOPICS = {LISTS, PROJECT, FEATURE, QUESTION, OTHER}


@dataclass(frozen=True)
class Reading:
    topic: str
    impact: str
    impact_reason: str
    measured: bool
    step: str
    missing: tuple[str, ...] = ()


def read(view: View, label: str, evidence: GeneralEvidence) -> Reading:
    topic = view.topic or general_steps.fallback_topic(label, evidence)
    if topic == SOURCE and not evidence.sources:
        topic = OTHER
    measured = general_steps.measured_high(topic, evidence)
    return Reading(
        topic, "high" if measured else view.impact, measured or IMPACT_NOTE, bool(measured), general_steps.next_step(view, topic, evidence),
        tuple(general_steps.still_missing(view, topic, evidence)),
    )


def _names(evidence: GeneralEvidence) -> str:
    return joined([safe(source.name, 80) for source in evidence.sources])


def about(reading: Reading, evidence: GeneralEvidence) -> str:
    return f"a source of these lists, {_names(evidence)}" if reading.topic == SOURCE else ABOUT[reading.topic]


def subject(reading: Reading, evidence: GeneralEvidence) -> str:
    return _names(evidence) if reading.topic == SOURCE else SUBJECTS[reading.topic]


def affected(evidence: GeneralEvidence) -> str:
    several = len(evidence.sources) > 1
    return " ".join(f"{safe(source.name, 80)}: {affected_line(source)}" if several else affected_line(source) for source in evidence.sources)


def checked_lines(reading: Reading, evidence: GeneralEvidence, today: date) -> list[str]:
    lines: list[str] = []
    if reading.topic == SOURCE:
        lines = [line for source in evidence.sources for line in source_lines(source, today)]
    elif reading.topic == LISTS:
        lines = project_lines(evidence, today)
    elif reading.topic == WEBSITE and evidence.website:
        lines = [website_line(evidence.website)]
    elif reading.topic == PROJECT:
        lines = [build_line(evidence.build, today)]
    return lines + unread_lines(evidence)


def _copy_cell(copy: FeedCopy | None) -> str:
    if copy is None:
        return ""
    if not copy.available:
        return "did not download"
    parts = [copy.dated or "no date", f"{copy.entries:,} entries" if copy.entries is not None else "entries not stated"]
    return ", ".join(parts)


def _feed_table(source: SourceCheck) -> list[str]:
    offered = bool(source.offered_host)
    heads = ["Feed", "Category", "Copy in use", *([f"Copy at {code(source.offered_host)}"] if offered else [])]
    rows = [
        [code(feed.name), feed.category, _copy_cell(feed.current), *([_copy_cell(feed.offered)] if offered else [])]
        for feed in source.feeds
    ]
    return [f"| {' | '.join(cells)} |" for cells in [heads, ["---"] * len(heads), *rows]] + [""]


def _view_block(view: View | None, reading: Reading, evidence: GeneralEvidence) -> list[str]:
    if view is None:
        return []
    heading = [f"### AI view ({MODEL_NAME}, advisory only)", ""]
    if view.error:
        return heading + [UNAVAILABLE_NOTICE, ""]
    lines = [*heading, f"**Impact:** {reading.impact or 'unclear'}. {reading.impact_reason}", ""]
    if view.sections and reading.topic in DOCS_TOPICS:
        lines += [f"**Docs that may answer it:** {joined([section.link(evidence.repository) for section in view.sections])}", ""]
    if reading.missing:
        lines += [f"**Not in the issue:** {joined([MISSING_TEXT[item] for item in reading.missing])}", ""]
    return lines


def _links(evidence: GeneralEvidence) -> list[str]:
    downloads = [material for material in evidence.materials if material.kind == "list download"]
    pages = Evidence(evidence.request, "", "", materials=[item for item in evidence.materials if item.kind != "list download"])
    lines = material_lines(pages)
    if downloads:
        lines.append(f"{LIST_DOWNLOADS}: {', '.join(code(item.url, 240) for item in downloads)}")
    if not lines:
        return []
    shown = len(evidence.materials)
    return _details(f"Referenced materials ({shown} {'link' if shown == 1 else 'links'})", [LINKS_NOTE, "", *_bullets(lines)])


def _runs(history: list[str], notes: list[str]) -> list[str]:
    runs = [safe(entry, 300) for entry in history] if len(history) > 1 else []
    if not runs and not notes:
        return []
    body = _bullets(runs) if runs else []
    if notes:
        body += [*(["#### Labels set in this run", ""] if runs else []), *_bullets([safe(note, 300) for note in notes])]
    return _details(f"Triage history ({len(runs)} runs)" if runs else "Labels set in this run", body)


def comment_markdown(
    evidence: GeneralEvidence, view: View | None, reading: Reading, notes: list[str], history: list[str], state_marker: str, today: date,
) -> str:
    facts = [f"**About:** {about(reading, evidence)}"]
    if reading.topic == SOURCE:
        facts.append(f"**Affected:** {affected(evidence)}")
    facts.append(f"**Suggested next step:** {reading.step}")
    lines = [MARKER, f"## Triage report: {subject(reading, evidence)}", "", *_bullets(facts)]
    if checked := checked_lines(reading, evidence, today):
        lines += ["**What the bot checked**", "", *_bullets(checked)]
    lines += _view_block(view, reading, evidence)
    if reading.topic == SOURCE:
        for source in evidence.sources:
            lines += _details(f"Each feed from {safe(source.name, 80)} ({len(source.feeds)})", [FEEDS_NOTE, "", *_feed_table(source)])
    if evidence.failures:
        lines += _details("Checks that failed", _bullets(list(dict.fromkeys(safe(check_failure(item), 300) for item in evidence.failures))))
    lines += _links(evidence) + _runs(history, notes) + [FOOTER]
    return "\n".join([*lines, state_marker] if state_marker else lines)


def lead(reading: Reading, evidence: GeneralEvidence) -> str:
    parts = [f"This issue is about {about(reading, evidence)}."]
    if reading.topic == SOURCE:
        parts.append(affected(evidence))
    return " ".join([*parts, f"Suggested next step: {reading.step}"])


def embed(number: int, title: str, url: str, evidence: GeneralEvidence, view: View | None, reading: Reading) -> dict:
    result = plain_embed(number, title, url, "other", evidence.request.body[:1500])
    result["fields"] = [{"name": "Impact", "value": reading.impact, "inline": True}] if view and reading.impact else []
    return result

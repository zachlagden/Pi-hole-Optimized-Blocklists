from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from triage import general_report, general_review, history, titles
from triage.ai_review import Classification
from triage.docs_index import docs_sections
from triage.general_evidence import GeneralEvidence, gather
from triage.general_facts import affected_line, project_lines, source_lines, unread_lines
from triage.general_report import Reading
from triage.general_review import SOURCE, View
from triage.github_api import GitHub
from triage.issue_form import IssueRequest
from triage.labels import LabelPlan, plan_impact
from triage.live import extracted_urls
from triage.publication_safety import safe_data
from triage.state import MAX_STORED_BODY, TriageState, body_sha

MAX_URLS = 30
MAX_HISTORY = 10


@dataclass
class GeneralTriage:
    evidence: GeneralEvidence
    view: View | None
    reading: Reading
    title: titles.TitlePlan
    labels: LabelPlan
    state: TriageState
    comment: str
    embed: dict
    lead: str


def thread_urls(request: IssueRequest) -> list[str]:
    return extracted_urls("\n".join([request.body, *(comment.body for comment in request.thread)]), MAX_URLS)


def measured_facts(evidence: GeneralEvidence, today: date) -> list[str]:
    facts = []
    for source in evidence.sources:
        facts.append(f"The issue names {source.name}, a source of this project's lists. {affected_line(source)}")
        facts += source_lines(source, today)
    return facts + project_lines(evidence, today) + unread_lines(evidence)


def title_context(evidence: GeneralEvidence, topic: str) -> str:
    facts = []
    for source in evidence.sources if topic == SOURCE else []:
        facts.append(f"The issue names {source.name}, a source of this project's lists.")
        if source.offered_host or source.loaded_host:
            facts.append(f"{source.offered_host or source.loaded_host} is a host the issue names, and it serves files of {source.name}.")
    measured = f"<facts>\n{safe_data(facts)}\n</facts>\n\n" if facts else ""
    return measured + general_review.linked_pages(evidence)


def _history(previous: TriageState | None, view: View | None, reading: Reading, evidence: GeneralEvidence, trigger: str) -> list[str]:
    today = datetime.now(UTC).date().isoformat()
    outcome = f". The AI view read it as about {general_report.about(reading, evidence)}." if view and not view.error else ", with no AI view."
    if previous is None:
        return [f"{today}: first triage{outcome}"]
    return [*map(history.plain, previous.history), f"{today}: re-run after {trigger or history.MANUAL}{outcome}"][-MAX_HISTORY:]


def next_state(request: IssueRequest, previous: TriageState | None, view: View | None, reading: Reading, evidence: GeneralEvidence, trigger: str) -> TriageState:
    return TriageState(
        body_sha=body_sha(request.body),
        body=request.body[:MAX_STORED_BODY],
        recommendation=reading.topic,
        questions=[general_review.MISSING_TEXT[item] for item in reading.missing],
        seen_comments=[comment.id for comment in request.thread],
        seen_urls=sorted({*thread_urls(request), *(previous.seen_urls if previous else [])}),
        history=_history(previous, view, reading, evidence, trigger),
    )


def triage(
    issue: dict, request: IssueRequest, github: GitHub, repo_root: Path, api_key: str | None, previous: TriageState | None,
    classification: Classification | None, type_plan: LabelPlan, trigger: str, rerun: bool, dry_run: bool, today: date | None = None,
    evidence: GeneralEvidence | None = None,
) -> GeneralTriage:
    today = today or datetime.now(UTC).date()
    request.domain = None
    label = titles.type_label(issue) or ""
    evidence = evidence or gather(request, repo_root, github)
    view = general_review.review(evidence, label, measured_facts(evidence, today), docs_sections(repo_root), api_key) if api_key else None
    if view and view.error and classification:
        view.impact = classification.impact
    reading = general_report.read(view or View(topic=""), label, evidence)
    title = titles.plan(issue, request, previous, api_key, rerun, dry_run, title_context(evidence, reading.topic))
    current = {item["name"] for item in issue.get("labels", [])}
    labels = plan_impact(current, reading.impact, reading.impact_reason, reading.measured)
    state = next_state(request, previous, view, reading, evidence, trigger)
    titles.record(state, title)
    comment = general_report.comment_markdown(
        evidence, view, reading, [*type_plan.notes, *labels.notes], state.history, state.to_marker(), today,
    )
    return GeneralTriage(
        evidence, view, reading, title, labels, state, comment,
        general_report.embed(request.number, title.shown, issue["html_url"], evidence, view, reading),
        general_report.lead(reading, evidence),
    )

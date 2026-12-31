import json
from datetime import date
from functools import cache
from pathlib import Path
from typing import Any

from evals.snapshot import HERE, issue_as_filed, repo_state
from triage import __main__ as triage_main
from triage import general
from triage.feed_copies import FeedCopy
from triage.general_evidence import GeneralEvidence
from triage.general_facts import joined
from triage.github_api import BuildRun, GitHub, Repository
from triage.issue_form import from_issue
from triage.materials import Material
from triage.source_check import FeedCheck, SourceCheck
from triage.titles import type_label

CASES = HERE / "general_cases.json"
REPOSITORY = "zachlagden/Pi-hole-Optimized-Blocklists"
CURRENT = HERE.parents[2]


@cache
def load_cases() -> list[dict[str, Any]]:
    return json.loads(CASES.read_text())


def _copy(data: dict[str, Any] | None) -> FeedCopy | None:
    return FeedCopy(**data) if data else None


def _source(data: dict[str, Any]) -> SourceCheck:
    feeds = [
        FeedCheck(row["name"], row["category"], FeedCopy(**row["current"]), _copy(row.get("offered")), row.get("last_build"))
        for row in data["feeds"]
    ]
    repositories = [Repository(**row) for row in data.get("repositories", [])]
    return SourceCheck(**{**data, "feeds": feeds, "repositories": repositories})


def frozen_evidence(case: dict[str, Any], request: Any) -> GeneralEvidence:
    data = case.get("evidence", {})
    return GeneralEvidence(
        request, REPOSITORY,
        sources=[_source(row) for row in data.get("sources", [])],
        build=BuildRun(**data["build"]) if data.get("build") else None,
        lists={name: FeedCopy(**row) for name, row in data.get("lists", {}).items()},
        website=_copy(data.get("website")),
        materials=[Material(**row) for row in data.get("materials", [])],
    )


def case_issue(case: dict[str, Any]) -> tuple[dict[str, Any], Path]:
    if "issue" in case:
        filed = issue_as_filed(case["issue"])
        return {**filed, "labels": [{"name": case["filed_as"]}]}, repo_state(filed["created_at"])[0]
    return {
        "number": 0, "title": case["title"], "body": case["body"], "labels": [{"name": case["filed_as"]}],
        "user": {"login": "sam"}, "html_url": "https://example.com/issues/0",
    }, CURRENT


def has_any(text: str, groups: list[list[str]]) -> bool:
    return all(any(word.lower() in text.lower() for word in group) for group in groups)


def checks_for(case: dict[str, Any], found: general.GeneralTriage) -> dict[str, bool]:
    view = found.view
    results = {
        "topic": found.reading.topic in case["topics"],
        "impact": found.reading.impact in case["impacts"],
        "title": has_any(found.title.title, case.get("title_has", [])),
        "title_lacks": not any(word.lower() in found.title.title.lower() for word in case.get("title_lacks", [])),
    }
    if "step_has" in case:
        results["step"] = has_any(found.reading.step, [case["step_has"]])
    if "docs" in case:
        chosen = {section.id for section in view.sections} if view else set()
        results["docs"] = bool(chosen & set(case["docs"])) if case["docs"] else not chosen
    if "missing" in case:
        named = set(found.reading.missing)
        results["missing"] = bool(named & set(case["missing"])) if case["missing"] else not named
    return results


def general_case(case: dict[str, Any], api_key: str) -> dict[str, Any]:
    issue, root = case_issue(case)
    classification, type_plan = triage_main.classify_issue(issue, api_key)
    issue = triage_main.with_labels(issue, type_plan)
    label = type_label(issue) or ""
    row: dict[str, Any] = {"id": case["id"], "type": label, "checks": {"type": label in case["types"]}}
    errors = [classification.error] if classification and classification.error else []
    if case.get("topics") and label not in {"blocklist", "whitelist"}:
        request = from_issue(issue)
        today = date.fromisoformat(case["today"]) if "today" in case else None
        found = general.triage(
            issue, request, GitHub("", REPOSITORY, read_only=True), root, api_key, None, classification, type_plan, "", False, True,
            today, frozen_evidence(case, request),
        )
        view = found.view
        errors += [error for error in (view.error if view else None, found.title.error) if error]
        row |= {
            "topic": found.reading.topic, "impact": found.reading.impact, "title": found.title.title, "step": found.reading.step,
            "docs": [section.id for section in view.sections] if view else [], "missing": list(found.reading.missing),
        }
        row["checks"] |= checks_for(case, found)
    failed = [name for name, passed in row["checks"].items() if not passed]
    return row | {"correct": not failed and not errors, "failed": joined(failed), "error": "; ".join(errors), "refusal": any("refusal" in error for error in errors)}

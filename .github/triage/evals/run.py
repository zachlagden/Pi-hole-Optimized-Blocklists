import csv
import json
import os
import threading
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from evals.general import general_case, load_cases
from evals.snapshot import HERE, REPO, all_issue_numbers, issue_as_filed, load_snapshot
from triage import ai_review, domain_extraction, fp_review, titles
from triage.issue_form import from_issue
from triage.labels import IMPACT_LABELS, TYPE_LABELS

RESULTS = HERE / "results"
USD_PER_MILLION = {"input": 0.10, "output": 0.50}
SPEND_LIMIT_USD = 5.0
REPORT_NOTE = "VirusTotal recorded scan, figures copied from the bot's earlier report on this issue"
SETS = ("review", "classify", "titles", "useful", "audience", "extraction", "fp_review", "general")
TYPES_NOT_YET_SET = {285: "general"}
NO_TITLE_BY_HAND = {285}
calls = threading.local()
all_calls: list[dict[str, Any]] = []
lock = threading.Lock()


class _Messages:
    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def create(self, **kwargs: Any) -> Any:
        response = self.inner.create(**kwargs)
        details = getattr(response, "stop_details", None)
        calls.last = {
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "stop_reason": response.stop_reason,
            "refusal_category": getattr(details, "category", None) if response.stop_reason == "refusal" else None,
        }
        return response


class _Client:
    def __init__(self, inner: Any) -> None:
        self.messages = _Messages(inner.messages)


def install(efforts: dict[str, str]) -> None:
    real_client, real_call, real_collect = ai_review._client, ai_review._call_json, ai_review.collect

    def client(api_key: str, timeout: float) -> Any:
        return _Client(real_client(api_key, timeout))

    def call_json(label: str, system: str, content: Any, schema: dict[str, object], api_key: str, effort: Any, max_tokens: int, **kwargs: Any) -> dict[str, Any]:
        used: Any = efforts.get(label, efforts.get("small", effort) if label != "review" else effort)
        calls.last = {}
        record: dict[str, Any] = {"label": label, "effort": used}
        try:
            data = real_call(label, system, content, schema, api_key, used, max_tokens, **kwargs)
            record["data"] = data
            return data
        except ai_review.AIUnavailable as error:
            record["error"] = f"{error.kind}: {error.detail}"
            raise
        finally:
            record |= getattr(calls, "last", {})
            calls.record = record
            with lock:
                all_calls.append(record)

    def collect(*args: Any, **kwargs: Any) -> list[Any]:
        return [
            replace(item, source=REPORT_NOTE) if item.id.startswith("vt.") else item
            for item in real_collect(*args, **kwargs)
        ]

    setattr(ai_review, "_client", client)
    setattr(ai_review, "_call_json", call_json)
    setattr(ai_review, "collect", collect)


def last_call() -> dict[str, Any]:
    record = getattr(calls, "record", {})
    calls.record = {}
    return record


def cost(records: list[dict[str, Any]]) -> dict[str, Any]:
    tokens_in = sum(record.get("input_tokens", 0) for record in records)
    tokens_out = sum(record.get("output_tokens", 0) for record in records)
    usd = tokens_in * USD_PER_MILLION["input"] / 1e6 + tokens_out * USD_PER_MILLION["output"] / 1e6
    return {"calls": len(records), "input_tokens": tokens_in, "output_tokens": tokens_out, "usd": round(usd, 5)}


def entry_parts(entry: str) -> tuple[str, bool]:
    entry = (entry or "").strip()
    if entry.startswith("||") and entry.endswith("^"):
        return entry[2:-1], True
    return entry, False


def grade(recommendation: str, case: dict[str, Any]) -> str:
    expected = set(case["expected"])
    if recommendation == "decline" and "already_handled" not in ai_review.RECOMMENDATIONS and "already_handled" in expected:
        return "exact"
    if recommendation in expected:
        return "exact"
    return "acceptable" if recommendation in case["acceptable"] else "wrong"


def review_case(case: dict[str, Any], api_key: str) -> dict[str, Any]:
    snapshot = load_snapshot(case["issue"])
    if snapshot is None:
        return {"issue": case["issue"], "skipped": "no snapshot"}
    review = ai_review.review(snapshot["evidence"], api_key, None, today=snapshot["today"])
    record = last_call()
    raw = record.get("data") or {}
    host, subdomains = entry_parts(review.suggested_entry)
    raw_host, _ = entry_parts(str(raw.get("suggested_entry", "")))
    wanted_entry = bool(case["entry_host"]) and review.recommendation in {"block", "allow"}
    kind = snapshot["meta"]["kind"]
    row = {
        "issue": case["issue"],
        "domain": snapshot["meta"]["domain"],
        "kind": kind,
        "expected": case["expected"],
        "raw": raw.get("recommendation", ""),
        "raw_confidence": raw.get("confidence", ""),
        "raw_grade": grade(str(raw.get("recommendation", "")), case) if raw else "failed",
        "raw_supporting": raw.get("supporting_observation_ids", []),
        "published": review.recommendation if not review.error else "",
        "confidence": review.confidence,
        "grade": grade(review.recommendation, case) if not review.error else "failed",
        "basis": review.basis,
        "entry": review.suggested_entry,
        "entry_host_match": (host == case["entry_host"]) if wanted_entry else None,
        "entry_scope_match": (subdomains == case["entry_subdomains"]) if wanted_entry and kind == "block" and "entry_subdomains" in case else None,
        "forbidden_entry": bool(case.get("forbidden_entry")) and raw_host == case.get("forbidden_entry"),
        "site": review.site if not review.error else "",
        "site_ids": review.site_observation_ids,
        "reasons": len(review.reasons),
        "error": review.error or "",
        "refusal": record.get("stop_reason") == "refusal",
        "refusal_category": record.get("refusal_category"),
        "input_tokens": record.get("input_tokens", 0),
        "output_tokens": record.get("output_tokens", 0),
    }
    return row


def classify_case(number: int, api_key: str) -> dict[str, Any]:
    issue = issue_as_filed(number)
    filed = sorted(label["name"] for label in issue["labels"])
    result = ai_review.classify(issue["title"], issue.get("body") or "", filed, api_key)
    record = last_call()
    final_type = TYPES_NOT_YET_SET.get(number) or next((name for name in issue["final_labels"] if name in TYPE_LABELS), "")
    final_impact = next((key for key, label in IMPACT_LABELS.items() if label in issue["final_labels"]), "")
    return {
        "issue": number, "expected": final_type, "got": result.type, "correct": result.type == final_type,
        "impact_expected": final_impact, "impact": result.impact, "impact_agrees": result.impact == final_impact,
        "error": result.error or "", "refusal": record.get("stop_reason") == "refusal",
    }


def title_stem(title: str) -> str:
    return title.split(" (")[0] if title.startswith(("[False Positive]", "[Block]")) else title.split("]")[0]


def title_case(number: int, api_key: str) -> dict[str, Any]:
    issue = issue_as_filed(number)
    request = from_issue(issue)
    plan = titles.plan(issue, request, None, api_key, False, True)
    record = last_call()
    return {
        "issue": number, "expected": issue["final_title"], "got": plan.title, "exact": plan.title == issue["final_title"],
        "stem": title_stem(plan.title) == title_stem(issue["final_title"]), "called": bool(record),
        "error": plan.error or "", "refusal": record.get("stop_reason") == "refusal",
    }


def useful_case(case: dict[str, Any], api_key: str) -> dict[str, Any]:
    try:
        useful, _ = ai_review.is_useful(case["context"], case["messages"], api_key)
        error = ""
    except ai_review.AIUnavailable as failure:
        useful, error = None, str(failure)
    record = last_call()
    return {"id": case["id"], "expected": case["useful"], "got": useful, "correct": useful == case["useful"], "error": error, "refusal": record.get("stop_reason") == "refusal"}


def audience_case(case: dict[str, Any], api_key: str) -> dict[str, Any]:
    ai_review.reporter_reply({"reporter": case["reporter"]}, api_key)
    record = last_call()
    got = (record.get("data") or {}).get("audience", "")
    return {"id": case["id"], "expected": case["audience"], "got": got, "correct": got == case["audience"], "error": record.get("error", ""), "refusal": record.get("stop_reason") == "refusal"}


def extraction_case(case: dict[str, Any], api_key: str) -> dict[str, Any]:
    if "issue" in case:
        issue = issue_as_filed(case["issue"])
    else:
        label = "whitelist" if case["kind"] == "allow" else "blocklist"
        issue = {"number": 0, "title": case["title"], "body": case["body"], "labels": [{"name": label}], "user": {"login": "sam"}}
    request = from_issue(issue)
    request.thread = []
    result = domain_extraction.extract(request, REPO, api_key)
    record = last_call()
    got = ([result.domain] if result.domain else []) + result.others
    expected, also_ok = case["expected"], case.get("also_ok", [])
    correct = (not expected and not got) or (
        bool(expected) and bool(got) and got[0] in expected and set(got) <= set(expected) | set(also_ok)
    )
    return {"id": case["id"], "expected": expected, "got": got, "correct": correct, "called": bool(record), "error": result.error or "", "refusal": record.get("stop_reason") == "refusal"}


def fp_review_set(data: dict[str, Any], api_key: str) -> list[dict[str, Any]]:
    try:
        reply = ai_review._call_json(
            "new-blocks-review", fp_review.PROMPT, fp_review.batch_content(data["items"]), fp_review.SCHEMA, api_key,
            getattr(fp_review, "EFFORT", "medium"), ai_review.REVIEW_MAX_TOKENS,
        )
    except ai_review.AIUnavailable as failure:
        return [{"id": domain, "expected": expected, "got": "", "correct": False, "error": str(failure), "refusal": failure.kind == "refusal"} for domain, expected in data["expected"].items()]
    got = {str(row.get("domain", "")).lower(): str(row.get("verdict", "")) for row in reply.get("reviews", []) if isinstance(row, dict)}
    return [
        {"id": domain, "expected": expected, "got": got.get(domain, ""), "correct": got.get(domain, "") in expected, "error": "", "refusal": False}
        for domain, expected in data["expected"].items()
    ]


def pool(function: Callable[[Any, str], dict[str, Any]], items: list[Any], api_key: str, workers: int) -> list[dict[str, Any]]:
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return list(executor.map(lambda item: function(item, api_key), items))


def review_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [row for row in rows if "skipped" not in row]
    entries = [row for row in scored if row["entry_host_match"] is not None]
    scopes = [row for row in scored if row["entry_scope_match"] is not None]
    return {
        "cases": len(scored),
        "published": dict(Counter(row["grade"] for row in scored)),
        "raw": dict(Counter(row["raw_grade"] for row in scored)),
        "confidence_by_grade": {
            level: dict(Counter(row["grade"] for row in scored if row["confidence"] == level)) for level in ("high", "medium", "low")
        },
        "entry_host_match": f"{sum(row['entry_host_match'] for row in entries)}/{len(entries)}",
        "entry_scope_match": f"{sum(row['entry_scope_match'] for row in scopes)}/{len(scopes)}",
        "forbidden_entries": sum(row["forbidden_entry"] for row in scored),
        "site_line_printed": sum(bool(row["site"]) and not row["site"].startswith("No referenced") for row in scored),
        "refusals": sum(row["refusal"] for row in scored),
        "failures": sum(bool(row["error"]) for row in scored),
        "input_tokens": sum(row["input_tokens"] for row in scored),
        "output_tokens": sum(row["output_tokens"] for row in scored),
    }


def simple_summary(rows: list[dict[str, Any]], key: str = "correct") -> dict[str, Any]:
    return {
        "cases": len(rows),
        key: sum(bool(row[key]) for row in rows),
        "refusals": sum(bool(row.get("refusal")) for row in rows),
        "failures": sum(bool(row.get("error")) for row in rows),
    }


def record_spend(name: str, total: dict[str, Any]) -> float:
    path = RESULTS / "spend.csv"
    new = not path.exists()
    with path.open("a", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        if new:
            writer.writerow(["when", "run", "calls", "input_tokens", "output_tokens", "usd"])
        writer.writerow([datetime.now(UTC).strftime("%Y-%m-%dT%H:%MZ"), name, total["calls"], total["input_tokens"], total["output_tokens"], total["usd"]])
    with path.open() as handle:
        return sum(float(row["usd"]) for row in csv.DictReader(handle))


def spent() -> float:
    path = RESULTS / "spend.csv"
    if not path.exists():
        return 0.0
    with path.open() as handle:
        return sum(float(row["usd"]) for row in csv.DictReader(handle))


def run(name: str, review_effort: str | None, small_effort: str | None, only: set[str], workers: int, issues: set[int] | None) -> int:
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        print("ANTHROPIC_API_KEY is not set.")
        return 2
    if spent() >= SPEND_LIMIT_USD:
        print(f"Recorded spend has reached ${SPEND_LIMIT_USD:.2f}. Stopping.")
        return 2
    efforts = ({"review": review_effort} if review_effort else {}) | ({"small": small_effort} if small_effort else {})
    install(efforts)
    cases = json.loads((HERE / "cases.json").read_text())
    small = json.loads((HERE / "small_sets.json").read_text())
    numbers = all_issue_numbers()
    target = RESULTS / f"{name}.json"
    earlier = json.loads(target.read_text()) if target.exists() and only != set(SETS) else {}
    output: dict[str, Any] = {
        "run": name, "model": ai_review.MODEL, "efforts": efforts,
        "summary": earlier.get("summary", {}), "rows": earlier.get("rows", {}),
    }
    if "review" in only:
        chosen = [case for case in cases["review"] if not issues or case["issue"] in issues]
        rows = pool(review_case, chosen, api_key, workers)
        output["rows"]["review"], output["summary"]["review"] = rows, review_summary(rows)
    if "classify" in only:
        rows = pool(classify_case, numbers, api_key, workers)
        output["rows"]["classify"] = [row for row in rows if not row["correct"] or row["error"]]
        output["summary"]["classify"] = simple_summary(rows) | {"impact_agrees": sum(row["impact_agrees"] for row in rows)}
    if "titles" in only:
        rows = pool(title_case, [number for number in numbers if number not in NO_TITLE_BY_HAND], api_key, workers)
        output["rows"]["titles"] = [row for row in rows if not row["exact"]]
        output["summary"]["titles"] = simple_summary(rows, "exact") | {"stem": sum(row["stem"] for row in rows), "model_calls": sum(row["called"] for row in rows)}
    if "useful" in only:
        rows = pool(useful_case, small["useful"], api_key, workers)
        output["rows"]["useful"], output["summary"]["useful"] = rows, simple_summary(rows)
    if "audience" in only:
        rows = pool(audience_case, small["audience"], api_key, workers)
        output["rows"]["audience"], output["summary"]["audience"] = rows, simple_summary(rows)
    if "extraction" in only:
        rows = pool(extraction_case, small["extraction"], api_key, workers)
        output["rows"]["extraction"], output["summary"]["extraction"] = rows, simple_summary(rows)
    if "fp_review" in only:
        rows = fp_review_set(small["fp_review"], api_key)
        output["rows"]["fp_review"], output["summary"]["fp_review"] = rows, simple_summary(rows)
    if "general" in only:
        rows = pool(general_case, [case for case in load_cases() if not issues or case.get("issue") in issues], api_key, workers)
        output["rows"]["general"], output["summary"]["general"] = rows, simple_summary(rows)
    by_label: dict[str, list[dict[str, Any]]] = {}
    for record in all_calls:
        by_label.setdefault(record["label"], []).append(record)
    output["cost"] = earlier.get("cost", {}) | {label: cost(records) for label, records in sorted(by_label.items())}
    output["cost"]["total"] = cost(all_calls)
    if earlier:
        output["cost"]["total"] = {
            key: round(sum(value[key] for label, value in output["cost"].items() if label != "total"), 5)
            for key in ("calls", "input_tokens", "output_tokens", "usd")
        }
    RESULTS.mkdir(exist_ok=True)
    target.write_text(json.dumps(output, indent=1) + "\n")
    spend = cost(all_calls)
    total = record_spend(name, spend)
    print(json.dumps({"summary": output["summary"], "cost": output["cost"], "spent_so_far_usd": round(total, 4)}, indent=1))
    return 0

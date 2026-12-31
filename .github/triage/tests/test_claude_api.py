import argparse
import json
import re
from collections.abc import Callable
from contextlib import nullcontext
from datetime import date
from io import BytesIO
from pathlib import Path
from typing import Any

import anthropic
import httpx
import httpx2
import pytest
from PIL import Image

from triage import __main__ as cli
from triage import ai_review, allow_reply, buildcheck, command_runner, commands, discord, fp_review, render, rerun, scheduled
from triage.commands import Command
from triage.evidence import Evidence
from triage.general_evidence import GeneralEvidence
from triage.github_api import GitHub, ReadOnlyViolation, ThreadComment
from triage.issue_form import IssueRequest, from_issue
from triage.live import Fetch
from triage.publication_safety import QUESTION_TEXT, SAFE_QUESTION
from triage.reputation import VirusTotal
from triage.screenshot import Capture
from triage.state import TriageState

FAKE_KEY = "fictional-anthropic-key-0000"
REPO = Path(__file__).resolve().parents[3]
REVIEW_REPLY = {
    "recommendation": "needs_info", "confidence": "low", "impact": "low", "suggested_entry": "",
    "questions": [], "reason_observation_ids": ["target.host", "vt.0"],
    "site_observation_ids": ["vt.0", "browser.text"], "supporting_observation_ids": [], "visual_findings": [],
}
Handler = Callable[[httpx2.Request], httpx2.Response]


class FakeApi:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, handler: Handler) -> None:
        self.requests: list[httpx2.Request] = []
        self.timeouts: list[float] = []
        self.handler = handler
        monkeypatch.setattr(ai_review, "_client", self.client)

    def dispatch(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return self.handler(request)

    def client(self, api_key: str, timeout: float) -> anthropic.Anthropic:
        self.timeouts.append(timeout)
        transport = httpx2.MockTransport(self.dispatch)
        return anthropic.Anthropic(api_key=api_key, timeout=timeout, max_retries=0,
                                   http_client=anthropic.DefaultHttpxClient(transport=transport))

    @property
    def body(self) -> dict[str, Any]:
        return json.loads(self.requests[-1].content)


def message(reply: object, stop_reason: str = "end_turn", thinking: bool = True, **extra: object) -> dict[str, Any]:
    content: list[dict[str, str]] = [{"type": "thinking", "thinking": "", "signature": "fictional-signature"}] if thinking else []
    if reply is not None:
        content.append({"type": "text", "text": reply if isinstance(reply, str) else json.dumps(reply)})
    return {
        "id": "msg_fictional", "type": "message", "role": "assistant", "model": ai_review.MODEL, "content": content,
        "stop_reason": stop_reason, "stop_sequence": None, "usage": {"input_tokens": 1234, "output_tokens": 56}, **extra,
    }


def replying(reply: object, **options: Any) -> Handler:
    return lambda request: httpx2.Response(200, json=message(reply, **options))


def failing(status: int, kind: str, text: str) -> Handler:
    return lambda request: httpx2.Response(status, json={"type": "error", "error": {"type": kind, "message": text}})


def png() -> bytes:
    output = BytesIO()
    Image.new("RGB", (20, 20), "white").save(output, format="PNG")
    return output.getvalue()


def evidence() -> Evidence:
    request = IssueRequest(7, "block", "Acme report", "alex-example", "", "example.com", "example.com")
    item = Evidence(request, "example.com", "example.com")
    item.virustotal = [VirusTotal("example.com", True, total=92, last_analysis=date(2031, 4, 10))]
    item.fetches = [Fetch("desktop", "https://example.com/", ["https://example.com/"], 200, "Acme")]
    return item


def assert_request_shape(api: FakeApi, system: str, effort: str, schema: dict[str, object], max_tokens: int) -> None:
    body = api.body
    assert api.requests[-1].url.path == "/v1/messages"
    assert body["model"] == "claude-haiku-5-5"
    assert body["system"] == system
    assert body["max_tokens"] == max_tokens
    assert body["output_config"] == {"effort": effort, "format": {"type": "json_schema", "schema": schema}}
    assert [turn["role"] for turn in body["messages"]] == ["user"]
    assert not {"temperature", "top_p", "top_k", "thinking", "fallbacks", "stream"} & set(body)


def test_review_sends_structured_request_and_reads_past_a_thinking_block(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeApi(monkeypatch, replying(REVIEW_REPLY))
    item = evidence()
    item.request.details = "Reporter sentence that must stay in the user turn"
    item.capture = Capture(png(), "Acme page text", "https://example.com/", status=200, outcome="rendered")
    review = ai_review.review(item, FAKE_KEY, today=date(2031, 4, 11))
    assert review.error is None and review.recommendation == "needs_info" and review.confidence == "low"
    assert review.site == "Website text, unverified: Acme page text" and review.site_observation_ids == ["browser.text"]
    assert_request_shape(api, ai_review.SYSTEM_PROMPT, "medium", ai_review.REVIEW_SCHEMA, 16000)
    assert api.timeouts == [120.0]
    content = api.body["messages"][0]["content"]
    assert [part["type"] for part in content] == ["text", "image", "text", "text"]
    assert "browser.image" in content[0]["text"]
    assert content[1]["source"]["type"] == "base64" and content[1]["source"]["media_type"] == "image/png"
    assert "<observations>" in content[2]["text"] and "<untrusted source=\"issue form\">" in content[2]["text"]
    assert content[2]["text"].index("<observations>") < content[2]["text"].index("<signals>") < content[2]["text"].index("<untrusted")
    assert content[3]["text"] == (
        "Issue #7 is a request to block example.com in the malicious category. "
        "Review it for the maintainer from the evidence above."
    )
    assert "Reporter sentence that must stay in the user turn" in content[2]["text"]
    assert "Reporter sentence" not in api.body["system"] and "Acme page text" not in api.body["system"]
    output = capsys.readouterr().out.splitlines()
    assert output == [
        "ai usage: call=review model=claude-haiku-5-5 effort=medium input_tokens=1234 output_tokens=56 stop_reason=end_turn",
        "ai review: model recommendation=needs_info confidence=low published=needs_info confidence=low",
    ]


def test_review_schema_names_every_key_the_parser_reads() -> None:
    schema = ai_review.REVIEW_SCHEMA
    properties: Any = schema["properties"]
    required: Any = schema["required"]
    assert schema["additionalProperties"] is False
    assert set(REVIEW_REPLY) == set(required) == set(properties)
    assert not {"site", "impact_reason", "reasons", "questions_for_reporter"} & set(properties)
    assert properties["questions"]["items"]["enum"] == sorted(QUESTION_TEXT)
    assert "already_handled" in properties["recommendation"]["enum"]
    assert properties["recommendation"]["enum"] == sorted(ai_review.RECOMMENDATIONS)
    assert properties["confidence"]["enum"] == sorted(ai_review.CONFIDENCES)
    assert properties["visual_findings"]["items"]["properties"]["finding"]["enum"] == sorted(ai_review.VISUAL_FINDINGS)


def test_schema_shape_does_not_replace_post_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = REVIEW_REPLY | {"recommendation": "block", "confidence": "high", "suggested_entry": "||other.example^",
                            "supporting_observation_ids": ["invented.id"], "reason_observation_ids": ["invented.id"]}
    FakeApi(monkeypatch, replying(reply))
    review = ai_review.review(evidence(), FAKE_KEY, today=date(2031, 4, 11))
    assert review.recommendation == "needs_info" and review.confidence == "low" and review.suggested_entry == ""
    assert review.reasons == ["The AI named no facts that the bot could print here."]


def test_classification_uses_the_low_effort_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = {"type": "whitelist", "impact": "medium"}
    api = FakeApi(monkeypatch, replying(reply))
    result = ai_review.classify("Unblock shop.example", "It is blocked", ["blocklist"], FAKE_KEY)
    assert (result.type, result.impact, result.error) == ("whitelist", "medium", None)
    assert_request_shape(api, ai_review.CLASSIFY_PROMPT, "low", ai_review.CLASSIFY_SCHEMA, 4000)
    assert "<untrusted" in api.body["messages"][0]["content"]


def test_usefulness_check_uses_the_low_effort_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi(monkeypatch, replying({"useful": True, "reason": "It adds a new URL."}))
    assert ai_review.is_useful({"domain": "example.com"}, [{"from": "alex-example", "text": "new link"}], FAKE_KEY) == (True, "It adds a new URL.")
    assert_request_shape(api, ai_review.USEFUL_PROMPT, "low", ai_review.USEFUL_SCHEMA, 4000)


def reply_context() -> dict[str, Any]:
    return {"domains": ["example.com"], "entries_written": ["example.com"], "scope": "domain",
            "pull_request": "#42", "timing_sentence": command_runner.TIMING_WEEKLY,
            "upstream_feeds_that_blocked_it": ["Acme Feed"], "reporter": {"evidence": "Sam runs the site."}}


def test_reporter_audience_uses_the_low_effort_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi(monkeypatch, replying({"audience": "owner"}))
    reply = ai_review.reporter_reply(reply_context(), FAKE_KEY)
    assert "people who use these lists can reach the site again" in reply
    assert_request_shape(api, ai_review.REPORTER_PROMPT, "low", ai_review.AUDIENCE_SCHEMA, 4000)
    assert api.timeouts == [ai_review.REPLY_TIMEOUT_SECONDS]


def test_new_blocks_review_uses_the_medium_effort_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = {"reviews": [{"domain": "shop.example", "verdict": "likely_fp", "reason": "An ordinary shop."},
                         {"domain": "odd.example", "verdict": "unclear", "reason": "The page did not load."}]}
    api = FakeApi(monkeypatch, replying(reply))
    monkeypatch.setattr(fp_review, "evidence", lambda block, vt_key: {"domain": block.domain})
    blocks = [buildcheck.NewBlock("shop.example", 20), buildcheck.NewBlock("odd.example", 30)]
    verdicts = fp_review.review(blocks, "", FAKE_KEY)
    assert verdicts == {"shop.example": fp_review.Verdict("likely_fp", "An ordinary shop."),
                        "odd.example": fp_review.Verdict("unclear", "The page did not load.")}
    assert_request_shape(api, fp_review.PROMPT, "low", fp_review.SCHEMA, 16000)


@pytest.mark.parametrize("response,kind,detail", [
    (message(None, "refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "Fictional explanation."}),
     "refusal", "the model declined the request (category: cyber)"),
    (message(None, "refusal"), "refusal", "the model declined the request (category: unspecified)"),
    (message(None, "max_tokens"), "max_tokens", "the reply was cut off at the 16000 token limit"),
    (message('{"recommendation": "blo', "max_tokens"), "max_tokens", "the reply was cut off at the 16000 token limit"),
    (message(None, "pause_turn"), "stop_reason", "the reply ended with stop reason pause_turn"),
    (message("not json"), "invalid_output", "the reply was not valid JSON"),
    (message(None), "invalid_output", "the reply was not valid JSON"),
    (message("[]"), "invalid_output", "the reply was not a JSON object"),
])
def test_unusable_replies_become_the_no_ai_view_path_with_the_reason(
    monkeypatch: pytest.MonkeyPatch, response: dict[str, Any], kind: str, detail: str,
) -> None:
    FakeApi(monkeypatch, lambda request: httpx2.Response(200, json=response))
    review = ai_review.review(evidence(), FAKE_KEY, today=date(2031, 4, 11))
    assert review.error == f"{kind}: {detail}" and review.recommendation == ""
    state = rerun.next_state(evidence().request, None, review, "", [])
    assert state.history[-1].endswith(": first triage, with no AI view.")


def test_refusal_and_cut_off_reach_every_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeApi(monkeypatch, replying(None, stop_reason="refusal"))
    assert ai_review.classify("Title", "Body", [], FAKE_KEY).error == "refusal: the model declined the request (category: unspecified)"
    with pytest.raises(ai_review.AIUnavailable, match="refusal"):
        ai_review.is_useful({}, [], FAKE_KEY)
    FakeApi(monkeypatch, replying(None, stop_reason="max_tokens"))
    failures: list[str] = []
    assert "Nothing else in the lists changed." in ai_review.reporter_reply(reply_context(), FAKE_KEY, failures)
    assert failures == ["max_tokens: the reply was cut off at the 4000 token limit"]
    monkeypatch.setattr(fp_review, "evidence", lambda block, vt_key: {"domain": block.domain})
    with pytest.raises(ai_review.AIUnavailable, match="max_tokens"):
        fp_review.review([buildcheck.NewBlock("shop.example", 20)], "", FAKE_KEY)


def connection_failure(request: httpx2.Request) -> httpx2.Response:
    raise httpx2.ConnectError("fictional network failure", request=request)


def timeout_failure(request: httpx2.Request) -> httpx2.Response:
    raise httpx2.ReadTimeout("fictional timeout", request=request)


TYPED_ERRORS: list[tuple[Handler, str, str]] = [
    (failing(401, "authentication_error", "invalid x-api-key"), "AuthenticationError",
     "the API key was rejected (HTTP 401, authentication_error: invalid x-api-key)"),
    (failing(403, "permission_error", "Fictional permission problem"), "PermissionDeniedError",
     "the API key is not allowed to make this request (HTTP 403, permission_error: Fictional permission problem)"),
    (failing(429, "rate_limit_error", "Fictional rate limit"), "RateLimitError",
     "still rate limited or over the spend limit after the SDK's retries (HTTP 429, rate_limit_error: Fictional rate limit)"),
    (failing(402, "billing_error", "Fictional low credit balance"), "PaymentRequiredError",
     "the API returned an error (HTTP 402, billing_error: Fictional low credit balance)"),
    (failing(400, "invalid_request_error", "Fictional bad request"), "BadRequestError",
     "the API returned an error (HTTP 400, invalid_request_error: Fictional bad request)"),
    (failing(404, "not_found_error", "model: fictional"), "NotFoundError",
     "the API returned an error (HTTP 404, not_found_error: model: fictional)"),
    (failing(500, "api_error", "Fictional server problem"), "InternalServerError",
     "the API returned an error (HTTP 500, api_error: Fictional server problem)"),
    (failing(529, "overloaded_error", "Overloaded"), "OverloadedError",
     "the API returned an error (HTTP 529, overloaded_error: Overloaded)"),
    (connection_failure, "APIConnectionError", "no response from the API"),
    (timeout_failure, "APITimeoutError", "no response from the API"),
]


@pytest.mark.parametrize("handler,kind,detail", TYPED_ERRORS)
def test_typed_errors_map_to_the_unavailable_notice_without_leaking(
    monkeypatch: pytest.MonkeyPatch, handler: Handler, kind: str, detail: str,
) -> None:
    api = FakeApi(monkeypatch, handler)
    item = evidence()
    review = ai_review.review(item, FAKE_KEY, today=date(2031, 4, 11))
    assert review.error is not None and review.error.startswith(f"{kind}: {detail}")
    assert len(api.requests) == 1
    block = render._review_block(review)
    assert block == ["### AI view (Claude Haiku 5.5, advisory only)", "",
                     "The AI review was unavailable for this run. The evidence in this report is unaffected.", ""]
    state = rerun.next_state(item.request, None, review, "", [], item)
    report = render.comment_markdown(item, [], None, review, [], state.history, state.to_marker())
    for private in (kind, "HTTP 4", "HTTP 5", "Fictional", "fictional", "x-api-key", "the API", FAKE_KEY):
        assert private not in report
    assert "failed" not in "\n".join(block)


def test_error_text_never_carries_the_key_headers_or_request_body(monkeypatch: pytest.MonkeyPatch) -> None:
    def echo(request: httpx2.Request) -> httpx2.Response:
        assert any(FAKE_KEY in value for value in request.headers.values())
        leaked = f"key {FAKE_KEY} rejected " + "x" * 2000
        return httpx2.Response(401, json={"type": "error", "error": {"type": "authentication_error", "message": leaked}})

    FakeApi(monkeypatch, echo)
    item = evidence()
    item.request.details = "Private reporter detail from the request body"
    review = ai_review.review(item, FAKE_KEY, today=date(2031, 4, 11))
    assert review.error is not None
    assert FAKE_KEY not in review.error and "[redacted]" in review.error
    assert "Private reporter detail" not in review.error and "anthropic-version" not in review.error
    assert len(review.error) < 500


def test_a_failed_review_input_is_reported_without_calling_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi(monkeypatch, replying(REVIEW_REPLY))

    def broken(*args: object, **kwargs: object) -> list[Any]:
        raise ValueError("private evidence detail")

    monkeypatch.setattr(ai_review, "collect", broken)
    review = ai_review.review(evidence(), FAKE_KEY)
    assert review.error == "ValueError: the review input could not be built from the evidence"
    assert api.requests == []


def test_an_unfaked_claude_call_is_rejected_by_the_offline_guards() -> None:
    client = anthropic.Anthropic(api_key=FAKE_KEY, max_retries=0)
    with pytest.raises(pytest.fail.Exception, match="Unexpected external call"):
        client.messages.create(model=ai_review.MODEL, max_tokens=16, messages=[{"role": "user", "content": "Hello"}])


class FakeGitHub:
    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self.writes: list[tuple[Any, ...]] = []

    def issue(self, number: int) -> dict[str, Any]:
        return self.raw

    def report(self, number: int) -> None:
        return None

    def thread(self, issue: dict[str, Any]) -> list[ThreadComment]:
        return []

    def edit_labels(self, number: int, add: set[str], remove: set[str]) -> None:
        self.writes.append(("labels", number, add, remove))

    def edit_title(self, number: int, title: str) -> None:
        self.writes.append(("title", number, title))

    def upsert_report(self, number: int, body: str) -> str:
        self.writes.append(("report", number, body))
        return "https://example.com/issues/7#issuecomment-1"


class Webhook:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.payloads: list[dict[str, Any]] = []
        monkeypatch.setattr(discord.httpx, "post", self.post)
        monkeypatch.setenv("DISCORD_TRIAGE_WEBHOOK", "https://discord.example/webhook")
        monkeypatch.setenv("DISCORD_PING_USER_ID", "424242")

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        payload = kwargs["json"] if "json" in kwargs else json.loads(kwargs["data"]["payload_json"])
        self.payloads.append(payload)
        return httpx.Response(204, request=httpx.Request("POST", url))


def issue_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, dry_run: bool, body: str = "### Domain\n\nexample.com") -> tuple[FakeGitHub, argparse.Namespace]:
    raw = {"number": 7, "title": "Acme block report", "body": body, "labels": [{"name": "blocklist"}],
           "user": {"login": "alex-example"}, "html_url": "https://example.com/issues/7"}
    github = FakeGitHub(raw)
    monkeypatch.setattr(cli.GitHub, "from_env", lambda read_only=False: github)
    monkeypatch.setattr(cli, "gather", lambda *args: evidence())
    monkeypatch.setattr(cli.general, "gather", lambda request, *args: GeneralEvidence(request, "Acme/lists"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    options = argparse.Namespace(number=7, no_ai=False, repo_root=str(tmp_path), trigger="", no_discord=False,
                                 dry_run=dry_run, rerun=False, out=str(tmp_path / "out"))
    return github, options


def test_failed_ai_calls_ping_discord_and_stay_out_of_the_public_report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeApi(monkeypatch, failing(402, "billing_error", "Fictional low credit balance"))
    webhook = Webhook(monkeypatch)
    github, options = issue_run(monkeypatch, tmp_path, dry_run=False)
    assert cli.run_issue(options) == 0
    [report] = [write[2] for write in github.writes if write[0] == "report"]
    assert "The AI review was unavailable for this run. The evidence in this report is unaffected." in report
    for private in ("PaymentRequiredError", "402", "billing_error", "Fictional low credit balance", "The AI review failed", FAKE_KEY):
        assert private not in report
    [payload] = webhook.payloads
    assert payload["content"] == (
        "<@424242> Block `example.com` as malicious.\n"
        "New issue needs your review. An AI call failed in this run. The details are in the embed below."
    )
    assert payload["allowed_mentions"] == {"users": ["424242"]}
    [failure] = [field for field in payload["embeds"][0]["fields"] if field["name"] == "AI calls that failed"]
    expected = "PaymentRequiredError: the API returned an error (HTTP 402, billing_error: Fictional low credit balance)"
    assert failure["value"] == f"Issue classification: {expected}\nIssue review: {expected}"
    assert FAKE_KEY not in json.dumps(payload)
    assert not any(field["name"] == "AI view" for field in payload["embeds"][0]["fields"])


def test_a_working_review_adds_no_failure_field(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        classify = json.loads(request.content)["system"] == ai_review.CLASSIFY_PROMPT
        reply = {"type": "blocklist", "impact": "low"}
        return httpx2.Response(200, json=message(reply if classify else REVIEW_REPLY))

    FakeApi(monkeypatch, handler)
    webhook = Webhook(monkeypatch)
    github, options = issue_run(monkeypatch, tmp_path, dry_run=False)
    assert cli.run_issue(options) == 0
    [payload] = webhook.payloads
    assert payload["content"] == "<@424242> Block `example.com` as malicious.\nNew issue needs your review."
    names = [field["name"] for field in payload["embeds"][0]["fields"]]
    assert "AI view" in names and "AI calls that failed" not in names
    [report] = [write[2] for write in github.writes if write[0] == "report"]
    assert "### AI view (Claude Haiku 5.5, advisory only)" in report and "unavailable" not in report


def test_classification_failure_on_a_non_domain_issue_pings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeApi(monkeypatch, failing(401, "authentication_error", "invalid x-api-key"))
    webhook = Webhook(monkeypatch)
    github, options = issue_run(monkeypatch, tmp_path, dry_run=False, body="The build is broken")
    github.raw["labels"] = [{"name": "bug"}]
    assert cli.run_issue(options) == 0
    assert github.writes[0] == ("title", 7, "[Bug] Acme block report") and [write[0] for write in github.writes] == ["title", "report"]
    [payload] = webhook.payloads
    assert payload["content"].startswith("<@424242> ") and "An AI call failed" in payload["content"]
    expected = "AuthenticationError: the API key was rejected (HTTP 401, authentication_error: invalid x-api-key)"
    assert payload["embeds"][0]["fields"][0]["value"] == f"Issue classification: {expected}\nIssue title: {expected}\nIssue review: {expected}"


def test_dry_run_sends_nothing_and_fails_when_the_ai_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    FakeApi(monkeypatch, failing(401, "authentication_error", "invalid x-api-key"))
    webhook = Webhook(monkeypatch)
    github, options = issue_run(monkeypatch, tmp_path, dry_run=True)
    assert cli.make_discord(options) is None
    assert cli.run_issue(options) == 1
    assert github.writes == [] and webhook.payloads == []
    captured = capsys.readouterr()
    assert "No comment, label or Discord message was sent." in captured.out
    assert "The AI review was unavailable for this run." in captured.out
    assert "AuthenticationError" in captured.err and "AuthenticationError" not in captured.out
    assert (tmp_path / "out" / "issue-7.md").exists()


def test_dry_run_with_a_working_review_succeeds_and_prints_the_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    FakeApi(monkeypatch, replying(REVIEW_REPLY))
    webhook = Webhook(monkeypatch)
    github, options = issue_run(monkeypatch, tmp_path, dry_run=True)
    monkeypatch.setattr(cli, "classify_issue", lambda *args: (None, cli.LabelPlan()))
    assert cli.run_issue(options) == 0
    assert github.writes == [] and webhook.payloads == []
    output = capsys.readouterr().out
    assert "### AI view (Claude Haiku 5.5, advisory only)" in output and "**Suggests:** needs info (low confidence)" in output
    assert "ai usage: call=review model=claude-haiku-5-5 effort=medium" in output


def test_dry_run_asks_for_a_read_only_github_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    asked: list[bool] = []
    github, options = issue_run(monkeypatch, tmp_path, dry_run=True)

    def from_env(read_only: bool = False) -> FakeGitHub:
        asked.append(read_only)
        return github

    monkeypatch.setattr(cli.GitHub, "from_env", from_env)
    monkeypatch.setattr(cli, "classify_issue", lambda *args: (None, cli.LabelPlan()))
    options.no_ai = True
    assert cli.run_issue(options) == 0 and asked == [True]


def test_read_only_github_client_refuses_every_write() -> None:
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.method)
        return httpx.Response(200, json=[])

    github = GitHub("fictional-token", "Acme/example", read_only=True)
    hooks = github.client.event_hooks
    github.client.close()
    github.client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(handle), event_hooks=hooks)
    assert github.comments(7) == []
    with pytest.raises(ReadOnlyViolation, match="POST"):
        github.upsert_report(7, "report")
    with pytest.raises(ReadOnlyViolation, match="POST"):
        github.edit_labels(7, {"needs info"}, set())
    with pytest.raises(ReadOnlyViolation, match="DELETE"):
        github.edit_labels(7, set(), {"needs info"})
    with pytest.raises(ReadOnlyViolation, match="PATCH"):
        github.edit_comment(1, "body")
    assert seen == ["GET", "GET"]
    assert GitHub("fictional-token", "Acme/example").client.event_hooks["request"] == []


def test_failed_usefulness_check_pings_and_still_reruns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeApi(monkeypatch, failing(429, "rate_limit_error", "Fictional rate limit"))
    webhook = Webhook(monkeypatch)
    body = "### Domain\n\nexample.com"
    raw = {"number": 7, "title": "Acme block report", "body": body, "state": "open", "labels": [{"name": "blocklist"}],
           "user": {"login": "alex-example"}, "html_url": "https://example.com/issues/7"}
    saved = TriageState(domain="example.com", body_sha=rerun.body_sha(body), recommendation="needs_info")

    class CheckGitHub(FakeGitHub):
        def thread(self, issue: dict[str, Any]) -> list[ThreadComment]:
            return [ThreadComment(2, "alex-example", "reporter", "It also happens on my phone")]

        def report(self, number: int) -> Any:
            return {"body": saved.to_marker()}

    monkeypatch.setattr(cli.GitHub, "from_env", lambda read_only=False: CheckGitHub(raw))
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    outputs = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    options = argparse.Namespace(number=7, no_ai=False, no_discord=False, comment_id=None)
    assert cli.run_check(options) == 0
    assert "run=true" in outputs.read_text() and "usefulness check failed (RateLimitError)" in outputs.read_text()
    [payload] = webhook.payloads
    assert payload["content"] == "<@424242> An AI call failed while checking new activity on an issue."
    assert payload["allowed_mentions"] == {"users": ["424242"]}
    assert payload["embeds"][0]["fields"][0]["value"].startswith("Re-run usefulness check: RateLimitError: still rate limited")


def test_weekly_summary_says_when_the_new_blocks_review_failed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeApi(monkeypatch, failing(402, "billing_error", "Fictional low credit balance"))
    webhook = Webhook(monkeypatch)
    monkeypatch.setattr(fp_review, "evidence", lambda block, vt_key: {"domain": block.domain})
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    block = buildcheck.NewBlock("shop.example", 20, ["all_domains.txt"], ["Acme Feed"])
    report = buildcheck.BuildReport(1000, 1001, [], [block], {"Acme Feed": 20})
    monkeypatch.setattr(scheduled.reputation, "tranco_ranks", lambda *args: {})
    monkeypatch.setattr(scheduled.buildcheck, "check", lambda *args: report)
    options = argparse.Namespace(feed_check=None, repo_root=tmp_path, old=tmp_path, new=tmp_path, base=tmp_path, stats=tmp_path / "stats.json")
    assert scheduled.run_buildcheck(options, cli.make_discord(argparse.Namespace(no_discord=False))) == 0
    [payload] = webhook.payloads
    description = payload["embeds"][0]["description"]
    assert payload["content"] == "<@424242> Weekly build check."
    assert "**The AI review of new blocks failed**, so these are unreviewed." in description
    assert "PaymentRequiredError: the API returned an error (HTTP 402, billing_error: Fictional low credit balance)" in description
    assert "**Not reviewed:**" in description and "shop.example" in description
    assert FAKE_KEY not in json.dumps(payload)


def test_weekly_review_success_leaves_no_failure_note(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeApi(monkeypatch, replying({"reviews": [{"domain": "shop.example", "verdict": "likely_correct", "reason": "An ad host."}]}))
    monkeypatch.setattr(fp_review, "evidence", lambda block, vt_key: {"domain": block.domain})
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    block = buildcheck.NewBlock("shop.example", 20, ["all_domains.txt"], ["Acme Feed"])
    report = buildcheck.BuildReport(1000, 1001, [], [block], {})
    scheduled.apply_review(report)
    assert report.review_note == "" and block.verdict == "likely_correct" and not report.needs_attention


class FakeOps:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.files = {"whitelist.txt": "# Whitelist\n# Last Updated: 01/01/2026 - Initial\n# =====\n# REPORTED FALSE POSITIVES\n# =====\n# =====\n# REGEX PATTERNS\n# =====\n"}

    def __getattr__(self, name: str) -> Any:
        return lambda *args: self.calls.append((name, *args))

    def lock(self) -> Any:
        return nullcontext()

    def read_configuration(self, ref: str) -> dict[str, str]:
        return self.files

    def merge_pr(self, number: int, title: str) -> str:
        return "a" * 40

    def read_file(self, path: str, ref: str) -> tuple[str, str]:
        return self.files[path], "sha"

    def write_file(self, path: str, branch: str, text: str, sha: str, message: str) -> str:
        self.files[path] = text
        return "sha2"

    def main_sha(self) -> str:
        return "main"

    def open_pr(self, title: str, head: str, body: str) -> tuple[int, str]:
        return 133, "https://example.com/pr/133"


class RecordingDiscord:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any], bool]] = []

    def send(self, text: str, embed: dict[str, Any], png: bytes | None = None, ping: bool = True) -> None:
        self.sent.append((text, embed, ping))


@pytest.mark.parametrize("handler,pinged", [
    (failing(401, "authentication_error", "invalid x-api-key"), True),
    (replying({"audience": "visitor"}), False),
])
def test_allow_command_pings_only_when_the_audience_check_failed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, handler: Handler, pinged: bool,
) -> None:
    FakeApi(monkeypatch, handler)
    monkeypatch.setattr(commands, "shared_platform", lambda domain: None)
    raw = {"number": 7, "title": "False positive: shop.example", "state": "open", "labels": [{"name": "whitelist"}],
           "user": {"login": "alex-example"}, "body": "### Blocked Domain\n\nshop.example\n\n### What broke?\n\nCheckout fails"}

    class StateGitHub(GitHub):
        def __init__(self) -> None:
            pass

        def report(self, number: int) -> dict[str, Any]:
            return {"body": TriageState(domain="shop.example", listed_by=["Acme Feed"]).to_marker()}

    ops: Any = FakeOps()
    recorder = RecordingDiscord()
    notifier: Any = recorder
    actor = command_runner.Actor("sam-example", FAKE_KEY)
    outcome = command_runner.handle(StateGitHub(), ops, raw, Command("allow"), 99, tmp_path, notifier, actor)
    assert outcome.status == "pending_publication" and outcome.failed_stages == []
    comments = [call[2] for call in ops.calls if call[0] == "comment"]
    assert comments[1].startswith("@alex-example Thanks for the report.")
    assert "AuthenticationError" not in "\n".join(comments) and "API key" not in "\n".join(comments)
    [(text, embed, ping)] = recorder.sent
    assert ping is pinged
    if pinged:
        assert "The AI audience check failed" in text
        assert embed["fields"][0]["value"].startswith("Reporter audience: AuthenticationError: the API key was rejected")
    else:
        assert text == "Configuration merged from #7." and "fields" not in embed


def test_reporter_comment_records_the_failure_and_uses_the_neutral_template(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeApi(monkeypatch, connection_failure)
    raw = {"number": 7, "title": "False positive", "body": "", "labels": [{"name": "whitelist"}], "user": {"login": "alex-example"}}
    context = allow_reply.reply_context(["example.com"], ["example.com"], "domain", 42, command_runner.TIMING_WEEKLY, from_issue(raw), None)
    failures: list[str] = []
    comment = allow_reply.reporter_comment("alex-example", "", context, FAKE_KEY, failures)
    assert comment == "@alex-example " + allow_reply.fallback_reply(context)
    assert len(failures) == 1 and failures[0].startswith("APIConnectionError: no response from the API")


def tracked_text_files() -> list[Path]:
    roots = [REPO / ".github", REPO / "custom"]
    files = [path for root in roots for path in root.rglob("*") if path.is_file()]
    files += [path for path in REPO.iterdir() if path.is_file()]
    skipped = {".venv", "__pycache__", ".pytest_cache", ".mypy_cache", "triage-output", "snapshots"}
    return [path for path in files if not skipped & set(path.parts) and path.name != "uv.lock"]


def test_the_previous_provider_is_named_nowhere() -> None:
    retired = "mini" + "max"
    named = []
    for path in tracked_text_files():
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        if retired in text.lower():
            named.append(str(path.relative_to(REPO)))
    assert named == []


def test_classification_schema_asks_only_for_what_the_code_uses() -> None:
    assert set(cast_properties(ai_review.CLASSIFY_SCHEMA)) == {"type", "impact"}
    assert set(cast_properties(ai_review.USEFUL_SCHEMA)) == {"useful", "reason"}
    assert set(cast_properties(ai_review.AUDIENCE_SCHEMA)) == {"audience"}


def cast_properties(schema: dict[str, object]) -> dict[str, Any]:
    properties: Any = schema["properties"]
    return dict(properties)


def test_prompts_leave_the_output_format_to_the_schema() -> None:
    prompts = [ai_review.SYSTEM_PROMPT, ai_review.USEFUL_PROMPT, ai_review.CLASSIFY_PROMPT, ai_review.REPORTER_PROMPT]
    for prompt in prompts:
        assert "JSON" not in prompt and "<output_format>" not in prompt
        assert not re.search(r"\b(?:NEVER|ALWAYS|MUST|NOT|IMPORTANT)\b", prompt)
    for legacy in ("impact_reason", "questions_for_reporter", '"site"', '"reasons"'):
        assert legacy not in ai_review.SYSTEM_PROMPT


def test_review_prompt_names_the_feeds_from_policy() -> None:
    for name in ("badmojr_1hosts_lite", "phishing_army", "hagezi_tif_full", "curbengh_phishing"):
        assert name in ai_review.SYSTEM_PROMPT
    assert ".example" in ai_review.SYSTEM_PROMPT and "already_handled" in ai_review.SYSTEM_PROMPT


def test_question_topics_become_fixed_wording(monkeypatch: pytest.MonkeyPatch) -> None:
    reply = REVIEW_REPLY | {"questions": ["serving_hostnames", "invented_topic", "serving_hostnames"]}
    FakeApi(monkeypatch, replying(reply))
    review = ai_review.review(evidence(), FAKE_KEY, today=date(2031, 4, 11))
    assert review.questions == [QUESTION_TEXT["serving_hostnames"]]
    assert ai_review.for_publication(review).questions == review.questions
    FakeApi(monkeypatch, replying(REVIEW_REPLY))
    assert ai_review.review(evidence(), FAKE_KEY, today=date(2031, 4, 11)).questions == [SAFE_QUESTION]


def test_signals_reach_the_model_and_the_scanner_bar_stays_out_of_tracking_requests() -> None:
    item = evidence()
    text = ai_review._user_content(item, images={}, today=date(2031, 4, 11))[0]["text"]
    assert "<signals>" in text and "Scanner and threat-intel corroboration not met" in text
    item.request.category = "tracking"
    content = ai_review._user_content(item, images={}, today=date(2031, 4, 11))
    assert "Scanner and threat-intel corroboration" not in content[0]["text"]
    assert content[1]["text"].startswith("Issue #7 is a request to block example.com in the tracking category.")

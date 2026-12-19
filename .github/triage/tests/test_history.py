import pytest

from triage import ai_review, rerun
from triage.history import first_line, plain, rerun_line
from triage.issue_form import IssueRequest
from triage.state import TriageState


def request() -> IssueRequest:
    return IssueRequest(7, "allow", "Acme shop", "alex-example", "", "shop.example", "shop.example")


@pytest.mark.parametrize("line,expected", [
    (first_line("2031-04-11", "", ""), "2031-04-11: first triage, with no AI view."),
    (first_line("2031-04-11", "needs_info", "low"), "2031-04-11: first triage. The AI view suggested needs info (low confidence)."),
    (first_line("2031-04-11", "allow", ""), "2031-04-11: first triage. The AI view suggested allow."),
    (rerun_line("2031-04-12", "", "", "", ""), "2031-04-12: re-run after a manual request, with no AI view."),
    (rerun_line("2031-04-12", "", "", "decline", "high"), "2031-04-12: re-run after a manual request. The AI view suggested decline (high confidence)."),
    (rerun_line("2031-04-12", "new comments from Alex, Sam", "allow", "allow", "high"),
     "2031-04-12: re-run after new comments from Alex, Sam. The AI view still suggested allow (high confidence)."),
    (rerun_line("2031-04-12", "an edit to the issue", "decline", "needs_info", "low"),
     "2031-04-12: re-run after an edit to the issue. The AI view changed from decline to needs info (low confidence)."),
    (rerun_line("2031-04-12", "", "decline", "", ""), "2031-04-12: re-run after a manual request, with no AI view."),
])
def test_history_lines_are_plain_sentences(line: str, expected: str) -> None:
    assert line == expected
    for bad in ("nothing to", "suggested no AI view", "to no AI view"):
        assert bad not in line


@pytest.mark.parametrize("stored,expected", [
    ("2031-04-10: first triage, suggested no AI view", "2031-04-10: first triage, with no AI view."),
    ("2031-04-10: first triage, suggested decline (high)", "2031-04-10: first triage. The AI view suggested decline (high confidence)."),
    ("2031-04-11: re-run after new comments from Alex, nothing to no AI view", "2031-04-11: re-run after new comments from Alex, with no AI view."),
    ("2031-04-12: re-run after a manual request, nothing to decline (high)",
     "2031-04-12: re-run after a manual request. The AI view suggested decline (high confidence)."),
    ("2031-04-12: re-run after new comments from Alex, decline to needs info (low)",
     "2031-04-12: re-run after new comments from Alex. The AI view changed from decline to needs info (low confidence)."),
    ("2031-04-12: re-run after an edit to the issue and new comments from Alex, Sam, still allow (high)",
     "2031-04-12: re-run after an edit to the issue and new comments from Alex, Sam. The AI view still suggested allow (high confidence)."),
])
def test_lines_stored_in_the_old_wording_are_rewritten_once(stored: str, expected: str) -> None:
    assert plain(stored) == expected
    assert plain(expected) == expected


@pytest.mark.parametrize("line", ["first", "2031-04-12: something the bot never wrote", ""])
def test_unrecognised_history_lines_are_left_alone(line: str) -> None:
    assert plain(line) == line


def test_next_state_rewrites_stored_history_and_adds_a_plain_line() -> None:
    previous = TriageState(domain="shop.example", history=[
        "2031-04-10: first triage, suggested no AI view",
        "2031-04-11: re-run after new comments from Alex, nothing to no AI view",
    ])
    review = ai_review.Review(recommendation="decline", confidence="high")
    state = rerun.next_state(request(), previous, review, "", [])
    assert state.history[:2] == [
        "2031-04-10: first triage, with no AI view.",
        "2031-04-11: re-run after new comments from Alex, with no AI view.",
    ]
    assert state.history[2].endswith(": re-run after a manual request. The AI view suggested decline (high confidence).")
    assert state.recommendation == "decline"
    again = rerun.next_state(request(), state, review, "new comments from Sam", [])
    assert again.history[:3] == state.history
    assert again.history[3].endswith(": re-run after new comments from Sam. The AI view still suggested decline (high confidence).")


def test_a_run_without_an_ai_view_keeps_the_earlier_recommendation_and_says_so() -> None:
    previous = TriageState(domain="shop.example", recommendation="decline", confidence="high", history=["2031-04-10: first triage. The AI view suggested decline (high confidence)."])
    failed = ai_review.Review(error="RateLimitError: fictional")
    for review in (None, failed):
        state = rerun.next_state(request(), previous, review, "", [])
        assert state.recommendation == "decline" and state.confidence == ""
        assert state.history[-1].endswith(": re-run after a manual request, with no AI view.")


@pytest.mark.parametrize("was,now,expected", [
    ("", "decline", "Re-triaged after a manual request. The AI view suggested decline."),
    ("decline", "decline", "Re-triaged after a manual request. The AI view still suggested decline."),
    ("decline", "needs_info", "Re-triaged after a manual request. The AI view changed from decline to needs info."),
    ("", "", "Re-triaged after a manual request, with no AI view."),
])
def test_discord_rerun_text_reads_as_a_sentence(was: str, now: str, expected: str) -> None:
    assert rerun.rerun_text(TriageState(recommendation=was), TriageState(recommendation=now), "") == expected
    assert rerun.rerun_text(TriageState(recommendation=was), TriageState(recommendation=now), "new comments from Alex").startswith("Re-triaged after new comments from Alex")

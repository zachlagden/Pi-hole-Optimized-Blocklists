import argparse
from pathlib import Path
from typing import Any

import pytest

from triage import __main__ as cli
from triage import ai_review, buildcheck, fp_review, scheduled
from triage.discord import AI_SKIPPED_NOTICE
from triage.labels import LabelPlan

NOTICE = "The AI review was skipped because no ANTHROPIC_API_KEY is configured."


class RecordingDiscord:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any], bool]] = []

    def send(self, text: str, embed: dict[str, Any], png: bytes | None = None, ping: bool = True) -> None:
        self.sent.append((text, embed, ping))


class FakeGitHub:
    def upsert_report(self, number: int, body: str) -> str:
        return f"https://example.com/issues/{number}#report"


def options(**changes: Any) -> argparse.Namespace:
    values = {"dry_run": False, "rerun": False, "no_ai": False, "out": "unused"}
    return argparse.Namespace(**(values | changes))


def deliver(discord: RecordingDiscord, chosen: argparse.Namespace, failures: list[str] | None = None) -> int:
    github: Any = FakeGitHub()
    target: Any = discord
    return cli.deliver(github, target, chosen, 234, "report", {"title": "#234 False positive: arcaleus.com"}, None, LabelPlan(), None, failures)


@pytest.mark.parametrize("value", [None, ""])
def test_issue_run_without_a_key_says_so_in_the_discord_message(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str | None) -> None:
    if value is None:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    else:
        monkeypatch.setenv("ANTHROPIC_API_KEY", value)
    discord = RecordingDiscord()
    assert deliver(discord, options()) == 0
    [(text, embed, ping)] = discord.sent
    assert AI_SKIPPED_NOTICE == NOTICE and text == f"New issue needs your review.\n{NOTICE}"
    assert ping is True and "fields" not in embed
    assert f"::warning::{NOTICE}" in capsys.readouterr().err


def test_issue_run_with_a_key_or_with_ai_turned_off_adds_no_notice(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fictional-anthropic-key-0000")
    with_key = RecordingDiscord()
    deliver(with_key, options(rerun=True))
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    turned_off = RecordingDiscord()
    deliver(turned_off, options(no_ai=True))
    assert [text for text, _, _ in with_key.sent + turned_off.sent] == ["Triage ran again on an issue.", "New issue needs your review."]
    assert NOTICE not in capsys.readouterr().err


@pytest.mark.parametrize("value", [None, ""])
def test_dry_run_without_a_key_warns_and_fails(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path, value: str | None) -> None:
    if value is None:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    else:
        monkeypatch.setenv("ANTHROPIC_API_KEY", value)
    discord = RecordingDiscord()
    assert deliver(discord, options(dry_run=True, out=str(tmp_path))) == 1
    captured = capsys.readouterr()
    assert discord.sent == [] and f"::warning::{NOTICE}" in captured.err
    assert f"Dry run failed: {NOTICE} Pass --no-ai to run without the AI review." in captured.err
    assert "No comment, label or Discord message was sent." in captured.out


def test_dry_run_passes_with_a_key_or_with_ai_turned_off(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fictional-anthropic-key-0000")
    assert deliver(RecordingDiscord(), options(dry_run=True, out=str(tmp_path))) == 0
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    assert deliver(RecordingDiscord(), options(dry_run=True, no_ai=True, out=str(tmp_path))) == 0
    assert "Dry run failed" not in capsys.readouterr().err


def weekly(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, blocks: list[buildcheck.NewBlock]) -> tuple[RecordingDiscord, buildcheck.BuildReport]:
    def unexpected(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("the AI review ran without a key")

    report = buildcheck.BuildReport(1000, 1001, [], blocks, {"Acme Feed": 20})
    monkeypatch.setattr(ai_review, "_call_json", unexpected)
    monkeypatch.setattr(fp_review, "evidence", unexpected)
    monkeypatch.setattr(scheduled.reputation, "tranco_ranks", lambda *args: {})
    monkeypatch.setattr(scheduled.buildcheck, "check", lambda *args: report)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    discord = RecordingDiscord()
    target: Any = discord
    chosen = argparse.Namespace(feed_check=None, repo_root=tmp_path, old=tmp_path, new=tmp_path, base=tmp_path, stats=tmp_path / "stats.json")
    assert scheduled.run_buildcheck(chosen, target) == 0
    return discord, report


@pytest.mark.parametrize("value", [None, ""])
def test_weekly_summary_without_a_key_says_the_review_was_skipped_and_stays_quiet(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str | None) -> None:
    if value is None:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    else:
        monkeypatch.setenv("ANTHROPIC_API_KEY", value)
    discord, report = weekly(monkeypatch, tmp_path, [])
    [(text, embed, ping)] = discord.sent
    assert text == "Weekly build check." and ping is False and not report.needs_attention
    assert embed["description"].splitlines()[-2:] == [NOTICE, "No feed problems, and nothing that looks like a new false positive."]


def test_weekly_summary_without_a_key_marks_new_blocks_unreviewed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    block = buildcheck.NewBlock("shop.example", 20, ["all_domains.txt"], ["Acme Feed"])
    discord, report = weekly(monkeypatch, tmp_path, [block])
    [(_, embed, ping)] = discord.sent
    assert report.review_note == f"{NOTICE} The new blocks above are unreviewed."
    assert "**Not reviewed:**" in embed["description"] and report.review_note in embed["description"]
    assert ping is True and block.verdict == ""


def test_weekly_summary_with_a_key_has_no_skip_notice(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fictional-anthropic-key-0000")
    report = buildcheck.BuildReport(1000, 1001, [], [], {})
    scheduled.apply_review(report)
    assert report.review_note == "" and NOTICE not in buildcheck.summary(report)

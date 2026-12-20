from pathlib import Path

import pytest

from triage.command_runner import file_note
from triage.commands import (
    Command,
    allow_problems,
    append_block,
    block_problems,
    entries_for,
    entry_block,
    insert_allow_block,
    parse,
)
from triage.state import TriageState

REPO = Path(__file__).resolve().parents[3]


def test_parse_block_with_options_and_message():
    command = parse("/block tracking exact now evil.example.com\nConfirmed tracker.\n\nMore detail.")
    assert (command.action, command.category, command.exact, command.now) == ("block", "tracking", True, True)
    assert command.domains == ["evil.example.com"]
    assert command.message == "Confirmed tracker.\n\nMore detail."
    assert command.error is None


def test_parse_ignores_normal_comments_and_rejects_unknown():
    assert parse("thanks, looking into it") is None
    assert parse("/frobnicate").error.startswith("Unknown command")
    assert "don't understand" in parse("/block not_a_domain!").error


def test_parse_decline_takes_the_rest_as_reason() -> None:
    command = parse("/decline Shared platform, report the bucket to Acme instead.\nThanks for the report.")
    assert command is not None
    assert command.action == "decline"
    assert command.message == "Shared platform, report the bucket to Acme instead.\n\nThanks for the report."


def test_block_problems_catch_shared_hosts_duplicates_and_whitelisted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from triage import commands
    (tmp_path / "custom").mkdir()
    (tmp_path / "custom/malicious.txt").write_text("||blocked.example^\n")
    (tmp_path / "whitelist.txt").write_text("allowed.example\n")
    monkeypatch.setattr(commands, "SHARED_PATH_HOSTS", {"shared.example": "Acme hosting"})
    monkeypatch.setattr(commands, "shared_platform", lambda domain: domain if domain == "platform.example" else None)
    problems = " ".join(block_problems(["shared.example", "platform.example", "blocked.example", "allowed.example"], tmp_path))
    assert "`shared.example` (Acme hosting) is one hostname that many unrelated people share" in problems
    assert "`platform.example` is a shared platform" in problems
    assert "already covered" in problems
    assert "conflicts with `whitelist.txt`" in problems
    assert block_problems(["fresh.example"], tmp_path) == []


def test_shared_host_refusals_say_which_host_to_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from triage import commands
    (tmp_path / "custom").mkdir()
    (tmp_path / "whitelist.txt").write_text("")
    monkeypatch.setattr(commands, "SHARED_PATH_HOSTS", {"shared.example": "Acme hosting"})
    monkeypatch.setattr(commands, "shared_platform", lambda domain: "platform.example" if domain.endswith("platform.example") else None)
    monkeypatch.setattr(commands, "hosted_platform", lambda domain: "platform.example" if domain == "platform.example" else None)
    assert block_problems(["platform.example"], tmp_path) == [
        "`platform.example` is a shared platform, and each site on it belongs to a different customer. Name the exact "
        "host of the offending site instead, which is that customer's own hostname on the platform, such as "
        "`<name>.platform.example`."
    ]
    assert block_problems(["shared.example"], tmp_path) == [
        "`shared.example` (Acme hosting) is one hostname that many unrelated people share, each at their own path. "
        "A list entry covers a whole hostname, so it cannot pick out one of them. Name a host that only the offending "
        "site uses instead. If it has none, these lists cannot block it."
    ]
    assert allow_problems(["shared.example"], tmp_path) == [
        "`shared.example` (Acme hosting) is one hostname that many unrelated people share, each at their own path. "
        "A list entry covers a whole hostname, so allowing it would allow everyone who shares it, and the command does "
        "not write that entry. If the whole host should be allowed, add it to `whitelist.txt` by hand in a pull request."
    ]
    assert allow_problems(["platform.example"], tmp_path) == [
        "`platform.example` is a shared platform, and each site on it belongs to a different customer. Name the exact "
        "host of the site you want to allow instead, which is that customer's own hostname on the platform, such as "
        "`<name>.platform.example`.",
        "`platform.example` hosts other people's sites (`platform.example`), so allowing its subdomains would allow "
        "every one of them. Name the one site's own host instead.",
    ]
    assert block_problems(["shop.platform.example"], tmp_path) == [] and allow_problems(["shop.platform.example"], tmp_path) == []
    refusals = " ".join(block_problems(["platform.example", "shared.example"], tmp_path) + allow_problems(["platform.example", "shared.example"], tmp_path))
    assert "tenant" not in refusals and "target" not in refusals and ";" not in refusals and "—" not in refusals


def test_allow_refusal_for_a_hosting_domain_offers_the_exact_entry() -> None:
    assert allow_problems(["amazonaws.com"], REPO) == [
        "`amazonaws.com` hosts other people's sites (`s3.amazonaws.com`), so allowing its subdomains would allow every "
        "one of them. Use `/allow exact` to allow `amazonaws.com` alone, or name the one site's own host instead."
    ]


def test_allow_problems_catch_existing_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from triage import commands
    monkeypatch.setattr(commands, "shared_platform", lambda domain: None)
    (tmp_path / "whitelist.txt").write_text("allowed.example\n")
    assert allow_problems(["allowed.example"], tmp_path)
    assert allow_problems(["fresh.example"], tmp_path) == []


def test_allow_problems_refuse_platform_subdomains_but_not_exact_or_tenants():
    for domain in ["github.io", "amazonaws.com"]:
        assert "hosts other people's sites" in " ".join(allow_problems([domain], REPO))
        assert "hosts other people's sites" in " ".join(allow_problems([domain], REPO, "subdomains"))
        assert "hosts other people's sites" not in " ".join(allow_problems([domain], REPO, "exact"))
    assert allow_problems(["fresh-legit-project.github.io"], REPO) == []


def test_append_block_formats_entries():
    block = entry_block(entries_for(["a.example"], exact=False), "a.example: fake shop. (#9, PR #10)")
    assert append_block("# header\n||old.example^\n\n", block) == "# header\n||old.example^\n# a.example: fake shop. (#9, PR #10)\n||a.example^\n"
    assert entries_for(["a.example"], exact=True) == ["a.example"]


def test_insert_allow_block_goes_at_the_end_of_the_reported_section_and_bumps_the_header():
    original = (REPO / "whitelist.txt").read_text()
    before = original.splitlines()
    regex_at = before.index("# REGEX PATTERNS")
    last_entry = next(line for line in reversed(before[: regex_at - 1]) if line.strip() and not line.startswith("#"))
    block = entry_block(["legit.example"], "legit.example: shop. (#9, PR #10)")
    updated = insert_allow_block(original, block, "23/09/2026", "Allowlisted legit.example (#9)")
    lines = updated.splitlines()
    assert lines[1] == "# Last Updated: 23/09/2026 - Allowlisted legit.example (#9)"
    at = lines.index("legit.example")
    assert lines[at - 1] == "# legit.example: shop. (#9, PR #10)"
    assert lines[at + 1] == "" and lines[at + 2].startswith("# ====") and lines[at + 3] == "# REGEX PATTERNS"
    assert lines[at - 3] == last_entry and lines[at - 2] == ""
    assert len(lines) == len(original.splitlines()) + 3


def test_file_note_uses_message_then_site_and_evidence() -> None:
    state = TriageState(domain="bad.example", site="AI visual assessment: possible Acme impersonation, advisory", evidence="Fictional evidence for bad.example", site_observation_bound=True)
    note = file_note(Command("block"), ["bad.example"], state, 9, 10)
    assert note == "bad.example: AI visual assessment: possible Acme impersonation, advisory. Fictional evidence for bad.example. (#9, PR #10)"
    note = file_note(Command("block", message="Confirmed kit host."), ["bad.example"], state, 9, None)
    assert note == "bad.example: Confirmed kit host. Fictional evidence for bad.example. (#9)"
    assert file_note(Command("block"), ["other.example"], state, 9, 10) == "other.example: found while triaging this issue. (#9, PR #10)"


ALLOW_STATE = TriageState(domain="shop.example", site="Website text, unverified: Acme shop", evidence="VT 1/92 for shop.example; registered 1994-01-06", site_observation_bound=True)


@pytest.mark.parametrize("message,expected", [
    ("shop.example is Acme's shop, reported to break checkout when blocked. Only Noisy Feed lists it.\n\nThanks for the report.",
     "shop.example is Acme's shop, reported to break checkout when blocked. Only Noisy Feed lists it. (#9, PR #10)"),
    ("Shop.Example serves Acme's product images", "Shop.Example serves Acme's product images. (#9, PR #10)"),
    ("Acme's shop, the feed was wrong.", "shop.example: Acme's shop, the feed was wrong. (#9, PR #10)"),
    ("shop.example.org is a different site", "shop.example: shop.example.org is a different site. (#9, PR #10)"),
    ("Is the feed stale?", "shop.example: Is the feed stale? (#9, PR #10)"),
])
def test_owner_text_is_the_whole_allow_note(message: str, expected: str) -> None:
    note = file_note(Command("allow", message=message), ["shop.example"], ALLOW_STATE, 9, 10)
    assert note == expected
    assert "VT 1/92" not in note and "registered" not in note and "Website text" not in note


def test_allow_note_without_owner_text_keeps_the_bots_evidence() -> None:
    note = file_note(Command("allow"), ["shop.example"], ALLOW_STATE, 9, 10)
    assert note == "shop.example: Website text, unverified: Acme shop. VT 1/92 for shop.example; registered 1994-01-06. (#9, PR #10)"
    young = TriageState(domain="shop.example", evidence="registered 2025-05-21")
    assert file_note(Command("allow"), ["shop.example"], young, 9, None) == "shop.example: found while triaging this issue. Registered 2025-05-21. (#9)"


def test_owner_text_naming_one_domain_of_a_batch_gets_no_prefix() -> None:
    command = Command("allow", message="img.shop.example and shop.example belong to Acme.")
    note = file_note(command, ["shop.example", "img.shop.example"], ALLOW_STATE, 9, 10)
    assert note == "img.shop.example and shop.example belong to Acme. (#9, PR #10)"


def test_owner_commands_are_not_thread_context():
    from triage.github_api import is_command
    assert is_command({"author_association": "OWNER", "body": "/block now"})
    assert not is_command({"author_association": "OWNER", "body": "Looks like a kit host to me"})
    assert not is_command({"author_association": "NONE", "body": "/block everything"})


def test_parse_normalizes_and_deduplicates() -> None:
    command = parse("/block HTTPS://EXAMPLE.COM/ example.com. ||example.com^")
    assert command is not None and command.domains == ["example.com"]


def test_batch_scope_and_atomic_conflicts(monkeypatch: pytest.MonkeyPatch) -> None:
    from triage import commands
    monkeypatch.setattr(commands, "shared_platform", lambda domain: None)
    monkeypatch.setattr(commands, "SHARED_PATH_HOSTS", {"shared.example": "Acme hosting"})
    files = {"whitelist.txt": "allowed.example\n/^child\\.conflict\\.example$/\n", "custom/malicious.txt": "existing.example\n||broad.example^\n"}
    plan = commands.plan_domains(Command("block"), ["existing.example", "child.broad.example", "fresh.example"], files)
    assert plan.domains == ["existing.example", "fresh.example"]
    assert len(plan.skipped) == 1
    plan = commands.plan_domains(Command("block", exact=True), ["existing.example", "fresh.example"], files)
    assert plan.domains == ["fresh.example"] and len(plan.skipped) == 1
    plan = commands.plan_domains(Command("block"), ["fresh.example", "shared.example", "allowed.example", "conflict.example"], files)
    assert len(plan.problems) == 3
    plan = commands.plan_domains(Command("allow"), ["fresh.example", "shared.example"], files)
    assert len(plan.problems) == 1


def test_reports_require_actual_actions_bot_and_keep_human_markers() -> None:
    import httpx
    from triage.github_api import GitHub, MARKER
    from triage.state import TriageState
    forged = {"id": 1, "user": {"login": "Alex", "type": "User"}, "body": MARKER + TriageState(domain="forged.example").to_marker()}
    impostor = {"id": 2, "user": {"login": "Sam", "type": "Bot"}, "body": MARKER}
    old = {"id": 3, "user": {"login": "github-actions[bot]", "type": "Bot"}, "body": MARKER + TriageState(domain="example.com").to_marker()}
    calls: list[tuple[str, str]] = []

    def transport(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        return httpx.Response(200, json=[forged, impostor, old] if request.method == "GET" else {"html_url": "https://example.com/comment"})

    github = GitHub("fictional-token", "Acme/example")
    github.client = httpx.Client(base_url="https://example.com", transport=httpx.MockTransport(transport))
    assert github.report(7) == old
    assert [comment.id for comment in github.thread({"number": 7, "user": {"login": "Alex"}})] == [1]
    github.upsert_report(7, MARKER + "updated")
    assert ("PATCH", "/repos/Acme/example/issues/comments/3") in calls
    assert not any(method == "DELETE" for method, _ in calls)


def test_block_is_not_covered_by_a_custom_wildcard_the_whitelist_demotes() -> None:
    from triage.commands import Command, plan_domains
    files = {"whitelist.txt": "cws.conviva.com\n", "custom/tracking.txt": "||conviva.com^\n||appsflyersdk.com^\n"}
    plan = plan_domains(Command("block", exact=True), ["player.conviva.com", "events.appsflyersdk.com", "conviva.com"], files)
    assert plan.domains == ["player.conviva.com"] and plan.problems == []
    assert plan.skipped == ["`events.appsflyersdk.com`: already covered in the requested scope", "`conviva.com`: already covered in the requested scope"]


def test_block_conflict_says_what_the_build_would_publish() -> None:
    from triage.commands import Command, plan_domains
    files = {"whitelist.txt": "cws.conviva.com\n*.wild.example\n/^only\\.host\\.example$/\nallowed.example\n"}
    wide = plan_domains(Command("block"), ["conviva.com", "wild.example", "host.example", "allowed.example", "sub.allowed.example"], files)
    assert len(wide.problems) == 5
    assert wide.problems[0] == (
        "`conviva.com` conflicts with `whitelist.txt`, which allows a host under it through `cws.conviva.com`, so the build "
        "would publish `||conviva.com^` as an exact entry that blocks `conviva.com` only; use `/block exact`, or remove that "
        "allowance first"
    )
    assert "through `*.wild.example`" in wide.problems[1] and "through `/^only\\.host\\.example$/`" in wide.problems[2]
    assert wide.problems[3] == (
        "`allowed.example` conflicts with `whitelist.txt`, which allows it through `allowed.example`, so the build would "
        "leave the entry out; remove that allowance first"
    )
    exact = plan_domains(Command("block", exact=True), ["conviva.com", "wild.example", "host.example", "x.wild.example"], files)
    assert exact.domains == ["conviva.com", "wild.example", "host.example", "x.wild.example"]
    assert exact.problems == [
        "`x.wild.example` conflicts with `whitelist.txt`, which allows it through `*.wild.example`, so the build would leave "
        "the entry out; remove that allowance first"
    ]

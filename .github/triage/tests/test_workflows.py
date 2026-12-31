import asyncio
import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any, cast

import httpx
import httpx2
import playwright.sync_api
import pytest
import requests
import yaml

from triage import cache_warm, domains

REPO = Path(__file__).resolve().parents[3]
CACHE_PREFIX = "triage-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('.github/triage/uv.lock') }}-"
PUBLICATION_GATE = (
    "steps.buildcheck.outcome == 'success' "
    "&& steps.buildcheck.outputs.run == 'false' "
    "&& steps.manifest.outcome == 'success' "
    "&& (steps.publish.outcome == 'success' || steps.no_changes.outcome == 'success')"
)


def workflow(name: str) -> dict[str, Any]:
    return cast(dict[str, Any], yaml.load((REPO / ".github" / "workflows" / name).read_text(), Loader=yaml.BaseLoader))


def named_step(job: dict[str, Any], name: str) -> dict[str, Any]:
    return next(step for step in job["steps"] if step.get("name") == name)


def action_steps(job: dict[str, Any], action: str) -> list[dict[str, Any]]:
    return [step for step in job["steps"] if step.get("uses", "").split("@")[0] == action]


def test_workflows_parse_actions_triggers_and_step_structure() -> None:
    for path in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        content = workflow(path.name)
        assert "on" in content and isinstance(content["on"], dict)
        assert content["jobs"]
        for job in content["jobs"].values():
            assert job["runs-on"] == "ubuntu-latest"
            for step in job["steps"]:
                assert ("uses" in step) != ("run" in step)
                if "uses" in step:
                    assert "@" in step["uses"]


def test_normal_issue_jobs_are_read_only_and_never_save_caches() -> None:
    content = workflow("issue-triage.yml")
    assert set(content["on"]) == {"issues", "issue_comment", "workflow_dispatch"}
    assert content["permissions"] == {"actions": "read", "contents": "read", "issues": "write"}
    for name in ("triage", "update"):
        job = content["jobs"][name]
        assert job.get("permissions", content["permissions"])["contents"] == "read"
        restores = action_steps(job, "actions/cache/restore")
        assert len(restores) == 1
        assert restores[0]["with"]["key"] == CACHE_PREFIX + "current"
        assert restores[0]["with"]["restore-keys"] == CACHE_PREFIX
        assert restores[0]["with"]["path"].splitlines() == ["~/.cache/issue-triage", "~/.cache/ms-playwright"]
        assert not action_steps(job, "actions/cache")
        assert not action_steps(job, "actions/cache/save")
    assert content["jobs"]["command"]["permissions"]["contents"] == "write"
    assert "author_association == 'OWNER'" in content["jobs"]["command"]["if"]


def test_manual_dry_run_posts_nothing_and_ai_steps_use_the_anthropic_secret() -> None:
    content = workflow("issue-triage.yml")
    dry_run = content["on"]["workflow_dispatch"]["inputs"]["dry_run"]
    assert dry_run["type"] == "boolean" and dry_run["default"] == "false" and dry_run["required"] == "false"
    job = content["jobs"]["triage"]
    step = named_step(job, "Triage issue")
    assert step["env"]["DRY_RUN"] == "${{ inputs.dry_run }}"
    assert step["run"].splitlines() == [
        'if [ "$DRY_RUN" = "true" ]; then',
        '  uv run python -m triage issue "$ISSUE_NUMBER" --dry-run',
        "else",
        '  uv run python -m triage issue "$ISSUE_NUMBER"',
        "fi",
    ]
    assert named_step(job, "Ping on failure")["if"] == "failure() && !inputs.dry_run"
    assert "--dry-run" not in str(content["jobs"]["update"]) and "--dry-run" not in str(content["jobs"]["command"])
    secret = "ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}"
    assert (REPO / ".github" / "workflows" / "issue-triage.yml").read_text().count(secret) == 4
    assert (REPO / ".github" / "workflows" / "update-blocklists.yml").read_text().count(secret) == 1


def test_only_trusted_cache_warming_saves_data_and_uv_caches() -> None:
    for path in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        content = workflow(path.name)
        for job in content["jobs"].values():
            setups = action_steps(job, "astral-sh/setup-uv")
            assert not action_steps(job, "actions/cache")
            if not setups:
                assert not action_steps(job, "actions/cache/save")
                continue
            assert len(setups) == 1
            assert setups[0]["with"]["cache-dependency-glob"] == ".github/triage/uv.lock"
            trusted = path.name == "triage-cache.yml"
            assert setups[0]["with"]["save-cache"] == ("true" if trusted else "false")
            assert bool(action_steps(job, "actions/cache/save")) == trusted


def test_cache_warmer_is_main_only_daily_and_credential_free() -> None:
    content = workflow("triage-cache.yml")
    assert set(content["on"]) == {"push", "schedule", "workflow_dispatch"}
    assert content["on"]["push"]["branches"] == ["main"]
    assert content["on"]["schedule"] == [{"cron": "15 3 * * *"}]
    assert content["permissions"] == {"contents": "read"}
    assert content["concurrency"]["cancel-in-progress"] == "false"
    job = content["jobs"]["warm"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert not job.get("env") and not job.get("permissions")
    assert action_steps(job, "actions/checkout")[0]["with"]["persist-credentials"] == "false"
    assert "date -u +%F" in named_step(job, "Choose daily cache key")["run"]
    restore = action_steps(job, "actions/cache/restore")[0]
    save = action_steps(job, "actions/cache/save")[0]
    assert restore["with"]["key"] == CACHE_PREFIX + "${{ steps.cache-date.outputs.day }}"
    assert restore["with"]["restore-keys"] == CACHE_PREFIX
    assert "run_id" not in restore["with"]["key"]
    assert save["with"]["key"] == "${{ steps.cache.outputs.cache-primary-key }}"
    assert save["with"]["path"] == restore["with"]["path"]
    warm = named_step(job, "Warm browser, Tranco and suffix list")
    assert save["if"] == warm["if"] == "steps.cache.outputs.cache-hit != 'true'"
    assert "uv sync --frozen --no-dev" in warm["run"]
    assert "playwright install --with-deps chromium" in warm["run"]
    assert "python -m triage.cache_warm" in warm["run"]
    for step in job["steps"]:
        assert not step.get("env")
        assert "secrets." not in str(step)
        assert "python -m triage issue" not in step.get("run", "")
    assert job["steps"].index(warm) < job["steps"].index(save)


def test_offline_ci_runs_frozen_tests_for_prs_and_main_pushes() -> None:
    content = workflow("pr-checks.yml")
    assert {"pull_request", "push"} <= set(content["on"])
    assert content["on"]["push"]["branches"] == ["main"]
    assert content["permissions"] == {"contents": "read"}
    job = content["jobs"]["tests"]
    assert job["defaults"]["run"]["working-directory"] == ".github/triage"
    assert action_steps(job, "actions/checkout")[0]["with"]["persist-credentials"] == "false"
    assert named_step(job, "Install frozen dependencies")["run"] == "uv sync --frozen"
    assert named_step(job, "Run offline tests")["run"] == "uv run --frozen python -m pytest -q"
    assert action_steps(job, "astral-sh/setup-uv")[0]["with"]["python-version"] == "3.12"
    assert not action_steps(job, "actions/cache/restore")
    assert "secrets." not in str(job)
    assert "playwright install" not in str(job)


def test_generated_lists_job_runs_only_for_pull_requests_without_credentials() -> None:
    content = workflow("pr-checks.yml")
    assert "pull_request_target" not in content["on"]
    job = content["jobs"]["generated-lists"]
    assert job["if"] == "github.event_name == 'pull_request'"
    assert "permissions" not in job
    checkout = action_steps(job, "actions/checkout")[0]
    assert checkout["with"] == {"fetch-depth": "2", "persist-credentials": "false"}
    assert "secrets." not in str(job) and "github.token" not in str(job)
    guard = named_step(job, "Refuse changes under lists/")
    assert guard["env"] == {"NEW_ISSUE_URL": "${{ github.server_url }}/${{ github.repository }}/issues/new"}
    assert "${{" not in guard["run"]
    assert "git diff --no-renames --name-only HEAD^1 HEAD -- lists/" in guard["run"]
    for template in ("false-positive.yml", "block-domain.yml"):
        assert (REPO / ".github" / "ISSUE_TEMPLATE" / template).is_file()
        assert f"?template={template}" in guard["run"]


def git(repo: Path, *args: str) -> None:
    identity = {"NAME": "Sam Example", "EMAIL": "sam@example.com"}
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(repo),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        **{f"GIT_{role}_{key}": value for role in ("AUTHOR", "COMMITTER") for key, value in identity.items()},
    }
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


def commit_file(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    git(repo, "add", "--", name)
    git(repo, "commit", "-m", f"change {name}")


def merged_pull_request(repo: Path, changes: dict[str, str | None]) -> None:
    repo.mkdir()
    git(repo, "init", "-b", "main")
    commit_file(repo, "lists/all_domains.txt", "pointer one\n")
    commit_file(repo, "lists/nsfw.txt", "pointer one\n")
    commit_file(repo, "custom/malicious.txt", "shop.example\n")
    git(repo, "checkout", "-b", "contribution")
    for name, text in changes.items():
        if text is None:
            git(repo, "rm", "--", name)
            git(repo, "commit", "-m", f"remove {name}")
        else:
            commit_file(repo, name, text)
    git(repo, "checkout", "main")
    commit_file(repo, "lists/all_domains.txt", "pointer two\n")
    git(repo, "merge", "--no-ff", "-m", "merge contribution", "contribution")


def run_lists_guard(repo: Path, summary: Path) -> subprocess.CompletedProcess[str]:
    script = named_step(workflow("pr-checks.yml")["jobs"]["generated-lists"], "Refuse changes under lists/")["run"]
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(repo),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "NEW_ISSUE_URL": "https://github.com/acme/lists/issues/new",
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    return subprocess.run(["bash", "-e", "-c", script], cwd=repo, env=env, capture_output=True, text=True)


def test_lists_guard_passes_when_only_main_changed_lists(tmp_path: Path) -> None:
    repo, summary = tmp_path / "repo", tmp_path / "summary.md"
    merged_pull_request(repo, {"custom/malicious.txt": "shop.example\nscam.example\n", "whitelist.txt": "bank.example\n"})
    result = run_lists_guard(repo, summary)
    assert result.returncode == 0, result.stderr
    assert "changes nothing under lists/" in result.stdout
    assert not summary.exists()


@pytest.mark.parametrize(
    ("changes", "changed"),
    [
        ({"lists/nsfw.txt": "pointer three\n"}, "lists/nsfw.txt"),
        ({"lists/nsfw.txt": None}, "lists/nsfw.txt"),
        ({"custom/malicious.txt": "scam.example\n", "lists/notes/readme.md": "note\n"}, "lists/notes/readme.md"),
    ],
)
def test_lists_guard_fails_when_the_pull_request_changes_lists(
    tmp_path: Path, changes: dict[str, str | None], changed: str,
) -> None:
    repo, summary = tmp_path / "repo", tmp_path / "summary.md"
    merged_pull_request(repo, changes)
    result = run_lists_guard(repo, summary)
    assert result.returncode == 1
    error = next(line for line in result.stdout.splitlines() if line.startswith("::error "))
    report = summary.read_text()
    for text in (error, report):
        assert "build output" in text and "weekly build overwrites them" in text
        assert "https://github.com/acme/lists/issues/new?template=false-positive.yml" in text
        assert "https://github.com/acme/lists/issues/new?template=block-domain.yml" in text
        assert "custom/<category>.txt" in text
    assert changed in result.stdout.splitlines()
    assert changed in report.splitlines()
    assert "custom/malicious.txt" not in report


def test_lists_guard_fails_closed_without_a_merge_parent(tmp_path: Path) -> None:
    repo, summary = tmp_path / "repo", tmp_path / "summary.md"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    commit_file(repo, "lists/all_domains.txt", "pointer\n")
    result = run_lists_guard(repo, summary)
    assert result.returncode not in (0, 1)
    assert not summary.exists()


def test_dependency_upgrade_tests_the_lockfile_without_credentials() -> None:
    content = workflow("uv-upgrade.yml")
    assert set(content["on"]) == {"schedule", "workflow_dispatch"}
    assert content["on"]["schedule"] == [{"cron": "17 5 * * 1"}]
    assert content["permissions"] == {"contents": "read"}
    job = content["jobs"]["upgrade"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert "permissions" not in job
    assert "secrets." not in str(job) and "github.token" not in str(job)
    assert action_steps(job, "actions/checkout")[0]["with"]["persist-credentials"] == "false"
    assert action_steps(job, "astral-sh/setup-uv")[0]["with"]["python-version"] == "3.12"
    lock = named_step(job, "Upgrade the lockfile")
    assert "uv lock --upgrade 2>&1" in lock["run"] and "git diff --quiet -- uv.lock" in lock["run"]
    assert job["outputs"] == {"changed": "${{ steps.lock.outputs.changed }}"}
    install = named_step(job, "Install upgraded dependencies")
    tests = named_step(job, "Run offline tests")
    lint = named_step(job, "Check sources, custom lists and whitelist")
    upload = action_steps(job, "actions/upload-artifact")[0]
    assert install["run"] == "uv sync --frozen"
    assert tests["run"] == "uv run --frozen python -m pytest -q"
    assert lint["run"] == "uv run --frozen python -m triage lint"
    order = [job["steps"].index(step) for step in (lock, install, tests, lint, upload)]
    assert order == sorted(order)
    for step in (install, tests, lint, upload):
        assert step["if"] == "steps.lock.outputs.changed == 'true'"
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/uv-upgrade/uv.lock",
        "${{ runner.temp }}/uv-upgrade/changes.txt",
    ]


def test_dependency_upgrade_writes_only_from_a_job_that_runs_no_project_code() -> None:
    content = workflow("uv-upgrade.yml")
    job = content["jobs"]["pull-request"]
    assert job["needs"] == "upgrade"
    assert job["if"] == "needs.upgrade.outputs.changed == 'true'"
    assert job["permissions"] == {}
    assert not action_steps(job, "actions/checkout") and not action_steps(job, "astral-sh/setup-uv")
    assert [step.get("uses", "").split("@")[0] for step in job["steps"]] == ["actions/download-artifact", ""]
    download, publish = job["steps"]
    assert publish == named_step(job, "Commit the lockfile and open the pull request")
    assert publish["env"]["GH_TOKEN"] == "${{ secrets.GH_PAT }}"
    assert str(job).count("secrets.") == 1 and "github.token" not in str(job)
    assert "secrets." not in str(download) and "token" not in str(download).lower()
    assert "${{" not in publish["run"]
    for forbidden in ("uv run", "uv sync", "python", "git config", "git commit", "git push"):
        assert forbidden not in publish["run"]
    notify = content["jobs"]["notify"]
    assert notify["needs"] == ["upgrade", "pull-request"] and notify["if"] == "failure()"
    assert "permissions" not in notify
    assert "GH_PAT" not in str(notify) and "GH_PAT" not in str(content["jobs"]["upgrade"])
    assert "curl -fsS" in named_step(notify, "Ping on failure")["run"]


GH_STUB = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
method = args[args.index("-X") + 1] if "-X" in args else "GET"
path = next(arg for arg in args if arg.startswith("repos/"))
body = sys.stdin.read() if "--input" in args else ""
with open(os.environ["GH_CALLS"], "a") as handle:
    handle.write(json.dumps({"method": method, "path": path, "args": args, "body": body}) + "\\n")
route = path.removeprefix("repos/acme/lists/")
if route == "git/blobs":
    print("blob1")
elif route == "git/commits/base1":
    print("tree0")
elif route == "git/trees":
    print("tree1")
elif route == "git/commits":
    print("commit1")
elif route.startswith("git/matching-refs/"):
    print(os.environ["GH_REFS"])
elif route.startswith("pulls?"):
    print(os.environ["GH_OPEN_PULL"], end="")
elif route == "pulls" and method == "POST":
    print("7")
"""


def run_upgrade_publisher(tmp_path: Path, refs: list[str], open_pull: str) -> tuple[list[dict[str, Any]], str, str]:
    job = workflow("uv-upgrade.yml")["jobs"]["pull-request"]
    step = named_step(job, "Commit the lockfile and open the pull request")
    tools, work, calls, summary = tmp_path / "bin", tmp_path / "work", tmp_path / "calls.jsonl", tmp_path / "summary.md"
    tools.mkdir()
    work.mkdir()
    (tools / "gh").write_text(GH_STUB)
    (tools / "gh").chmod(0o755)
    (work / "uv.lock").write_text("version = 1\n")
    (work / "changes.txt").write_text("Updated acme-lib v1.0.0 -> v1.1.0\n")
    env = {
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GH_CALLS": str(calls),
        "GH_REFS": json.dumps([{"ref": ref} for ref in refs]),
        "GH_OPEN_PULL": open_pull,
        "GITHUB_REPOSITORY": "acme/lists",
        "GITHUB_REPOSITORY_OWNER": "acme",
        "GITHUB_SHA": "base1",
        "GITHUB_STEP_SUMMARY": str(summary),
        "BRANCH": step["env"]["BRANCH"],
        "LOCK_PATH": step["env"]["LOCK_PATH"],
        "TITLE": step["env"]["TITLE"],
        "RUN_URL": "https://github.com/acme/lists/actions/runs/1",
    }
    result = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], cwd=work, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    recorded = [json.loads(line) for line in calls.read_text().splitlines()]
    return recorded, (work / "body.md").read_text(), summary.read_text()


def test_upgrade_publisher_commits_on_the_tested_commit_and_opens_a_labelled_pull_request(tmp_path: Path) -> None:
    calls, body, summary = run_upgrade_publisher(tmp_path, ["refs/heads/chore/uv-lock-upgrade-old"], "")
    routes = [(call["method"], call["path"].removeprefix("repos/acme/lists/")) for call in calls]
    assert routes == [
        ("POST", "git/blobs"),
        ("GET", "git/commits/base1"),
        ("POST", "git/trees"),
        ("POST", "git/commits"),
        ("GET", "git/matching-refs/heads/chore/uv-lock-upgrade"),
        ("POST", "git/refs"),
        ("GET", "pulls?state=open&head=acme:chore/uv-lock-upgrade"),
        ("POST", "pulls"),
        ("POST", "issues/7/labels"),
    ]
    assert "encoding=base64" in calls[0]["args"] and "content=@uv.lock.b64" in calls[0]["args"]
    assert (tmp_path / "work" / "uv.lock.b64").read_text() == "dmVyc2lvbiA9IDEK"
    assert json.loads(calls[2]["body"]) == {
        "base_tree": "tree0",
        "tree": [{"path": ".github/triage/uv.lock", "mode": "100644", "type": "blob", "sha": "blob1"}],
    }
    assert json.loads(calls[3]["body"]) == {
        "message": "chore(deps): upgrade triage dependencies",
        "tree": "tree1",
        "parents": ["base1"],
    }
    assert {"ref=refs/heads/chore/uv-lock-upgrade", "sha=commit1"} <= set(calls[5]["args"])
    assert {"title=chore(deps): upgrade triage dependencies", "head=chore/uv-lock-upgrade", "base=main", "body=@body.md"} <= set(calls[7]["args"])
    assert "labels[]=maintenance" in calls[8]["args"]
    assert "Updated acme-lib v1.0.0 -> v1.1.0" in body.splitlines()
    assert "[the upgrade run](https://github.com/acme/lists/actions/runs/1)" in body
    assert "**PR checks** runs them again on this pull request" in body
    assert "approval" not in body and "Approve workflows" not in body
    assert "https://github.com/acme/lists/actions/runs/1" in body
    assert summary == "Pull request #7 carries commit commit1.\n"


def test_upgrade_publisher_replaces_the_branch_of_an_open_pull_request(tmp_path: Path) -> None:
    calls, _, summary = run_upgrade_publisher(tmp_path, ["refs/heads/chore/uv-lock-upgrade"], "5")
    routes = [(call["method"], call["path"].removeprefix("repos/acme/lists/")) for call in calls]
    assert routes[5:] == [
        ("PATCH", "git/refs/heads/chore/uv-lock-upgrade"),
        ("GET", "pulls?state=open&head=acme:chore/uv-lock-upgrade"),
        ("PATCH", "pulls/5"),
    ]
    assert {"sha=commit1", "force=true"} <= set(calls[5]["args"])
    assert "body=@body.md" in calls[7]["args"]
    assert summary == "Pull request #5 carries commit commit1.\n"


def test_held_build_never_mutates_or_publishes_lists() -> None:
    content = workflow("update-blocklists.yml")
    assert content["permissions"] == {"contents": "read", "issues": "write", "pull-requests": "read"}
    job = content["jobs"]["update-blocklists"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert named_step(job, "Check feeds and new blocks")["continue-on-error"] == "true"
    for name in ("Extract statistics", "Update README", "Check for changes", "Configure Git"):
        assert named_step(job, name)["if"] == "steps.buildcheck.outputs.run != 'true'"
    publish = named_step(job, "Commit and push")
    assert publish["id"] == "publish"
    assert publish["if"] == "steps.check_changes.outputs.changes_detected == 'true' && steps.buildcheck.outputs.run != 'true'"
    unchanged = named_step(job, "No changes")
    assert unchanged["id"] == "no_changes"
    assert unchanged["if"] == "steps.check_changes.outputs.changes_detected == 'false' && steps.buildcheck.outputs.run != 'true'"
    assert named_step(job, "Held build")["if"] == "steps.buildcheck.outputs.run == 'true'"
    checkout = action_steps(job, "actions/checkout")[0]
    assert checkout["with"]["token"] == "${{ secrets.GH_PAT }}"
    assert checkout["with"]["lfs"] == "true"
    assert "git push" in publish["run"]
    assert "fetch-depth" in checkout["with"] and checkout["with"]["fetch-depth"] == "0"
    assert "cmp" in unchanged["run"] and "nsfw_abp" in unchanged["run"]


README_COUNTS = {
    "all_domains.txt": ("TOTAL_DOMAINS_FMT", "9,000,001"),
    "advertising.txt": ("AD_DOMAINS", "9,000,002"),
    "tracking.txt": ("TRACKING_DOMAINS", "9,000,003"),
    "malicious.txt": ("MALICIOUS_DOMAINS", "9,000,004"),
    "suspicious.txt": ("SUSPICIOUS_DOMAINS", "9,000,005"),
    "comprehensive.txt": ("COMPREHENSIVE_DOMAINS", "9,000,006"),
    "nsfw.txt": ("NSFW_DOMAINS", "9,000,007"),
    "nsfw_abp.txt": ("NSFW_ABP_DOMAINS", "9,000,008"),
}


def test_readme_update_step_rewrites_only_the_counts_and_the_date(tmp_path: Path) -> None:
    step = named_step(workflow("update-blocklists.yml")["jobs"]["update-blocklists"], "Update README")
    values = {variable: count for variable, count in README_COUNTS.values()} | {"UPDATE_DATE": "January 01, 2099"}
    assert set(step["env"]) == set(values)
    original = (REPO / "README.md").read_text()
    (tmp_path / "README.md").write_text(original)
    env = {"PATH": os.environ["PATH"], **values}
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=env, check=True, capture_output=True)
    updated = (tmp_path / "README.md").read_text()
    assert [path.name for path in tmp_path.iterdir()] == ["README.md"]
    assert len(updated.splitlines()) == len(original.splitlines())
    changed = [new for old, new in zip(original.splitlines(), updated.splitlines()) if old != new]
    expected_rows = {f"| **[{name}](": f" | {count} |" for name, (_, count) in README_COUNTS.items()}
    rows = [line for line in changed if line.startswith("| **[")]
    assert len(rows) == len(expected_rows)
    for start, end in expected_rows.items():
        assert sum(line.startswith(start) and line.endswith(end) for line in rows) == 1
    assert [line for line in changed if line not in rows] == ["**Last updated**: January 01, 2099"]


def test_publication_requires_successful_unheld_check_and_publish_path() -> None:
    job = workflow("update-blocklists.yml")["jobs"]["update-blocklists"]
    publication = named_step(job, "Verify publication")
    assert publication["if"] == PUBLICATION_GATE
    assert publication["continue-on-error"] == "true"
    assert publication["env"] == {"REPO_ROOT": "${{ github.workspace }}", "GITHUB_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}
    assert "python -m triage.publication" in publication["run"]
    assert '--lists "$REPO_ROOT/pihole_blocklists_prod" --repo-root "$REPO_ROOT"' in publication["run"]
    assert job["steps"].index(named_step(job, "Commit and push")) < job["steps"].index(publication)
    assert job["steps"].index(named_step(job, "No changes")) < job["steps"].index(publication)
    assert "--record-publication" in publication["run"] and "--published-sha" in publication["run"]
    assert publication["run"].index("--record-publication") < publication["run"].rindex("python -m triage.publication")
    failure = named_step(job, "Report publication verification failure")
    assert failure["if"] == "steps.publication.outcome == 'failure' || steps.manifest.outcome == 'failure'"
    assert failure["continue-on-error"] == "true"
    assert "$GITHUB_STEP_SUMMARY" in failure["run"]
    assert "::warning::" in failure["run"] and "did not fail" in failure["run"]
    assert "curl -fsS" in failure["run"]


def test_manifest_uses_actual_checks_and_pinned_pre_optimizer_inputs() -> None:
    job = workflow("update-blocklists.yml")["jobs"]["update-blocklists"]
    optimizer = named_step(job, "Run optimizer")
    check = named_step(job, "Check feeds and new blocks")
    manifest = named_step(job, "Record optimizer publication manifest")
    assert optimizer["run"].index("git rev-parse HEAD") < optimizer["run"].index("--prepare-config")
    assert optimizer["run"].index("--prepare-config") < optimizer["run"].index("./pihole-optimizer")
    assert '--config "$RUNNER_TEMP/triage-optimizer.conf"' in optimizer["run"]
    assert '--feed-check "$RUNNER_TEMP/triage-feed-check.json"' in check["run"]
    assert manifest["env"]["OPTIMIZER_CONFIG_SHA"] == "${{ steps.optimizer.outputs.config_sha }}"
    assert "--record-manifest" in manifest["run"] and "--effective-config" in manifest["run"] and "--base" in manifest["run"]
    assert manifest["if"] == "steps.buildcheck.outcome == 'success' && steps.buildcheck.outputs.run == 'false'"
    assert job["steps"].index(check) < job["steps"].index(manifest) < job["steps"].index(named_step(job, "Commit and push"))
    assert "triage-publication.json" not in named_step(job, "Commit and push")["run"]


def test_retired_source_is_not_replaced() -> None:
    assert "nextdns_cname" not in (REPO / "blocklists.conf").read_text()


def test_suffix_extractor_uses_the_bundled_snapshot() -> None:
    assert domains._extractor().suffix_list_urls == ()
    assert domains.registrable("sam.example.com") == "example.com"


def test_unexpected_external_calls_fail_instead_of_becoming_empty_evidence() -> None:
    calls = [
        lambda: httpx.get("https://example.com"),
        lambda: httpx2.get("https://example.com"),
        lambda: requests.get("https://example.com"),
        lambda: socket.getaddrinfo("example.com", 443),
        playwright.sync_api.sync_playwright,
    ]
    for call in calls:
        with pytest.raises(pytest.fail.Exception, match="Unexpected external call"):
            call()


def test_httpx_mock_transport_remains_available() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"site": "Acme"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        assert client.get("https://example.com").json() == {"site": "Acme"}


def test_async_external_calls_fail_but_mock_transports_work() -> None:
    async def check() -> None:
        async with httpx.AsyncClient() as client:
            with pytest.raises(pytest.fail.Exception, match="Unexpected external call"):
                await client.get("https://example.com")
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200))) as client:
            assert (await client.get("https://example.com")).status_code == 200

    asyncio.run(check())


def test_cache_warming_prunes_old_tranco_snapshots_and_refreshes_suffixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tranco = tmp_path / "tranco"
    tranco.mkdir()
    (tranco / "tranco-old.csv").write_text("1,old.example\n")
    (tranco / "other.txt").write_text("keep")
    monkeypatch.setattr(cache_warm, "CACHE_DIR", tmp_path)
    calls: list[str] = []

    def ranks(cache_dir: Path) -> dict[str, int]:
        assert cache_dir == tranco
        assert not list(cache_dir.glob("tranco-*.csv"))
        (cache_dir / "tranco-new.csv").write_text("1,example.com\n")
        calls.append("tranco")
        return {"example.com": 1}

    def refresh(fetch_now: bool = False) -> None:
        assert fetch_now
        calls.append("suffix")

    monkeypatch.setattr(cache_warm.reputation, "tranco_ranks", ranks)
    monkeypatch.setattr(domains._extractor(), "update", refresh)
    cache_warm.warm()
    assert calls == ["tranco", "suffix"]
    assert [path.name for path in tranco.glob("*.csv")] == ["tranco-new.csv"]
    assert (tranco / "other.txt").read_text() == "keep"


def test_cache_warming_refuses_empty_tranco_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cache_warm, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cache_warm.reputation, "tranco_ranks", lambda cache_dir: {})
    with pytest.raises(ValueError, match="no ranks"):
        cache_warm.warm()

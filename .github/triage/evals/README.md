# Prompt evals for the triage bot

A developer tool that scores the bot's seven prompts against closed issues whose outcome is known. It calls the real Claude API, so it costs money and CI never runs it. Run it before and after any change to a prompt, a JSON schema or an effort level.

## What it measures

| Set | Cases | Ground truth |
|---|---|---|
| `review` | 27 closed issues in `cases.json` | What the maintainer did, read from each issue's closing comments and the entry he wrote |
| `classify` | Every issue in the repository, as filed | The type label the issue ended with |
| `titles` | Every issue in the repository, with its first title | The title the maintainer set by hand |
| `useful`, `audience`, `extraction`, `fp_review` | Fictional cases in `small_sets.json` | Written with the cases |

Each review case scores two answers. `raw` is the recommendation the model returned. `published` is what `ai_review.for_publication` lets through, which is what a reporter would read. A recommendation is `exact` when it matches the maintainer's decision, `acceptable` when the case lists it as a reasonable first answer (for example asking for more on a request the maintainer also queried), and `wrong` otherwise. The summary also counts refusals, failed calls, suggested entries that match the maintainer's host and scope, confidence against correctness, tokens and cost.

## Frozen evidence

`python -m evals snapshot` collects the bot's evidence once for each review case and pickles it under `snapshots/`, which git ignores. Every prompt variant then reads the same evidence. A snapshot is built like this:

- The issue is read as it was filed: its first title, its type label and no comments.
- `custom/`, `whitelist.txt` and `blocklists.conf` come from the last commit on `main` before the issue was opened, so the repository has not yet been changed for it.
- The published-list check is set to unknown, because today's published lists hold the maintainer's change or reflect feeds as they are now. It runs live only for the two cases where no feed listed the host when he looked (`"published": "live"` in `cases.json`).
- There is no VirusTotal key on a developer machine. Where the bot's report on the issue quotes VirusTotal figures, the snapshot copies them, and the model sees them with the source "figures copied from the bot's earlier report on this issue".
- Feeds drift, and feed URLs in an old `blocklists.conf` die. Where the bot's report has an "Upstream sources" table, the snapshot uses that table instead of today's scan and drops today's download errors. A case filed before the bot existed names its feeds in `cases.json`. `snapshots/index.json` records what today's scan found and what the snapshot used.
- DNS, HTTP probes, the browser capture, RDAP and the Wayback Machine are read live on the day of the snapshot.

## Run it

```bash
cd .github/triage
uv sync --frozen
uv run python -m evals snapshot
set -a; source <file with ANTHROPIC_API_KEY>; set +a
uv run python -m evals run --name my-change --effort medium
```

`snapshot` needs the `gh` CLI signed in, and Chromium for Playwright. `run` scores the prompts in the working tree. `--effort` sets the review call's effort, `--small-effort` overrides the effort of every other call, `--only review,titles` limits the sets and `--issue 238` limits the review cases. Each run writes `results/<name>.json` and adds a line to `results/spend.csv`.

A full run makes about 175 calls and cost $0.08 with the baseline prompts at `medium`: 534,000 input tokens and 53,000 output tokens at $0.10 and $0.50 a million. A review call costs about a fifth of a cent. The runner refuses to start once `results/spend.csv` adds up to $5.

A run that names only some sets merges into an existing `results/<name>.json`.

## Baseline

`results/baseline-medium.json` holds the prompts as they were before the Haiku 5.5 rewrite, at `medium` effort for the review. Published recommendations: 7 exact, 8 acceptable and 12 wrong of 27. The model's own answers: 16 exact, 6 acceptable and 5 wrong. No refusals and no failed calls. Classification 71 of 71, titles 55 of 71 exact, usefulness 12 of 12, audience 9 of 9, extraction 6 of 6, weekly review 8 of 8.

## Weaknesses

- The sites are read today, not on the day of the report. A fake shop that was live then is often gone now, so the model sees less than the maintainer did. Those cases accept "needs info".
- One model call per case per run. Run a variant three times before trusting a difference of one or two cases.
- Ground truth is one maintainer's decision, and some decisions are debatable. `cases.json` says so in the case's note.
- The first run on an issue has no comments, so the eval does not cover re-runs or the previous-review input.
- The small sets are fictional and short. They catch regressions, not subtle quality changes.
- The title set includes the issues the title prompt's examples were once taken from.

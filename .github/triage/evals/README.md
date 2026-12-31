# Prompt evals for the triage bot

A developer tool that scores the bot's nine prompts against closed issues whose outcome is known. It calls the real Claude API, so it costs money and CI never runs it. Run it before and after any change to a prompt, a JSON schema or an effort level.

## What it measures

| Set | Cases | Ground truth |
|---|---|---|
| `review` | 28 closed issues in `cases.json` | What the maintainer did, read from each issue's closing comments and the entry he wrote |
| `classify` | Every issue in the repository, as filed | The type label the issue ended with |
| `titles` | Every issue in the repository, with its first title | The title the maintainer set by hand |
| `general` | 23 issues that are not about one domain, or were filed on the wrong form, in `general_cases.json`. Six are real and 17 are fictional | Written with the cases, after what the maintainer did on the real ones |
| `useful`, `audience`, `extraction`, `fp_review` | Fictional cases in `small_sets.json` | Written with the cases |

Each review case scores two answers. `raw` is the recommendation the model returned. `published` is what `ai_review.for_publication` lets through, which is what a reporter would read. Each row also records the observations the model cited as support (`raw_supporting`) and, when one of the bot's own checks in `triage/basis.py` carried the published answer, its sentence (`basis`). A recommendation is `exact` when it matches the maintainer's decision, `acceptable` when the case lists it as a reasonable first answer (for example asking for more on a request the maintainer also queried), and `wrong` otherwise. The summary also counts refusals, failed calls, suggested entries that match the maintainer's host and scope, confidence against correctness, tokens and cost.

A `general` case runs the whole path for such an issue: the type, the report and the title. It passes when every check it names passes: the type, the topic, the impact, words the title must have or must not have, the suggested next step, the docs section and what the report calls missing. A case whose type should be a domain type stops after the type.

## Frozen evidence

`python -m evals snapshot` collects the bot's evidence once for each review case and pickles it under `snapshots/`, which git ignores. Every prompt variant then reads the same evidence. A snapshot is built like this:

- The issue is read as it was filed: its first title, its type label and no comments.
- `custom/`, `whitelist.txt` and `blocklists.conf` come from the last commit on `main` before the issue was opened, so the repository has not yet been changed for it.
- The published-list check is set to unknown, because today's published lists hold the maintainer's change or reflect feeds as they are now. It runs live only for the two cases where no feed listed the host when he looked (`"published": "live"` in `cases.json`).
- There is no VirusTotal key on a developer machine. Where the bot's report on the issue quotes VirusTotal figures, the snapshot copies them, and the model sees them with the source "figures copied from the bot's earlier report on this issue".
- Feeds drift, and feed URLs in an old `blocklists.conf` die. Where the bot's report has an "Upstream sources" table, the snapshot uses that table instead of today's scan and drops today's download errors. A case filed before the bot existed names its feeds in `cases.json`. `snapshots/index.json` records what today's scan found and what the snapshot used.
- DNS, HTTP probes, the browser capture, RDAP and the Wayback Machine are read live on the day of the snapshot.
- A case whose site changed between the report and the snapshot can pin the site in `cases.json` under `site`: the DNS answer, the status and title every probe returned, and the browser outcome, all copied from the bot's report on the issue. #272 does, because the registrar suspended its domain a few hours after the report.

The evidence of a `general` case is in `general_cases.json` itself, so it needs no snapshot. It holds what the bot measures: each feed's date and entry count, the repository, the build, the lists and the linked pages. #285 holds the state when it was filed on 31 December 2026, with the feeds on jsDelivr. The feed copies were read an hour later, while jsDelivr still served the same files. GitHub had restored the account by then, so the missing repository is pinned from reports of that day, and the mirror's page is pinned as it was at 18:12 UTC. The other real cases use the last build before the issue, the website's error as the reporter described it, and lists that download, as the maintainer found them.

## Run it

```bash
cd .github/triage
uv sync --frozen
uv run python -m evals snapshot
set -a; source <file with ANTHROPIC_API_KEY>; set +a
uv run python -m evals run --name my-change
```

`snapshot` needs the `gh` CLI signed in, and Chromium for Playwright. `run` scores the prompts in the working tree at the effort levels the code sets. `--effort` overrides the review call's effort, `--small-effort` overrides the effort of every other call, `--only review,titles` limits the sets and `--issue 238` limits the review cases. Each run writes `results/<name>.json` and adds a line to `results/spend.csv`.

A full run makes about 240 calls and costs about $0.11 at $0.10 and $0.50 a million input and output tokens. With the baseline prompts at `medium` and no `general` set it was 175 calls and $0.08. A review call costs about a fifth of a cent. The runner refuses to start once `results/spend.csv` adds up to $5.

A run that names only some sets merges into an existing `results/<name>.json`.

## Baseline

`results/baseline-medium.json` holds the prompts as they were before the Haiku 5.5 rewrite, at `medium` effort for the review. Published recommendations: 7 exact, 8 acceptable and 12 wrong of 27. The model's own answers: 16 exact, 6 acceptable and 5 wrong. No refusals and no failed calls. Classification 71 of 71, titles 55 of 71 exact, usefulness 12 of 12, audience 9 of 9, extraction 6 of 6, weekly review 8 of 8.

## Weaknesses

- The sites are read today, not on the day of the report. A fake shop that was live then is often gone now, so the model sees less than the maintainer did. Those cases accept "needs info".
- One model call per case per run. Run a variant three times before trusting a difference of one or two cases.
- Ground truth is one maintainer's decision, and some decisions are debatable. `cases.json` says so in the case's note.
- The first run on an issue has no comments, so the eval does not cover re-runs or the previous-review input.
- No case covers a block request for a host that is blocked but missing from the requested category's list. A dry run on #177 as it stands today is the check for that state.
- Several of the prompt examples for general issues resemble cases in the `general` set, #285 among them, so its score is flattered. The eight cases whose ids start with `held-out` were written after the prompts were settled, and later wording changes were checked against them too.
- The small sets are fictional and short. They catch regressions, not subtle quality changes.
- The baseline title prompt took five of its examples from issues in the title set, so its 55 of 71 is flattered. The examples are fictional now.
- Some ground truth rests on evidence the snapshot does not hold. The maintainer asked for proof on #57 because of reputation-site scores the bot never collects.

## After the Haiku 5.5 rewrite

`results/rewrite-final.json` holds the rewritten prompts at the effort levels the code now sets: `medium` for the review and `low` for every other call. `rewrite-low.json`, `rewrite-medium.json` and `rewrite-high.json` hold one review run at each level. `spend.csv` lists every run, including the repeats whose result files are not kept.

| | Baseline, review at `medium` | Rewrite, `low` | Rewrite, `medium` | Rewrite, `high` |
|---|---|---|---|---|
| Model's own recommendation: exact, acceptable, wrong | 16, 6, 5 | 19 to 21, 6, 0 to 2 (4 runs) | 20, 6, 1 (5 runs) | 20, 6, 1 (1 run) |
| Published recommendation: exact, acceptable, wrong | 7, 8, 12 | 11, 8, 8 | 11, 8, 8 | 11, 8, 8 |
| Refusals and failed calls | 0 | 0 | 0 | 0 |
| Review tokens for 27 cases, input and output | 286,814 and 41,425 | 342,843 and about 11,900 | 342,843 and about 20,800 | 342,843 and 32,127 |
| Review cost for 27 cases | $0.049 | $0.040 | $0.045 | $0.050 |

The review stays at `medium` because `low` answered "needs info" on the ad-serving host in #35 in two runs of four, where `medium` and `high` said block every time. The other calls score the same at `low` and `medium`: classification 71 of 71, titles 54 or 55 of 71, usefulness 12 of 12, audience 9 of 9, extraction 6 of 6 and the weekly review 8 of 8 in three runs.

The eight published answers still marked wrong are all cases where the model gave the maintainer's answer and `for_publication` replaced it with "needs info": five false positives with no usable screenshot of the site (#236, #239, #238, #167, #59) and three advertising or tracking requests (#35, #36, #38), which no observation can support as a block.

## After the publication bases

`for_publication` now lets three checks the bot runs itself (`triage/basis.py`) carry an answer at medium confidence at most: a lone false-positive-prone feed, a re-registered domain, and the bot's measurements of the host on an advertising or tracking block request. `results/publication-bases.json` holds one review run with them. The table compares it with `rewrite-final.json`, on the same snapshots.

| | Before | After (3 runs, identical) |
|---|---|---|
| Model's own recommendation: exact, acceptable, wrong | 20, 6, 1 | 20, 6, 1 |
| Published recommendation: exact, acceptable, wrong | 11, 8, 8 | 18, 7, 2 |
| Published at high, medium and low confidence | 2, 7, 18 | 2, 14, 11 |
| Refusals and failed calls | 0 | 0 |

Seven published answers changed, all to the maintainer's decision: allow on #236 and #239 (lone feed) and #238 (re-registered), and block on #35, #36, #38 and #179 (host measurements). The two still marked wrong are false positives where the model said allow and no check passes: #167 is listed by `hagezi_windows`, which is not in `policy.FP_PRONE_SOURCES`, and #59 was filed before the bot existed, so its snapshot has no VirusTotal record and its feed is not in that set either.

The wording of the prompt paragraph that tells the model about these checks changes its answers. A version that described each check's conditions made the model stop citing the screenshot on #52, which the published answer needs, and one that listed the checks beside the other supports turned #112 from block to "needs info" in half the runs. The paragraph now names only the observation ids, and eight repeats each of #52, #112, #35 and #179 gave the same answer every time. Repeat those four before changing it.

## After the imitation basis

A fourth check in `triage/basis.py` carries a block on a malicious request when the look-alike check names the service a hostname imitates, the domain is at most 30 days old and the bot saw no ordinary page. #272 joined the cases with it: a hostname shaped like an AWS console address, 13 days old, behind a bot challenge, which the bot's first report answered with "needs info" and the maintainer blocked. `results/service-imitation.json` holds one review run. The table compares `main` before the change with the change, both on 28 cases and the same snapshots.

| | Before (1 run) | After (3 runs) |
|---|---|---|
| Model's own recommendation: exact, acceptable, wrong | 20, 6, 2 | 21, 6, 1 |
| Published recommendation: exact, acceptable, wrong | 18, 7, 3 | 19, 7, 2 in two runs, and 18, 7, 3 in one |
| Refusals and failed calls | 0 | 0 |

The one answer that changed is #272, from "needs info" to block at medium confidence in every run. The other 27 cases score as they did before, except that one run in three lost the block on #38: the model cited `cname.chain`, an observation that case does not have, so the published answer fell back to "needs info". That case flickers either way: eight repeats of #38 on `main` gave one "needs info" from the model itself, and eight repeats with the change gave block every time.

The prompt changed in three places. "three checks" became "four checks". The sentence about `basis.endpoint` now reads "`basis.endpoint` or `basis.imitation`". The list of what counts as positive evidence for a malicious block gained one sentence that names `basis.imitation`. Two smaller variants were measured first, eight repeats each:

- A separate sentence for `basis.imitation` beside the one for `basis.endpoint`, with no change to the evidence list. #272 came out as block in six runs of eight, and the model's own answer on #147 moved from "needs info" to decline in three runs of seven, where `main` said "needs info" eight times of eight.
- Only the id added to the `basis.endpoint` sentence. #147 held, and #272 came out as block in three runs of eight, because the paragraph on malicious requests still told the model that nothing short of a captured page or a scanner result is enough.

With the wording that shipped, eight repeats each of #272, #147, #52, #112, #35 and #179 gave the maintainer's answer every time (#147 accepts "needs info"). Repeat those six before changing either paragraph.

## After the plain wording

The report's wording changed, and some of that text is also what the model reads: the signals, the archive history sentence and the sentence about an example page that could not be read. The observation facts the model reads did not change, because the plain sentences are a separate public text. `results/plain-wording.json` holds one review run. `main` before the change and two runs with it gave the same answer on every one of the 28 cases: published 19 exact, 7 acceptable and 2 wrong, and the model's own 21, 6 and 1.

A snapshot is a pickle of the evidence, so it lacks any field added to the evidence classes after it was taken. The loader fills such a field from its default, which keeps old snapshots usable when a field is added.

## After the general triage

Issues that are not about one domain now get their own review prompt (`general_review.py`) and their own title prompt (`general_title.py`). The review, title, usefulness and audience prompts for domain issues did not change, so the `review` set was not run again. The classification prompt changed: it gained the type `general` and a sentence that keeps a blocked site or app in `whitelist`. `results/general-issues.json` holds one run.

| | `main` | With the change |
|---|---|---|
| Classification, 75 issues | 75 correct in 2 runs | 75 correct in the last 3 runs |
| Impact that matches the final label | 48 and 50 | 47, 46 and 53 |
| Titles, exact, 74 issues | 59, 59 and 58 | 59, 59 and 59 |
| General issues, 23 cases | not covered | 23 and 23 with the final wording |

#285 counts as `general` in the classification set, although the issue still has the label `bug`, and it is left out of the title set because nobody set its title by hand.

The general cases vary from run to run. Earlier wordings scored 20 to 23 of 23, and the failures were nearly all in what the report calls missing. On their first two runs the eight held-out cases scored 7 and 8. The failure was a mistake in the README filed as a bug and sorted as `general`, and the definition of a bug now names the README.

An example with an impact in the classification prompt moves the impact of domain issues. With "Impact high" on the example for a source that moved, the matches fell from 48 to between 40 and 44. The example has no impact for that reason.

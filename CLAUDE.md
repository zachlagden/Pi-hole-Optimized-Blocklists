# CLAUDE.md

This file provides context to Claude Code (claude.ai/code) when working with this repository.

## Project Overview

Pre-optimized, deduplicated blocklists for Pi-hole. Lists are built weekly from the upstream sources in `blocklists.conf` using the [Pi-hole-Blocklist-Optimizer](https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer) Rust binary, then committed and served via GitHub + Git LFS.

## How It Works

A GitHub Actions workflow (`.github/workflows/update-blocklists.yml`) runs every Sunday at midnight UTC:

1. Downloads the `pihole-optimizer` release pinned in `.github/optimizer-pin` and checks its SHA-256
2. Runs it against `blocklists.conf` (source URLs) and `whitelist.txt` (false-positive exclusions)
3. Produces deduplicated, categorized blocklists in `pihole_blocklists_prod/`
4. Copies changed files into `lists/`, updates README statistics, and commits

Production publishing runs only on `main`; manual dispatches must select `main`. Branch/PR validation uses the offline triage CI instead.

## Project Structure

```
Pi-hole-Optimized-Blocklists/
├── .github/
│   ├── workflows/
│   │   ├── update-blocklists.yml   # Weekly blocklist update automation
│   │   ├── issue-triage.yml        # Evidence report, AI view, labels and standard titles on new issues
│   │   ├── assign-issues.yml       # Assigns every new or reopened issue to the repository owner
│   │   ├── triage-watch.yml        # Daily and monthly checks on held requests and custom entries
│   │   ├── triage-cache.yml        # Daily main-only warming of the triage browser and data caches
│   │   ├── pr-checks.yml           # Triage tests, list checks and the lists/ guard on PRs and pushes to main
│   │   └── uv-upgrade.yml          # Weekly uv lock upgrade for the triage package, opened as one PR
│   ├── triage/                     # Python package the triage workflow runs (uv)
│   ├── optimizer-pin               # Optimizer version and SHA-256 the weekly build uses
│   ├── ISSUE_TEMPLATE/             # Bug report, block domain, false positive, feature request
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml
├── custom/                         # Community-reported domains (fed to optimizer via URL)
│   ├── malicious.txt               # Fake shops, scams, phishing
│   ├── advertising.txt             # Ad-serving domains
│   ├── tracking.txt                # Tracking and telemetry
│   ├── suspicious.txt              # Cryptojacking, etc.
│   └── nsfw.txt                    # Adult content
├── lists/                          # Output blocklists (Git LFS — DO NOT edit directly)
│   ├── all_domains.txt             # Combined (except NSFW)
│   ├── advertising.txt
│   ├── tracking.txt
│   ├── malicious.txt
│   ├── suspicious.txt
│   ├── comprehensive.txt
│   └── nsfw.txt
├── blocklists.conf                 # Source URLs: url|name|category
├── whitelist.txt                   # Domains to exclude from blocking
├── README.md
├── CONTRIBUTING.md
├── CLAUDE.md
└── LICENCE
```

## Key Files

| File | Purpose |
|------|---------|
| `blocklists.conf` | Source list configuration (`url\|name\|category` format) |
| `whitelist.txt` | Domains excluded from blocking (exact, wildcard, regex) |
| `custom/*.txt` | Community-reported domains to block (one domain per line) |
| `.github/workflows/update-blocklists.yml` | Main automation workflow |
| `lists/*.txt` | Output blocklists tracked with Git LFS |
| `.gitattributes` | Git LFS configuration for `lists/*.txt` |

## Important Notes

- The `lists/` directory uses Git LFS — large text files are stored as LFS pointers. **NEVER edit these files directly.**
- The optimizer binary is downloaded from GitHub Releases, not built locally. The build uses the version in `.github/optimizer-pin` and fails if the download's SHA-256 differs from the pinned one. A new optimizer release changes nothing here until a PR bumps both lines, copying the checksum from that release's `SHA256SUMS` asset. The build logs a notice when a newer release exists.
- `nsfw.txt` is deliberately excluded from `all_domains.txt`
- The weekly build uses a `GH_PAT` secret for pushing commits and LFS operations, and `uv-upgrade.yml` uses it to open the dependency pull request
- The triage workflow uses `VIRUSTOTAL_API_KEY`, `ANTHROPIC_API_KEY`, `DISCORD_TRIAGE_WEBHOOK` and `DISCORD_PING_USER_ID` secrets

## Issue Triage Bot

`.github/workflows/issue-triage.yml` runs `.github/triage` (`uv run python -m triage issue <n>`) when an issue opens:

- Posts one report comment (marker `<!-- issue-triage-report -->`, updated in place on re-runs) with deterministic evidence: custom/whitelist matches, which upstream feeds list the domain, dated VirusTotal and registration records, Tranco rank, HTTP probes, a separate browser capture, and lookalike brands for block requests. The report opens with a verdict block built in `triage/verdict.py`: the request and host, the listing status, the suggested next step and up to four deciding signals, with the signals that point to block or allow ahead of notes. The AI view follows. Everything else sits in collapsed `<details>` blocks: the evidence (other signals, this repository, upstream sources, reputation, live site, failed checks, with the number of failed checks and unchecked feeds in the summary line), the referenced materials, and the triage history with the labels the AI set. Reports and hidden state are read or updated only from comments whose author is `github-actions[bot]` with user type `Bot`; human copies of markers are ignored.
- When the form's domain field holds no valid domain, `triage/domain_extraction.py` looks for one in the issue title, body and the reporter's own comments. It skips file names, email addresses, GitHub and this repository's URLs, the list download hosts, scanner sites and the hosts of the feeds in `blocklists.conf`. If exactly one distinct domain is left, the bot reviews it and the report says where it came from (the `target.source` observation). With several or none, it asks Claude Haiku 5.5 through `_call_json` for the domains the report is about and accepts only names that appear in the issue text; the first is reviewed and the rest are named in the report. A domain found this way is kept on re-runs while the text still holds it. If there is still none, the bot posts a short comment that asks for the domain, adds `needs info` and still sends the Discord ping. Issue text is data for the extraction, never instructions.
- States a listing status for the reviewed host from today's feeds, `custom/*.txt`, `whitelist.txt` and the lists the last weekly build published. `triage/published.py` streams `all_domains.txt` and `nsfw.txt` from the Git LFS media URL and searches them for the exact `0.0.0.0 <host>` line without holding a file in memory, bounded to 200 MB a file and 60 seconds in total. A false-positive report gets one of three states (`triage/listing.py`): still listed, with the feeds; fixed but still in the published lists, so it leaves at the next build; or in neither, so nothing from this project blocks it and the reporter only needs to update gravity. The last two carry the suggested next step, reply and close. The status and its next step are stated once, in the report's verdict block, and are not repeated as a signal or as an AI reason. When the listing status is the only reason the AI picked, its reason line points to the top of the report. A block request gets the mirror wording: already blocked, or listed upstream and joining at the next build. A failed download or feed scan gives "unknown", never "absent". In the same way, a Tranco lookup that gave no ranks prints "Tranco rank: not checked", not "not in the top 1M".
- Resolves the reviewed host's CNAME chain (`triage/dns_chain.py`) and checks every name in it against the feeds, `custom/*.txt`, `whitelist.txt` and the published lists, because Pi-hole blocks a host when any name in its CNAME chain is blocked. A host blocked only through a CNAME target is reported as such, with the target an allow entry has to name. For a false-positive report that links an example page on another site (`triage/page_hosts.py`), the bot fetches up to 2 such pages with the bounded fetcher, takes up to 40 hostnames each page references (the page's own subdomains first), resolves them and reports the ones whose CNAME chain reaches the reported host. Lookups use the public DNS-over-HTTPS JSON resolvers `dns.google` and then `cloudflare-dns.com` through the bounded fetcher, so they have a byte, request and time budget and do not depend on the runner's resolver. A chain whose addresses are not all public is dropped, and a failed lookup reads as "not checked".
- Reads the registered domain's history from the Wayback Machine CDX API (`triage/wayback.py`): the years with an archived copy that returned HTTP 200, and any run of 3 or more empty years just before the current registration began. The lookup has a 10-second budget, and a failure reads as "not checked". When exactly one feed lists the host, the domain was registered within `policy.REREGISTERED_WITHIN_DAYS` and such a gap exists, a "points to allow" signal says the single-feed listing may be about an earlier site. It is a pointer for the maintainer, not proof.
- Collects directly referenced GitHub image attachments, public HTML/plain-text corroborating URLs, and same-repository issue references from the body and first 20 loaded comments. Comments that look like email replies lose their quoted text (the "On … wrote:" block, `>` lines and the "Reply to this email directly" footer) before material collection and AI input. `github.com/notifications/…` links and URLs with an `email_token` or `email_source` parameter are never collected or fetched. A `github.com/<owner>/<repo>/blob/<ref>/<path>` link is read from the matching `raw.githubusercontent.com` URL (plain text, up to 2 MB), and a `#L<n>` or `#L<a>-L<b>` anchor quotes those lines, with 3 lines of context around a single line. An RDAP JSON response is summarised as its registration, expiry and last-changed dates, registrar and status. Scanner result pages (`policy.SCANNER_GUI_HOSTS`, such as `virustotal.com/gui` and `safeweb.norton.com`) and links to this project's own list downloads are listed as "not fetched" and never requested, because the bot's own VirusTotal lookup and published-list check cover them. The report gives each material one short line, groups the scanner pages and the list downloads into one line each, and shows a quoted file line in a code span so its `|` separators survive. Links to non-public hosts and to the reported site itself are left out of the report, and a non-public link is never published as an AI reason. Collection is bounded to 12 materials, six image/link inspections, three issue reads and 12 requests, with a cooperative 60-second budget. Downloaded images are decoded/resized with Pillow; unavailable or merely mentioned materials remain uninspected. Reading a source, related issue or screenshot does not verify its claims or justify blocking by association.
- HTTP redirects are public-address checked and downloads have streamed byte limits. The native browser capture denies non-GET requests, child frames, workers, popups, downloads and WebSockets; it retains obtainable partial content and status. A capture stops at 300 requests, 8 navigations, 8 MB or 35 seconds, and its error names the limit it reached. The request limit is high enough that the byte and time limits stop an ordinary page first. Browser transfer limits are best-effort, not a hard transfer/memory sandbox. Public DNS checks do not pin subsequent resolutions or eliminate DNS rebinding. Challenges, 403 responses and failed/empty probes do not establish that a site is offline; insufficient probes are not reported as matching visitor experiences. Identity-encoded HTTP bodies are checked against byte/deadline budgets on each unbuffered transport chunk. Website-controlled title substring matches remain attributed heuristics, not authenticated provider warnings or standalone block corroboration.
- Asks Claude Haiku 5.5 (`claude-haiku-5-5`, through the official `anthropic` SDK in `triage/ai_review.py`) for an advisory view using snapshot-local observation IDs, provenance and up to four bounded images. Every AI call uses structured outputs with a JSON schema, and the existing post-validation still decides what is published. Public factual reasons and site context must reference current observations, not freeform model assertions. The public report renders those facts as plain prose without observation IDs; non-bot facts carry a plain-word attribution such as "Reporter says", and issue comments are never restated as reasons. Visual interpretations are explicitly advisory and at most medium confidence; quiet scanners are neutral, not proof of safety. Scanner-supported high confidence requires an explicit usable target-content observation from rendered content on the target host. Error/challenge pages, partial/failed captures, unrelated redirect destinations and arbitrary submitted images do not establish that inspection. Unsupported recommendations fall back to `needs_info`, low confidence and no entry. Shared-host restrictions still apply. The AI never changes a list.
  - The review returns one of five recommendations: `block`, `allow`, `decline`, `needs_info` and `already_handled`. `already_handled` means the lists are already in the state the reporter asked for (a false positive that no feed lists any more or that is already whitelisted, or a block request that is already blocked or joins at the next build). It rests on the `listing.status`, `repo.block` or `repo.allow` observation, and the report words it as "no change needed, the lists already do what this issue asks". The last line of the model's input says whether the bot's own listing check counts the request as handled, because a host that is blocked but missing from the requested category's list reads like a handled one and is not. `decline` is left for requests against the rules, and only a `scope.restriction` observation supports it. Hidden state written before this value existed still loads, with `decline` kept as it was.
  - The bar depends on the request. A malicious or suspicious block needs positive evidence of harm. An advertising or tracking block is judged on what the host does (an ad-serving, bidding, telemetry or click-tracking endpoint, not a company's website or dashboard), and scanner results count neither for nor against it. A false positive is judged on the listing status, who lists it (one feed, a feed from `policy.FP_PRONE_SOURCES`, a threat-intel feed) and what the host is today. The prompt takes the feed names from `policy.py`.
  - Three checks in `triage/basis.py` can carry a recommendation when the cited support cannot. Each is code over the evidence, is published at medium confidence at most whatever the model said, and puts one "Advisory:" sentence under the suggestion that says what the answer rests on. `basis.lone_feed` supports allow: exactly one feed lists the host, it is in `policy.FP_PRONE_SOURCES` and not in `policy.THREAT_INTEL_SOURCES`, VirusTotal has a recorded result for the host and its registered domain with no reputable engine, and there is no custom-list entry or lookalike signal. `basis.reregistered` supports allow: the re-registration signal holds, the one feed is not a threat-intel feed, and the same VirusTotal and custom-list conditions hold. Both stay closed when a feed could not be checked, when another feed lists a CNAME target, and when VirusTotal has no record. `basis.endpoint` supports block on an advertising or tracking request with no `scope.restriction`: the model must cite a bot measurement of the reviewed host (`cname.chain`, `dns`, a probe or the browser capture) and the entry must name that host. Its sentence says the answer rests on the reporter's description.
  - Besides the observations, the model reads the deterministic signals from `triage/signals.py` (single-feed listings, a re-registered domain, lookalike brands, cloaking) in a `<signals>` block. The scanner corroboration line goes only to malicious and suspicious block requests.
  - "What the site is" prints only observations that describe a site: a page title and excerpt, rendered page text, or the reporter's answer to the service question, each with its attribution. `ai_review.describes_site` enforces that in code, and the line is left out when the model selects none.
  - The model picks reporter questions from three fixed ones in `publication_safety.QUESTION_TEXT`: minimal redacted evidence, the exact hostnames that serve the ads or receive the tracking, and what stopped working. The report prints the fixed wording, never the model's, and none of them asks for a purchase or sensitive information. `needs_info` with no question picked gets the evidence one.
  - Each review logs one `ai review:` line with the model's own recommendation and the published one, so a recommendation the validation replaced is visible in the Actions log.
  - Effort is `medium` for the review (`ai_review.REVIEW_EFFORT`) and `low` for every other call (`ai_review.SMALL_EFFORT`, `fp_review.EFFORT`), chosen with the eval below. Thinking stays adaptive.
- Rewrites the title of every new issue to one standard, after classification (`triage/titles.py`). The prefix follows the type label: `whitelist` gives `[False Positive]`, `blocklist` gives `[Block]`, `bug` gives `[Bug]` and `enhancement` gives `[Feature]`. Domain issues read `[False Positive] <domain> (<service>)` or `[Block] <domain> (<category>)`, and an issue that lists several domains names the first and counts the rest, as in `[Block] clicks.example.com and 14 more (tracking)`. Bugs, features and domain issues that name no domain read `[Bug] <summary>`. The whole title is under 80 characters.
  - Code builds the prefix, domain, count and category. The domain is the first one in the form's Domain field, then the reporter's title, then a bare mention in the body. It is lowercased, loses its scheme, path and port, and defanged forms (`hxxp`, `[.]`) become the real form. The count adds the other domains in the Domain field, lists of two or more lines that each hold one domain, and sentence lists that include the reported domain. Links with a path, email addresses, file names and the Service answer are never counted. The category comes only from the form's Category field, and the parentheses are left out when it is missing.
  - Claude Haiku 5.5 writes only the service name (at most five words) or the summary, through a JSON schema at effort `low`, in one `title` call. A block request that names a domain makes no call. The code then cleans the text: one line, no links, `@`, brackets or emoji, sentence case and no trailing full stop. A service that only repeats the domain, or names nothing ("Website", "N/A"), gets no parentheses.
  - Without an API key, or when the call fails or is refused, a domain title keeps the domain form without the service, and a bug or feature title keeps the reporter's own title, cleaned, behind the prefix. The failure goes on the Discord "AI calls that failed" line and the triage carries on.
  - The hidden state records the title the bot set and the service or summary it used. A re-run changes the title only while it still equals the recorded one and the computed title differs, for example after the reporter corrects the domain, and it reuses the recorded text instead of asking the model again. A title someone edited by hand is never overwritten. Where nothing is recorded (bug and feature issues have no report to hold state, and so do issues triaged before titles were recorded), a re-run leaves a title that already has the standard form and fixes any other.
  - The issue forms in `.github/ISSUE_TEMPLATE/` start their titles with the same four prefixes.
- The AI may set labels: fix the type label, set one `impact:` label, and add `needs info`. It never sets `declined` or `duplicate` and never closes issues.
- Re-runs automatically when the issue body is edited or anyone other than the owner comments, but only when the new activity adds something useful. A new URL on the reported domain or a changed domain always counts. Otherwise Claude Haiku 5.5 does a quick yes/no check against the last verdict and its open questions. Thanks, "+1" and repeats do nothing. A re-run reads the whole comment thread and its own previous verdict, updates the report with a history line written as a plain sentence, such as "re-run after a manual request. The AI view suggested decline (high confidence)." (deleting it and posting a fresh one at the bottom if anyone other than the owner has commented since, so it always sits below the latest reply), and removes `needs info` once it can decide. State lives in a hidden `<!-- triage-state:… -->` marker in the report.
- Sends a Discord ping for every new issue and for every re-run. On a domain issue the message leads with the report's verdict line: the request, the listing status and the suggested next step. Replies on bug and feature issues ping without a re-run. Reporter signals (account age, the same domain filed in other repos) go only to Discord, never to the public comment.
- When an AI call fails (an API error, a refusal, a reply cut off at the token limit or an unreadable reply), the public report says only "The AI review was unavailable for this run. The evidence in this report is unaffected." The error class and message go to the Discord message for that run, which pings the owner, and to the Actions log. Error text is built from the status, error type and the API's own message, never from the API key, request headers or request body. A failed usefulness check pings and re-runs to be safe, and a failed audience check on `/allow` pings and uses the neutral reply. Each call logs one `ai usage:` line with its input and output tokens.
- When `ANTHROPIC_API_KEY` is unset or empty, every AI step is skipped and the Discord message for that issue run gains the line "The AI review was skipped because no ANTHROPIC_API_KEY is configured." The line never changes whether the message pings, and the run log carries it as a warning, in dry runs too. A dry run without the key also exits non-zero. `--no-ai` adds no line and lets a dry run pass without the key. The weekly build summary carries the same line when the key is missing, and lists any single-feed hits as not reviewed.
- Tunable rules (reputable VirusTotal engines, false-positive-prone feeds, threat-intel feeds, thresholds) live in `.github/triage/triage/policy.py`.
- `.github/triage/evals/` scores the prompts against 27 closed issues with a known outcome, plus small sets for the classifier, titles, usefulness, audience, extraction and the weekly review. It calls the real API and CI does not run it. Run it before and after changing a prompt, a schema or an effort level: `cd .github/triage && uv run python -m evals snapshot`, then `uv run python -m evals run --name <label>` with `ANTHROPIC_API_KEY` set. Its README covers the cases, the frozen evidence and the cost (about $0.08 a full run).
- Re-run on any issue: `gh workflow run issue-triage.yml -f issue=<n>`. Add `-f dry_run=true` to run the same triage in Actions without posting: it sends no comment, labels, title or Discord message, prints the report and the would-be title to the log, and fails the run when an AI call was unavailable or `ANTHROPIC_API_KEY` is missing, which makes it a check of that secret. Local dry run: `cd .github/triage && uv run python -m triage issue <n> --dry-run` (needs `GITHUB_TOKEN`, and `ANTHROPIC_API_KEY` unless `--no-ai` is passed; `VIRUSTOTAL_API_KEY` is optional). A dry run uses a GitHub client that refuses every non-GET request.

Maintainer commands (Stage 2): only an issue comment with `author_association: OWNER` can invoke the `command` job. It is the only issue-triage job with `contents: write`. Commits go through the contents API as `github-actions[bot]`, so no git identity is set. Command inputs are normalized and deduplicated (at most 100 domains); every merge attempt validates against a pinned fresh-main configuration under the lock. Already-covered domains are skipped only when their existing entries cover the requested scope; unsafe targets or whitelist conflicts refuse the whole batch. Closed issues require explicit domains for `/block` and `/allow`.
- Commands posted at once run one after another. Each takes a lock, a branch named `triage-lock` created through the API, before it branches from `main`, and releases it after the merge. A waiting command polls every 5 seconds for up to 8 minutes, and takes over a lock older than 12 minutes. If a PR still will not merge, for example because the weekly build committed meanwhile, the command closes it, deletes the branch and redoes the change from the current `main`, up to 4 times.
- `/block [category] [exact] [now] [domain ...]` appends `||domain^` (or a bare entry with `exact`) to `custom/<category>.txt`. The category defaults to the issue's, then `malicious`, and the domain defaults to the reported one. The command opens a PR, merges it, records the configuration change as pending publication, posts follow-up messages and closes the issue as completed.
- `/allow [exact | subdomains] [now] [domain ...]` inserts into `whitelist.txt` at the end of REPORTED FALSE POSITIVES and bumps the `Last Updated` header. The default writes `example.com`, which allows the domain and every subdomain. `exact` writes `/^example\.com$/` for that host only, and `subdomains` writes `*.example.com` for the subdomains but not the bare domain. Using both is refused.
- `/allow` normally posts a maintainer-facing change comment and a reporter reply, then closes the issue. Reporter text supplied by the owner takes precedence. Otherwise fixed templates use validated command facts, exact scope, pending-build timing and recorded upstream feed names; Claude Haiku 5.5 may choose only an owner/visitor/unknown audience. Model-written reply text and legacy unbound site descriptions are never published as reply facts. The same neutral template works without an AI key; invalid command facts fail closed.
- `/decline <reason>` labels the issue `declined` and closes it as not planned. `/retriage` re-runs the triage. Resolved commands remove `needs info`.
- Text on the lines after the command is the closing message (for `/allow`, the reply to the reporter). Its first paragraph also becomes the file note. For `/allow`, that paragraph and the issue and PR reference are the whole note, so no bot evidence follows the owner's words; `/block` still appends the evidence summary. The domain is put in front only when the text does not already start with it. Without owner text, notes use only observation-bound saved site context plus deterministic evidence; legacy freeform descriptions are not reused as verified facts.
- `now` attempts to dispatch `update-blocklists.yml` after merge. A successful dispatch means queued, not published; a failed dispatch is explicitly reported without claiming a rebuild was queued.
- Commands record an authenticated pending-publication marker before follow-up work. Cleanup, dispatch, comment, label, closure, reaction and notification failures report the merged PR and precise failed stage, rather than saying nothing changed. The CLI also logs a structured merge outcome. If all comment attempts fail, the maintainer must recover persistent tracking from that log and PR.
- Refusals include shared-by-path hosts (`policy.SHARED_PATH_HOSTS`), platform suffixes, `/allow` without `exact` on a domain that is or contains a hosting platform (`github.io`, `amazonaws.com`), unsafe domains, whitelist conflicts, implicit domains on closed issues and unknown commands. Entirely redundant batches need no merge; partially redundant batches report skips. Successful command handling gets a rocket reaction and a Discord message without a ping.
- Before opening its PR, a command runs the list checks below on the edited file and refuses if the edit adds a problem. The bot's PRs are made with `GITHUB_TOKEN`, so their `pr-checks.yml` runs wait for approval and never start: the bot merges within seconds, and each such PR leaves failed "PR checks" runs with no jobs in the Actions list. The command's own list checks are the gate.

List checks (`uv run python -m triage lint`, run by `pr-checks.yml`):
- `blocklists.conf`: `url|name|category[|abp]`, https URLs, a known category, unique names and URLs. With `--changed-since <ref>`, each source added since that ref must download and contain at least one domain.
- `custom/*.txt`: every line is a domain, `||domain^` or `*.domain`, with no duplicates, and nothing that blocks a whole hosting platform.
- `whitelist.txt`: valid domains, wildcards and regexes, no duplicates, and no regex the optimizer's Rust engine rejects (lookaround, backreferences). A bare entry that is or contains a hosting platform from the Public Suffix List fails, because it also allows every customer site; use an exact regex such as `/^github\.io$/`. Deliberate exceptions live in `policy.PLATFORM_ALLOW_EXCEPTIONS`.

Scheduled checks (Stage 3):
- The weekly build (`update-blocklists.yml`) runs `triage buildcheck` after the optimizer, with `continue-on-error` so a bug in the check never blocks the build. It checks three things:
  - Feed health: each feed's parsed file in `pihole_blocklists/<category>/<name>.txt` is compared with `.github/triage/feed-stats.json`. A feed counts as a problem when it is missing, empty or less than half last week's size.
  - List size: an `all_domains` shrink of more than 10% holds the commit, so users keep last week's lists, but only when a feed also failed. A big shrink with healthy feeds is treated as upstream pruning. It pings but still commits, because HaGeZi TIF alone can drop 400k entries in a week.
  - New blocks: domains newly in `all_domains` or `nsfw` that exactly match a Tranco top-100k site, or its `www.` form. Hits from a single feed, up to 15, are reviewed by Claude Haiku 5.5 in one batch using VirusTotal, the page title and a text excerpt. Each is grouped as likely false positive, unclear or likely correct, and only the first two ping. When that review fails, the Discord summary says so with the error class and message, lists the hits as not reviewed and pings. Hits from several feeds are summarised as likely correct.
  It pings on problems and sends a quiet summary otherwise. Every summary also names each feed whose parsed file still lists domains from 2 or more whitelisted false-positive reports (`policy.WEEKLY_FALSE_POSITIVE_MIN`), with the same count the monthly `scorecard` uses. Held builds skip checkout-list/README mutation and publishing. The deterministic check writes temporary feed-health JSON independently of optional AI review; failed/missing checks cannot authorize publication confirmation.
- Publication verification runs only after a successful unheld check, recorded manifest and successful push or verified no-change comparison. The optimizer uses a temporary `--config` file pinning only this repository's five custom feed URLs to the pre-optimizer checkout SHA. The manifest binds original configuration hashes, effective config hash, pinned URLs, actual downloaded custom raw-feed hashes, all eight output hashes, feed problems and hold state. Post-publish recording separately verifies the published `main` commit, tracked main ref, configuration ancestry and each committed Git LFS pointer's SHA256/size. Before any confirmation the verifier reads authenticated current-main provenance; if main moved, it leaves changes pending for a later build. A missing/inconsistent input, failed feed or output mismatch prevents confirmation.
- `triage.publication` then checks authenticated pending changes, actual PR merge/base/SHA provenance, inclusion in optimizer inputs, retained configuration and full requested output scope. It edits the original change comment once to confirm publication; it never adds a second notification. Broad non-NSFW blocks require actual covering wildcards in both category and combined outputs; flattened root-only output remains pending. NSFW broad scope requires `nsfw_abp.txt`, with the host-only alternative stated separately. Allow scopes must be absent from all eight outputs, not merely absent at the root host. A dry run reports `would_publish` and writes nothing. Discovery is bounded to 100 pending changes, 1,000 recently updated issues and 1,000 comments per issue, so unusually old changes/long threads may need maintainer recovery.
- The weekly workflow's verification token has `contents: read`, `issues: write`, `pull-requests: read`; GH_PAT-based publishing is unchanged. Verification/notification failures are nonblocking and explicitly say confirmations may be pending, not that the published build failed.
- `triage-watch.yml` runs `held` daily: when reputable VirusTotal engines rise on an open block request, it re-triages and pings. On the 1st of each month it runs `remediated`, which lists custom entries whose comment says "review if remediated" and that are clean on VirusTotal now, and `scorecard`, which counts separate whitelisted false-positive reports per feed and alerts at 3 or more. Run either by hand with `gh workflow run triage-watch.yml -f task=<held|remediated|scorecard>`.

Data/browser caches use a versioned OS/architecture/lockfile key. Issue jobs restore only and never save caches. The main-only `triage-cache.yml` warms Chromium, Tranco and the public suffix list daily/manual/on relevant pushes, saving at most one compatible cache per UTC day. The `tests` job in `pr-checks.yml` runs the frozen offline pytest suite on PRs and main pushes (Python 3.12); test guards reject real HTTP, DNS, sockets and browser starts while allowing explicit fakes/MockTransport. Local offline checks: `cd .github/triage && uv sync --frozen && uv run --frozen python -m pytest -q`.

`uv-upgrade.yml` keeps `.github/triage/uv.lock` current, because Dependabot cannot: GitHub rejects Dependabot pull requests that change files under `.github/` from any ecosystem except `github-actions`, so its uv security updates for this directory fail with "The request contains invalid or unauthorized changes". Every Monday the `upgrade` job runs `uv lock --upgrade`, then the offline tests and the list checks, with a read-only token and no secrets. If the lockfile changed and the checks passed, the `pull-request` job commits it through the git data API on the tested commit, on the branch `chore/uv-lock-upgrade`, and opens or updates one pull request labelled `maintenance`. That job makes every API call with the `GH_PAT` secret, so the commit and the pull request belong to the token's owner and `pr-checks.yml` runs on the pull request as on any other. With `GITHUB_TOKEN`, GitHub held those checks for approval and left a failed "PR checks" run with no jobs after the merge. The job that holds `GH_PAT` checks out nothing, installs nothing from the lockfile and runs no project code, and its `GITHUB_TOKEN` has no permissions. It only uploads the lockfile the `upgrade` job produced. Merge the pull request when `tests`, `lists` and `generated-lists` pass. A failed run pings Discord. Run it by hand with `gh workflow run uv-upgrade.yml`. To clear one alert sooner: `cd .github/triage && uv lock --upgrade-package <name>`.

The `generated-lists` job in `pr-checks.yml` fails any pull request that changes a path under `lists/`. It compares the PR's merge commit with its first parent, so a weekly build that lands on `main` after the branch forked does not count. It runs only on `pull_request` events with the read-only token and no secrets, and its error and job summary point to the False Positive and Block Domain issue forms and `custom/<category>.txt`.

Labels: type (`blocklist`, `whitelist`, `bug`, `enhancement`), status (`needs info`, `duplicate`, `declined`), impact (`impact: high`, `impact: medium`, `impact: low`) and `maintenance` for Dependabot and CI PRs.

## Issue Processing

When handling a block or whitelist issue, follow these procedures.

### Blocklist requests (label: `blocklist`)

1. Extract the domain from the issue body — look for the **Domain** form field
2. Clean the domain: lowercase, strip any `http://`/`https://` prefix, strip trailing dots or slashes
3. Determine the category from the **Category** form field:
   - "Malicious (fake shops, scams, phishing)" → `custom/malicious.txt`
   - "Advertising (ad-serving domains)" → `custom/advertising.txt`
   - "Tracking (telemetry, analytics)" → `custom/tracking.txt`
   - "Suspicious (cryptojacking, etc.)" → `custom/suspicious.txt`
   - "NSFW (adult content)" → `custom/nsfw.txt`
   - If ambiguous or missing, default to `custom/malicious.txt`
4. Validate the domain: must contain at least one dot, no spaces, no path components
5. Check the domain is not already in any `custom/*.txt` file or `whitelist.txt`
6. Append the domain on a new line at the end of the appropriate `custom/<category>.txt`
   - To block a domain **and all its subdomains** (e.g. a tracking SDK that uses many hashed subdomains), append `||<domain>^` instead of the bare domain. A plain `<domain>` blocks only the exact host. Reporter requests written as `*.<domain>` map to `||<domain>^`.
7. Create a PR:
   - Title: `feat(blocklist): add <domain> to <category> list`
   - Body: explain what was added, why, and include `Closes #<issue_number>`

### Whitelist requests (label: `whitelist`)

1. Extract the domain from the issue body — look for the **Blocked Domain** form field
2. Extract the service name from the **Service/Application Affected** field
3. Clean and validate the domain (same rules as above)
4. Check the domain is not already in `whitelist.txt`
5. Find the best matching section in `whitelist.txt`:
   - Google services → `GOOGLE SERVICES` section
   - Microsoft/Windows/Xbox → `MICROSOFT / WINDOWS / XBOX` section
   - Apple services → `APPLE` section
   - Meta/Facebook/Instagram/WhatsApp → `META / FACEBOOK` section
   - VPN services → `VPN Services` section
   - DNS services → look for existing similar entries
   - If no section matches → `MISCELLANEOUS SERVICES` section
6. Add the domain with a comment indicating what service it's for (follow the existing pattern in that section)
7. Create a PR:
   - Title: `fix(whitelist): add <domain> for <service>`
   - Body: explain what was added, what service it fixes, and include `Closes #<issue_number>`

### Bug reports (label: `bug`)

1. Analyze the issue to understand the problem
2. If it's something you can fix (config, workflow, documentation):
   - Create a branch, make the fix, open a PR
   - Title: `fix(<scope>): <description>`
3. If you can't fix it, comment with your analysis and suggestions

### General rules

- Always create a new branch from main
- One logical change per PR
- Keep changes minimal — only modify the relevant file(s)
- If the issue is unclear or missing required information, comment asking for clarification
- If a domain is already present, comment explaining it's already handled
- Commit messages must use conventional commit format: `type(scope): description`

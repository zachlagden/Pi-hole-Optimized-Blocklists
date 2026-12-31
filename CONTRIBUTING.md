# Contributing

Contributions are welcome. This document covers the basics.

## Reporting Domains

The most common contributions are domain reports. Use the issue templates provided and the maintainer will review your report and open a PR.

### Block a domain

Use the **Block Domain** template. Provide:
- The domain to block
- The category (malicious, advertising, tracking, suspicious or NSFW)
- Evidence or reasoning

The maintainer will verify the domain and add it to the appropriate `custom/<category>.txt` file via a PR.

### Report a false positive

Use the **False Positive Report** template. Provide:
- The domain being incorrectly blocked
- The service or application affected
- Which blocklist you're using

The maintainer will verify the report and add the domain to `whitelist.txt` in the correct section via a PR.

### Report a bug

Use the **Bug Report** template. Say what went wrong and which list, page or address it happened with, and paste any error message. Only the description is required. Steps to reproduce help when the problem depends on what you did. The maintainer will investigate and either fix the problem or follow up with questions.

### Ask a question or share news

Use the **General** template for a question, for news about one of the blocklists this project loads, such as a new address or a source that has stopped, and for anything the other templates do not fit. Say it in your own words, however short. If you add a link, also say what it shows, because some sites do not let the bot read them.

## What happens after you open an issue

A bot posts an evidence report on block and false-positive issues: repository/upstream coverage, dated scanner/registration results, HTTP probes and a separate browser capture where available. It can inspect directly referenced GitHub image attachments, public HTML/plain-text sources and same-repository issues within bounded limits. Mentioned, inspected and unavailable materials are distinguished; fetched source claims and related issues are not proof of wrongdoing. A 403, challenge or failed probe does not mean a site is offline.

On a bug, feature or general issue the bot posts a report about the subject instead. It matches the names and links in the issue against the project's sources. For a source it says which feeds and lists are affected, whether each feed downloads, how old it is, and how it compares with the same files at an address you give. For a problem with the lists it gives the result of the last build and says whether the list downloads. For a question it links to the part of the docs that covers it, if there is one. It names any link it could not read. It suggests a next step to the maintainer, and the maintainer writes every reply to you.

If you picked the wrong form, the bot changes the label, and a domain request filed as something else gets the domain report. A report is updated in place when you edit the issue or add something new.

The AI view is advisory. Public factual reasons refer to identified observations; bounded screenshots can support explicitly advisory visual interpretations, not prove authenticity. Website-controlled title matches are attributed heuristics, not verified provider warnings or sufficient evidence for a block. Error/challenge pages and unrelated submitted images do not count as successful target-site inspection for scanner confidence. Unsupported recommendations ask for more information rather than suggesting a block. The bot may set type, impact and `needs info` labels, but never changes a list, declines or closes an issue by itself. It also rewrites the issue title to the project's standard form, such as `[False Positive] example.com (Example App)`, `[Block] example.com (malicious)`, `[Bug] all_domains.txt download fails` or `[General] Example Lists moved to a new address`, so the title you type only needs to say what the issue is about. If the maintainer later edits a title by hand, the bot leaves it alone. Only the repository owner's commands can merge domain changes.

Please share only minimal, redacted evidence you have already observed. Remove personal/confidential information from screenshots and descriptions. Do not make a purchase, enter sensitive information or share private credentials/payment details to gather evidence. Directly referenced material may appear in public reports and be sent to the advisory review service, so do not submit confidential content.

## How It Works

- `custom/<category>.txt` files hold community-reported domains to block (one domain per line)
- Custom lists support wildcard blocking: a line `||example.com^` (or the shorthand `*.example.com`) blocks `example.com` **and all its subdomains**, while a plain `example.com` blocks only that exact host.
- The build keeps wildcard rules as wildcards for `custom/*.txt` and for the feeds flagged `abp` in `blocklists.conf`, which are HaGeZi Pro and OISD Big. It reads a wildcard rule in any other feed as the exact domain.
- `whitelist.txt` holds domains that should not be blocked (organised by service/section)
- `blocklists.conf` holds URLs to upstream blocklist sources (`url|name|category`, with an optional fourth field `abp` to keep a source's `||domain^` rules)
- The optimizer binary runs weekly, downloads all sources (including the custom lists via raw GitHub URL), and produces the deduplicated output in `lists/`
- `lists/*.txt` are generated files tracked with Git LFS — **do not edit these directly**
- A published list holds `0.0.0.0 host` lines and Adblock-style wildcard entries (`||example.com^`). Almost every entry in `comprehensive.txt` is a wildcard, and so is about a quarter of `all_domains.txt`. Pi-hole needs Core 5.16 and FTL 5.22 (March 2023) or later to read them, and the lists are not plain hosts files.
- A list leaves out an entry that one of its own wildcards covers. A wildcard that would cover a host `whitelist.txt` allows is published as an exact entry for its own domain, so the hostnames under it are blocked only where a feed lists them.
- A pull request that changes any file under `lists/` fails its checks. The weekly build overwrites those files, and a hand-edited Git LFS pointer breaks the download. To unblock a domain, open a **False Positive Report**. To block one, open a **Block Domain** issue or edit `custom/<category>.txt`.

Merging a PR changes the configuration, not the published lists immediately. Publication waits for a successful optimizer rebuild that consumes the merged configuration (normally Sunday midnight UTC, or a maintainer-triggered run selecting `main`). A queued rebuild is not a publication confirmation, and a held build keeps the previous lists. The production publishing job is main-only; branch/PR checks use the offline CI.

Owner-command changes are tracked as pending publication. After a healthy unheld build publishes or verifies unchanged outputs, the bot checks commit/input provenance and actual output coverage, then updates the original change comment once. Missing/failed feeds, mismatched outputs or incomplete requested scope leave the change pending. Broad rules flattened to a root host cannot be confirmed as covering all subdomains. A wildcard block in the NSFW category is confirmed only when both NSFW lists carry the wildcard. Your Pi-hole must still refresh its lists after publication.

The owner can use `/block [category] [exact] [now] [domain ...]` and `/allow [exact | subdomains] [now] [domain ...]`. Block scope defaults to the host and descendants; `exact` blocks only the host. Allow scope defaults to the domain and descendants; `exact` allows only the host, while `subdomains` excludes the bare domain. Explicit domains can be supplied on closed issues. Commands normalize/deduplicate batches, skip entries already covered in the requested scope and refuse unsafe targets or whitelist conflicts without partially applying a conflicting batch. A `now` request only attempts to queue an immediate rebuild. Reporter replies use the owner's supplied wording or a scope-correct fixed template with pending-publication timing, never arbitrary model-written text.

## Manual Contributions

If you want to contribute directly rather than through an issue:

1. Fork the repository
2. Create a branch: `git checkout -b feature/your-change`
3. Make your changes:
   - To block a domain: add it to the appropriate `custom/<category>.txt` file
   - To whitelist a domain: add it to `whitelist.txt` in the matching section
   - To add a new upstream source: add the URL to `blocklists.conf` in `url|name|category` format. Add `|abp` only to a curated feed whose `||domain^` rules should block every subdomain, and say in the pull request how the lists change
4. Commit using [Conventional Commits](https://www.conventionalcommits.org/):
   ```
   feat(blocklist): add example.com to malicious list
   fix(whitelist): add vpn.example.com for ExampleVPN
   ```
5. Push to your fork and open a Pull Request

### Branch naming

| Prefix | Use |
| --- | --- |
| `feature/<description>` | New features or domain additions |
| `fix/<description>` | Bug fixes or whitelist additions |
| `hotfix/<description>` | Urgent production fixes |
| `chore/<description>` | Maintenance tasks |

### Pull request guidelines

- Keep PRs focused on a single change
- Write a clear title following conventional commit format
- Fill in the PR template
- Reference the related issue where applicable (`Closes #123`)
- Automated checks run on every PR. They reject malformed or duplicate entries, whitelist entries that would allow every site on a shared hosting platform such as `github.io`, whitelist patterns that do not end with a fixed domain, new sources that fail to download, and any change under `lists/`
- The maintainer reviews every PR before merging

## Offline triage tests

Changes to triage automation are checked on PRs and main pushes with Python 3.12 and frozen dependencies. To run the same suite locally:

```sh
cd .github/triage
uv sync --frozen
uv run --frozen python -m pytest -q
```

Tests use bundled public-suffix data and explicit fakes. Real HTTP, DNS, socket and browser calls fail rather than silently becoming empty evidence. Normal issue jobs restore data/browser caches only; a separate main-only workflow warms and saves compatible daily caches.

## Licence

By contributing, you agree that your contributions will be licensed under the same licence as the project.

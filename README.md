<!-- graphic:banner:start -->
<p align="center">
  <picture>
    <source media="(max-width: 767px)" srcset=".github/readme/banner-narrow.2db0bbc0.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.37124861.svg">
    <img src=".github/readme/banner-light.4bd0747f.svg" alt="Pi-hole Optimized Blocklists. Deduplicated blocklists for Pi-hole, rebuilt every week.">
  </picture>
</p>
<!-- graphic:banner:end -->

Ready-made blocklists for [Pi-hole](https://pi-hole.net/). Once a week, a build downloads the public feeds listed under [Sources](#sources), merges them, removes duplicate domains and the hosts in [`whitelist.txt`](whitelist.txt), and publishes the result in this repository. You add one URL to Pi-hole, and Pi-hole fetches each new build when it updates gravity.

If a site you use is blocked, [report a false positive](#report-a-false-positive-or-request-a-block).

## Choose a list

Most setups need one list. `all_domains.txt` blocks the most, so it is also the most likely to block a site you use. `comprehensive.txt` is smaller and merges two general-purpose lists, HaGeZi Pro and OISD Big.

The lists are written for Pi-hole and need [Pi-hole Core 5.16 and FTL 5.22 or later](#what-the-lists-contain). They are not plain hosts files.

<!-- graphic:lists:start -->
<p align="center">
  <picture>
    <source media="(max-width: 767px)" srcset=".github/readme/lists-narrow.c8d5f827.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/lists-dark.e1478c12.svg">
    <img src=".github/readme/lists-light.7c381e41.svg" alt="How the lists relate. all_domains.txt: These five lists, with each domain listed once. It holds advertising.txt (advertising networks and ad servers), tracking.txt (analytics, telemetry and device trackers), malicious.txt (malware, phishing and scam hosts), suspicious.txt (cryptojacking and other suspect hosts), comprehensive.txt (general-purpose lists that span all four categories). Adult content: Opt-in and never part of all_domains.txt. Add one of the two, not both. The two are nsfw.txt (blocks each listed host) or nsfw_abp.txt (blocks each listed domain and all of its subdomains).">
  </picture>
</p>
<!-- graphic:lists:end -->

Each name in the table links to the URL that Pi-hole needs.

| List | What it blocks | Entries |
|------|----------------|--------:|
| **[all_domains.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/all_domains.txt)** | Every list below except the two NSFW lists | 1,489,929 |
| **[comprehensive.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/comprehensive.txt)** | HaGeZi Pro and OISD Big, merged | 360,350 |
| **[advertising.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/advertising.txt)** | Ad networks and ad servers | 289,290 |
| **[tracking.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/tracking.txt)** | Analytics, telemetry and device trackers | 24,072 |
| **[malicious.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/malicious.txt)** | Malware, phishing and scam hosts | 1,109,106 |
| **[suspicious.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/suspicious.txt)** | Cryptojacking and other suspect hosts | 62,863 |
| **[nsfw.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/nsfw.txt)** | Adult sites, one entry per host | 568,559 |
| **[nsfw_abp.txt](https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/nsfw_abp.txt)** | Adult sites as wildcard rules that also block subdomains | 536,627 |

**Last updated**: December 31, 2026

- `all_domains.txt` already contains the four category lists and `comprehensive.txt`. Add the category lists on their own only when you want some categories and not others.
- The lists overlap, so their counts add up to more than `all_domains.txt`, which lists each domain once.
- A count is a number of entries, not of blocked hostnames. A wildcard entry blocks a domain and all of its subdomains, and a list leaves out every entry that one of its own wildcards already covers.
- `nsfw.txt` and `nsfw_abp.txt` block adult sites and are never part of `all_domains.txt`. Add one of them, not both. `nsfw_abp.txt` also blocks every subdomain of the domains it lists, and it is shorter because one wildcard rule covers a domain and all of its subdomains.

To build a list from sources you pick yourself, use [Zach's Lists](https://lists.zachlagden.uk).

## Add a list to Pi-hole

1. Copy the URL of the list you chose from the table above. For `all_domains.txt` it is:

   ```
   https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/all_domains.txt
   ```

2. In the Pi-hole admin interface, open **Lists** (Pi-hole v6) or **Group Management**, then **Adlists** (Pi-hole v5), and add the URL.
3. Run `pihole -g`, or open **Tools**, then **Update Gravity**, to load the list.

Pi-hole updates gravity by itself once a week, so it picks up each new build without further steps.

### What the lists contain

A list holds two kinds of line. `0.0.0.0 example.com` blocks that one hostname. An Adblock-style wildcard entry, `||example.com^`, blocks the domain and all of its subdomains.

Almost every entry in `comprehensive.txt` is a wildcard, because the build keeps the wildcard rules of HaGeZi Pro and OISD Big as their authors wrote them. About a quarter of `all_domains.txt` is wildcards, and so is every entry in `nsfw_abp.txt`. The other lists hold a small number, from this project's own entries.

- Pi-hole needs Core 5.16 and FTL 5.22 or later to read wildcard entries. Both were released in March 2023. An older Pi-hole cannot use those lines, so it blocks far less than the list intends.
- The lists are not plain hosts files. Software that reads one as a hosts file, such as an operating system's own `hosts` file, cannot use the wildcard lines.

## How it works

<!-- graphic:pipeline:start -->
<p align="center">
  <picture>
    <source media="(max-width: 767px)" srcset=".github/readme/pipeline-narrow.7f9e28dd.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/pipeline-dark.2c7ac5c1.svg">
    <img src=".github/readme/pipeline-light.51aeded4.svg" alt="How the lists are built. Sources. Public feeds: Blocklists that other projects publish, named in blocklists.conf. Own entries: Hosts this project blocks itself, kept in custom/. Weekly build, Sundays, 00:00 UTC: 1. Download every feed. 2. Keep each domain once. 3. Remove whitelisted hosts. 4. Hold a build that looks broken. Then Published lists: Committed to lists/. Then Your Pi-hole: Downloads the lists at its next gravity update.">
  </picture>
</p>
<!-- graphic:pipeline:end -->

The build runs on GitHub Actions every Sunday and is scheduled for 00:00 UTC. GitHub often starts scheduled runs several hours late.

1. The build downloads every feed in [`blocklists.conf`](blocklists.conf). These are the public lists under [Sources](#sources) and this project's own entries in [`custom/`](custom).
2. The [Pi-hole Blocklist Optimizer](https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer) drops invalid entries, keeps each domain once and sorts the domains into the category lists. It leaves out an entry that a wildcard in the same list already covers. The build uses a pinned optimizer release and verifies its SHA-256 checksum first.
3. The optimizer removes every host that [`whitelist.txt`](whitelist.txt) allows. Pi-hole cannot make an exception under a wildcard, so a wildcard that would cover an allowed host is published as an entry for its own domain only. The hostnames under it that a feed lists stay blocked, one entry each.
4. A check compares each feed and the finished lists with the previous build. If `all_domains.txt` shrank by more than 10% and a feed failed to download, came back empty or lost more than half its entries, the check holds the build, and the previous lists stay published.
5. Otherwise the build commits the new lists to [`lists/`](lists) and updates the counts and the date in this README.

## Report a false positive or request a block

Open an issue with one of these forms:

- [False Positive Report](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/issues/new?template=false-positive.yml) for a legitimate domain that a list blocks.
- [Block Domain](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/issues/new?template=block-domain.yml) for a malicious, advertising, tracking, suspicious or adult domain that the lists miss.
- [Bug Report](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/issues/new?template=bug_report.yml) for a problem with the lists or the automation.
- [Feature Request](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/issues/new?template=feature_request.yml) for an idea or an improvement.
- [General](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/issues/new?template=general.yml) for a question, news about one of the [sources](#sources), or anything else.

A bot checks each issue and posts what it found. On a false-positive report or a block request that is evidence about the domain. On any other issue it is facts about the source, list or build the issue is about. The maintainer makes every decision. An accepted false positive goes into `whitelist.txt`, and an accepted block goes into `custom/<category>.txt`, which the build reads as one more feed. The change reaches the published lists at the next weekly build, and your Pi-hole at its next gravity update.

While you wait for a false positive to be fixed, you can allow the domain on your own Pi-hole from the **Domains** page of the admin interface.

## Sources

The build reads every feed in [`blocklists.conf`](blocklists.conf): the lists from the projects below, and the entries this project keeps in [`custom/`](custom). Every feed outside the NSFW lists also goes into `all_domains.txt`. Each source keeps its own licence.

The build keeps wildcard rules as wildcards for HaGeZi Pro, OISD Big and this project's own entries. It reads every other feed as exact hostnames, so a wildcard rule in one of them blocks only the domain it names.

| List | Source | Feeds used | Licence |
|------|--------|------------|---------|
| `advertising.txt` | [AdAway](https://adaway.org) | Hosts | [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/) |
| `advertising.txt` | [Peter Lowe's list](https://pgl.yoyo.org/adservers/) | Ad servers | [Own licence, no commercial use](https://pgl.yoyo.org/license/) |
| `advertising.txt` | [anudeepND](https://github.com/anudeepND/blacklist) | Ad servers | [MIT](https://github.com/anudeepND/blacklist/blob/master/LICENSE) |
| `advertising.txt` | [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Pop-Up Ads | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| `advertising.txt` | [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | DNS filter | [GPL-3.0](https://github.com/AdguardTeam/AdGuardSDNSFilter/blob/master/LICENSE) |
| `advertising.txt` | [AdGuard CNAME trackers](https://github.com/AdguardTeam/cname-trackers) | CNAME-disguised ads | [MIT](https://github.com/AdguardTeam/cname-trackers/blob/master/LICENSE) |
| `tracking.txt` | [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Native trackers: Amazon, Apple, Huawei, LG webOS, OPPO/Realme, Roku, Samsung, TikTok (extended), Vivo, Windows/Office, Xiaomi | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| `tracking.txt` | [Frogeye](https://hostfiles.frogeye.fr) | Multi-party trackers | [MIT](https://git.frogeye.fr/geoffrey/eulaurarien/src/branch/master/LICENSE) |
| `tracking.txt` | [Perflyst](https://github.com/Perflyst/PiHoleBlocklist) | Smart TV | [MIT](https://github.com/Perflyst/PiHoleBlocklist/blob/master/LICENSE) |
| `malicious.txt` | [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Threat Intelligence Feeds, Fake | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| `malicious.txt` | [Phishing Army](https://phishing.army) | Extended | [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) |
| `malicious.txt` | [Stalkerware indicators](https://github.com/AssoEchap/stalkerware-indicators) | Hosts | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `malicious.txt` | [DandelionSprout](https://github.com/DandelionSprout/adfilt) | Anti-Malware List | [Dandelicence](https://github.com/DandelionSprout/adfilt/blob/master/LICENSE.md) |
| `malicious.txt` | [malware-filter](https://gitlab.com/malware-filter/phishing-filter) | Phishing filter | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| `malicious.txt` | [malware-filter](https://gitlab.com/malware-filter/urlhaus-filter) | URLhaus filter, online hosts | [MIT](https://github.com/curbengh/urlhaus-filter/blob/main/LICENSE) |
| `malicious.txt` | [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) | Scam, Malware | [Unlicense](https://github.com/ShadowWhisperer/BlockLists/blob/master/LICENSE) |
| `suspicious.txt` | [UT1 blacklists](https://dsi.ut-capitole.fr/blacklists/) (via [Firebog](https://firebog.net)) | Cryptojacking | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| `suspicious.txt` | [KADhosts](https://github.com/PolishFiltersTeam/KADhosts) | KADhosts | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| `comprehensive.txt` | [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Pro, with its wildcard rules | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) |
| `comprehensive.txt` | [OISD](https://oisd.nl) | Big, with its wildcard rules | [GPL-3.0](https://github.com/sjhgvr/oisd/blob/main/LICENSE) |
| `nsfw.txt`, `nsfw_abp.txt` | [OISD](https://oisd.nl) | NSFW | [GPL-3.0](https://github.com/sjhgvr/oisd/blob/main/LICENSE) |
| `nsfw.txt`, `nsfw_abp.txt` | [StevenBlack hosts](https://github.com/StevenBlack/hosts) | Porn only | [MIT](https://github.com/StevenBlack/hosts/blob/master/license.txt) |
| Every list except `comprehensive.txt` | This project's own entries in [`custom/`](custom) | One file for each category | [MIT](LICENCE) |

## Related projects

- [Pi-hole Blocklist Optimizer](https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer) is the Rust command-line tool that the weekly build runs. Use it to build lists from your own sources on your own machine.
- [Zach's Lists](https://lists.zachlagden.uk) is a website that builds a list from the sources and the whitelist you choose, and serves it in hosts, plain or Adblock format. Its code is in [zachlagden/Zachs-Lists](https://github.com/zachlagden/Zachs-Lists). This repository publishes one fixed set of lists.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to report domains, open a pull request and run the tests. A pull request cannot change a file under `lists/`, because the weekly build overwrites those files.

## Sponsors

Thanks to everyone who supports this project.

One-time sponsors: [@rnsimmons](https://github.com/rnsimmons)

## Star history

<a href="https://github.com/zachlagden/Pi-hole-Optimized-Blocklists/stargazers">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://repo-star-history.zachlagden.uk/svg?repos=zachlagden/pi-hole-optimized-blocklists&type=Date&theme=dark&legend=top-left&format=png&cb=2" />
   <source media="(prefers-color-scheme: light)" srcset="https://repo-star-history.zachlagden.uk/svg?repos=zachlagden/pi-hole-optimized-blocklists&type=Date&legend=top-left&format=png&cb=2" />
   <img alt="Star history chart for zachlagden/Pi-hole-Optimized-Blocklists" src="https://repo-star-history.zachlagden.uk/svg?repos=zachlagden/pi-hole-optimized-blocklists&type=Date&legend=top-left&format=png&cb=2" />
 </picture>
</a>

<sub>The chart is live and self-hosted. It uses star-history.com's open-source backend, because GitHub <a href="https://www.star-history.com/blog/github-stargazer-api-restriction">restricted the stargazers API</a> in mid-2026.</sub>

## Licence

MIT. See [LICENCE](LICENCE). The upstream feeds keep their own licences, which the [Sources](#sources) table lists.

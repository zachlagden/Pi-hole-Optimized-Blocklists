REPUTABLE_VT_ENGINES = {
    "Avira",
    "BitDefender",
    "Dr.Web",
    "ESET",
    "Emsisoft",
    "Forcepoint ThreatSeeker",
    "Fortinet",
    "G-Data",
    "Google Safebrowsing",
    "Kaspersky",
    "Netcraft",
    "Sophos",
    "Webroot",
}

MIN_REPUTABLE_VT_HITS = 2

FP_PRONE_SOURCES = {
    "phishing_army": "phishing.army extended list, false positives #52 and #54",
    "badmojr_1hosts_lite": "1Hosts Lite, false positive #83",
    "hagezi_dyndns": "blocks dynamic-DNS providers as a class, false positive #84",
    "oisd_nsfw": "miscategorises non-adult sites, false positives #62 and #71",
    "hagezi_tif_full": "threat intel that can keep stale listings from past WordPress compromises, #56 and #63",
}

THREAT_INTEL_SOURCES = {
    "hagezi_tif_full",
    "hagezi_fake",
    "curbengh_phishing",
    "dandelion_antimalware",
    "shadowwhisperer_malware",
    "shadowwhisperer_scam",
}

PROVIDER_PHISHING_TITLES = (
    "suspected phishing",
    "deceptive site ahead",
    "phishing site warning",
)

SHARED_PATH_HOSTS = {
    "storage.googleapis.com": "Google Cloud Storage",
    "firebasestorage.googleapis.com": "Firebase Storage",
    "s3.amazonaws.com": "Amazon S3",
    "docs.google.com": "Google Docs and Forms",
    "drive.google.com": "Google Drive",
    "sites.google.com": "Google Sites",
    "forms.gle": "Google Forms short links",
    "t.co": "X link shortener",
    "bit.ly": "Bitly link shortener",
    "github.com": "GitHub",
    "raw.githubusercontent.com": "GitHub raw files",
    "cdn.discordapp.com": "Discord attachments",
    "www.dropbox.com": "Dropbox",
    "dropbox.com": "Dropbox",
    "1drv.ms": "OneDrive short links",
    "onedrive.live.com": "OneDrive",
}

SCANNER_GUI_HOSTS = {
    "virustotal.com",
    "safeweb.norton.com",
    "gridinsoft.com",
    "urlscan.io",
    "sitecheck.sucuri.net",
    "transparencyreport.google.com",
    "urlvoid.com",
    "scamadviser.com",
    "talosintelligence.com",
    "sitesafety.trendmicro.com",
}

REFERENCE_HOSTS = {
    "github.com",
    "githubusercontent.com",
    "lists.zachlagden.uk",
    "rdap.org",
    "rdap.verisign.com",
    "web.archive.org",
    "pi-hole.net",
}

PLATFORM_ALLOW_EXCEPTIONS = {
    "myaddr.io": "addr.tools dynamic DNS, allowed for every user deliberately, #84",
    "myaddr.tools": "addr.tools dynamic DNS, allowed for every user deliberately, #84",
    "myaddr.dev": "addr.tools dynamic DNS, allowed for every user deliberately, #84",
    "githubusercontent.com": "GitHub's own content hosts; listed as a platform for cookie isolation, not customer sites",
}

POPULAR_RANK = 100_000
NEW_FP_RANK = 100_000
FEED_DROP_RATIO = 0.5
HOLD_SHRINK_RATIO = 0.10
SCORECARD_ALERT = 3
WEEKLY_FALSE_POSITIVE_MIN = 2
RAISE_REPUTABLE_HITS = 1
YOUNG_DOMAIN_DAYS = 90
REREGISTERED_WITHIN_DAYS = 5 * 365
TYPOSQUAT_POOL = 10_000

RULES_FOR_REVIEWERS = """\
Blocking needs positive evidence of malicious behaviour: a captured phishing or malware URL,
credential or payment harvesting, a listing in reputable threat intel (URLhaus, HaGeZi TIF or fake,
curbengh phishing), several reputable VirusTotal engines, or documented fraud or regulatory action.
These are NOT enough on their own: two domains being related, a low ScamAdviser score, one scanner
such as Gridinsoft, WHOIS privacy, a cheap registrar, or low traffic.
Judge every domain on its own evidence. A reporter acting in bad faith can still be right about one
domain, and relatedness never justifies blocking a clean domain.
For false-positive reports, a single listing from an aggressive source is a strong false-positive
signal, especially phishing_army, badmojr_1hosts_lite, hagezi_dyndns or oisd_nsfw. Independent
corroboration (several sources, VirusTotal detections, a young domain, a cloned storefront) overrides
the reporter's claim that a site is legitimate, and then the right move is to ask for proof.
Whitelist as precisely as possible: the exact host rather than the whole domain when shared
infrastructure has abusive tenants.
"""

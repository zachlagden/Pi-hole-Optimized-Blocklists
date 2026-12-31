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
    "badmojr_1hosts_lite": "1Hosts Lite, false positives #83, #236 and #239",
    "hagezi_dyndns": "blocks dynamic-DNS providers as a class, false positive #84",
    "oisd_nsfw": "miscategorises non-adult sites, false positives #62 and #71",
    "hagezi_tif_full": "threat intel that can keep stale listings from past WordPress compromises, #56 and #63",
}

THREAT_INTEL_SOURCES = {
    "hagezi_tif_full",
    "hagezi_fake",
    "curbengh_phishing",
    "curbengh_urlhaus",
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

DISCUSSION_HOSTS = {
    "discord.com",
    "discord.gg",
    "imgur.com",
    "news.ycombinator.com",
    "redd.it",
    "reddit.com",
    "t.co",
    "twitter.com",
    "x.com",
    "youtu.be",
    "youtube.com",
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
IMITATION_MAX_AGE_DAYS = 30

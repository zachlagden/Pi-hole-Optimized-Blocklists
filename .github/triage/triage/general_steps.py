from triage.general_evidence import GeneralEvidence
from triage.general_facts import joined
from triage.general_review import FEATURE, LISTS, MISSING_TEXT, OTHER, PROJECT, QUESTION, SOURCE, WEBSITE, View
from triage.source_check import SourceCheck
from triage.text import code

CAN_ACT = {SOURCE, FEATURE, QUESTION}
MEASURED = {LISTS, WEBSITE}
NEEDED_FIRST = {"subject", "affected_part"}
MANY_FEEDS = 5
MAX_SOURCE_STEPS = 2
STILL_THERE = "ask the reporter whether it still happens"


def fallback_topic(label: str, evidence: GeneralEvidence) -> str:
    if evidence.sources:
        return SOURCE
    if evidence.website:
        return WEBSITE
    return {"bug": LISTS, "enhancement": FEATURE}.get(label, OTHER)


def _switch(source: SourceCheck) -> str:
    feeds, host = len(source.feeds), code(source.offered_host)
    found = len(source.found_there)
    if found < feeds:
        return f"Compare the two addresses by hand. {host} has {found} of the {feeds} files, so it cannot replace all of them."
    if not source.in_trouble:
        return f"No change is needed now, because the copies in use are as new as the ones at {host}."
    subject = "this feed" if feeds == 1 else f"these {feeds} feeds"
    change = f"change the address of {subject} in `blocklists.conf` to {host}."
    if source.offered_named_by_source:
        return change[:1].upper() + change[1:]
    return f"First check that the source's maintainer names {host}, because the bot cannot tell who runs it. If so, {change}"


def source_step(source: SourceCheck) -> str:
    failing = len(source.failing)
    if source.offered_host:
        return _switch(source)
    if failing:
        feeds, them = ("feed", "it") if failing == 1 else (f"{failing} feeds", "them")
        return f"Find a new address for the {feeds} that did not download, or remove {them} from `blocklists.conf`."
    if source.loaded_host:
        return f"No change to the feeds is needed. `blocklists.conf` already uses {code(source.loaded_host)}, and those feeds download."
    if source.unmaintained:
        return "Look for the address the source's maintainer uses now, because the one in `blocklists.conf` gets no more updates."
    return "The feeds download and nothing the bot measured shows a problem, so check the report by hand before changing `blocklists.conf`."


def _lists_step(evidence: GeneralEvidence) -> str:
    failing = [name for name, copy in evidence.lists.items() if not copy.available]
    if failing:
        return f"Check {joined([code(name) for name in failing])}, which did not download for the bot either."
    if evidence.build and evidence.build.conclusion == "failure":
        return "Read the log of the last list build, which failed."
    return f"The files download for the bot, so look into what the reporter describes, and {STILL_THERE}."


def _website_step(evidence: GeneralEvidence) -> str:
    if evidence.website and not evidence.website.available:
        return "Check the website's server, because it did not answer the bot either."
    return f"The website answers the bot now, so {STILL_THERE}."


def _wanted(missing: list[str]) -> str:
    return joined([MISSING_TEXT[item] for item in missing])


def _asking(missing: list[str], unread: bool) -> str:
    wanted = _wanted(missing)
    if unread:
        return f"Open the link the bot could not read. If it does not say {wanted}, ask the reporter."
    return f"Ask the reporter for this: {wanted}."


def _other_step(view: View, topic: str) -> str:
    if topic == QUESTION:
        return "Reply with a link to the docs named below." if view.sections else "Answer the question in a reply, because the docs do not cover it."
    if topic == FEATURE:
        covered = " The docs named below may already cover it." if view.sections else ""
        return f"Decide whether the project should do this, and reply.{covered}"
    if topic == PROJECT:
        return "Check the part of the project that the issue names, then fix it or reply."
    return "Read the issue and decide whether it needs a reply."


def seen_failing(topic: str, evidence: GeneralEvidence) -> bool:
    if topic == LISTS:
        return any(not copy.available for copy in evidence.lists.values())
    return topic == WEBSITE and evidence.website is not None and not evidence.website.available


def still_missing(view: View, topic: str, evidence: GeneralEvidence) -> list[str]:
    return [] if topic in CAN_ACT or seen_failing(topic, evidence) else view.missing


def next_step(view: View, topic: str, evidence: GeneralEvidence) -> str:
    if topic == SOURCE and evidence.sources:
        return " ".join(dict.fromkeys(source_step(source) for source in evidence.sources[:MAX_SOURCE_STEPS]))
    missing = still_missing(view, topic, evidence)
    if topic in MEASURED and not NEEDED_FIRST.intersection(missing):
        step = _lists_step(evidence) if topic == LISTS else _website_step(evidence)
        return f"{step} Also ask for this: {_wanted(missing)}." if missing else step
    return _asking(missing, bool(evidence.unread)) if missing else _other_step(view, topic)


def measured_high(topic: str, evidence: GeneralEvidence) -> str:
    if topic == SOURCE:
        affected = [source for source in evidence.sources if source.in_trouble and len(source.feeds) >= MANY_FEEDS]
        if affected:
            return f"The bot set this from its own measurements, because the problem touches {len(affected[0].feeds)} of the {affected[0].total} feeds."
    if topic == LISTS and seen_failing(topic, evidence):
        return "The bot set this from its own measurements, because a published list did not download."
    return ""

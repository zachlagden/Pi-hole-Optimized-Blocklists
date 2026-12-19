import re

NO_VIEW = "no AI view"
MANUAL = "a manual request"
LEGACY_FIRST_RE = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2}): first triage, suggested (?P<verdict>.+)$")
LEGACY_RERUN_RE = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2}): re-run after (?P<trigger>.+), (?P<change>[^,]+)$")
LEGACY_VERDICT_RE = re.compile(r"^(?P<recommendation>.+?)(?: \((?P<confidence>low|medium|high)\))?$")


def words(recommendation: str) -> str:
    return recommendation.replace("_", " ").strip()


def view(recommendation: str, confidence: str) -> str:
    return f"{words(recommendation)} ({confidence} confidence)" if confidence else words(recommendation)


def outcome(previous: str, recommendation: str, confidence: str) -> str:
    if not recommendation:
        return ", with no AI view."
    if words(previous) == words(recommendation):
        return f". The AI view still suggested {view(recommendation, confidence)}."
    if previous:
        return f". The AI view changed from {words(previous)} to {view(recommendation, confidence)}."
    return f". The AI view suggested {view(recommendation, confidence)}."


def first_line(day: str, recommendation: str, confidence: str) -> str:
    return f"{day}: first triage{outcome('', recommendation, confidence)}"


def rerun_line(day: str, trigger: str, previous: str, recommendation: str, confidence: str) -> str:
    return f"{day}: re-run after {trigger or MANUAL}{outcome(previous, recommendation, confidence)}"


def _legacy_verdict(text: str) -> tuple[str, str]:
    match = LEGACY_VERDICT_RE.match(text.strip())
    if match is None or match.group("recommendation") == NO_VIEW:
        return "", ""
    return match.group("recommendation"), match.group("confidence") or ""


def plain(line: str) -> str:
    if ". The AI view " in line or line.endswith(", with no AI view."):
        return line
    if first := LEGACY_FIRST_RE.match(line):
        return first_line(first.group("date"), *_legacy_verdict(first.group("verdict")))
    rerun = LEGACY_RERUN_RE.match(line)
    if rerun is None:
        return line
    change = rerun.group("change")
    if change.startswith("still "):
        recommendation, confidence = _legacy_verdict(change.removeprefix("still "))
        previous = recommendation
    elif " to " in change:
        was, _, now = change.partition(" to ")
        recommendation, confidence = _legacy_verdict(now)
        previous = "" if was in {"nothing", NO_VIEW} else was
    else:
        return line
    return rerun_line(rerun.group("date"), rerun.group("trigger"), previous, recommendation, confidence)

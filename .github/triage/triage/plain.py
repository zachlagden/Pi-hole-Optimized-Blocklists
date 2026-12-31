import re

NOT_OFFLINE = "That does not mean the site is offline"
PROBE_LABELS = {
    "desktop": "Desktop page request",
    "mobile": "Mobile page request",
    "google referral": "Page request as a visitor from a Google search (not as Google's crawler)",
    "email link": "Page request as a visitor from a link in a message",
}
CAPTURE_PROBLEMS = (
    ("worker creation blocked", "the page asked for a browser feature that the bot's sandboxed browser refuses (background scripts), so the bot did not see the page as a visitor would"),
    ("worker request blocked", "the page loads part of itself in an embedded frame or a background script, which the bot's sandboxed browser refuses, so the bot did not see the whole page"),
    ("child target blocked", "the page loads part of itself in an embedded frame or a background script, which the bot's sandboxed browser refuses, so the bot did not see the whole page"),
    ("unexpected page blocked", "the page tried to open a second window, which the bot's sandboxed browser refuses"),
    ("time budget exhausted", "the page took longer than the 35 seconds the bot allows, so the capture stopped early"),
    ("request budget exhausted", "the page made more requests than the bot allows, so the capture stopped early"),
    ("navigation budget exhausted", "the page redirected more often than the bot allows, so the capture stopped early"),
    ("transfer budget exhausted", "the page is larger than the bot allows, so the capture stopped early"),
    ("resource exceeds byte budget", "one file on the page is larger than the bot allows, so the capture stopped early"),
    ("unsafe browser request aborted", "the page made a request the bot's sandboxed browser refuses, so the bot did not see the whole page"),
    ("unsafe final browser url", "the page ended on an address that is not a public website, so the bot kept nothing from it"),
    ("non-public browser destination", "the host name gave no public address when the bot's browser tried it"),
    ("partial capture", "the bot's browser could not read the whole page"),
    ("playwright is not installed", "the bot's browser was not available in this run"),
    ("browsertype.launch", "the bot's browser was not available in this run"),
    ("interception failed", "the bot's browser hit an internal error"),
    ("err_name_not_resolved", "the host name did not resolve when the bot's browser tried it"),
    ("timeout", "the page did not finish loading in the time the bot allows"),
    ("net::err_", "the bot's browser could not connect to the site"),
)
REQUEST_PROBLEMS = (
    ("non-public destination", "the host name gave no public address"),
    ("collection budget exhausted", "the bot had reached its limit of links to read"),
    ("issue inspection limit", "the bot reads only a few related issues in one run"),
    ("request budget exhausted", "the bot had reached its limit of requests or time for this check"),
    ("encoded response", "the server sent a compressed answer, which the bot does not accept"),
    ("exceeds byte", "the answer was larger or slower than the bot allows"),
    ("exceeds time limit", "the download took longer than the bot allows"),
    ("too many redirects", "the address redirected too many times"),
    ("attachment response is not an image", "the attachment is not an image"),
    ("image validation failed", "the image could not be read"),
    ("linked file is not plain text", "the linked file is not plain text"),
    ("unsupported corroborating content type", "the link is not a web page, a text file or a registration record"),
    ("not a blocklist file", "the answer is not a blocklist file"),
    ("challenge or insufficient", "the link answered with a bot challenge or an empty page"),
    ("pull request, not an issue", "the reference is a pull request, not an issue"),
    ("not an html page", "the address is not a web page"),
    ("referenced issue unavailable", "the issue could not be read"),
    ("unreadable", "the answer could not be read"),
    ("dns status", "the DNS service answered with an error"),
    ("cname loop", "the CNAME records point back at each other"),
    ("non-public address", "the name resolves to a private address"),
    ("not a valid hostname", "the name is not a valid host name"),
    ("not checked", "the lookup did not run"),
    ("timeout", "the server did not answer in time"),
    ("connect", "the bot could not connect to the server"),
    ("readerror", "the connection broke before the answer arrived"),
    ("protocolerror", "the connection broke before the answer arrived"),
)
CHECK_FAILURES = (
    ("CNAME chain", "The CNAME lookup failed, so the chain was not checked"),
    ("source scan", "The upstream feeds could not be scanned, so which feeds list the host is unknown"),
    ("published lists", "The published lists could not be checked, so whether they hold the host is unknown"),
    ("VirusTotal", "A VirusTotal lookup failed, so the scanner result for that name is missing"),
    ("RDAP", "The registration lookup failed, so the domain's age is unknown"),
    ("Wayback Machine", "The Wayback Machine lookup failed, so the archive history is unknown"),
    ("Tranco", "The Tranco list could not be loaded, so the popularity rank and the look-alike check are missing"),
    ("live fetch", "The page requests failed"),
    ("fetch ", "The request for a URL quoted in the issue failed"),
    ("example pages", "The reporter's example pages could not be checked"),
    ("source check", "The feeds of a source that the issue names could not be checked"),
    ("GitHub repository", "A source's GitHub repository could not be looked up, so whether it still exists is unknown"),
    ("last build", "The result of the last list build could not be read"),
    ("website", "The Zach's Lists website could not be checked"),
    ("referenced materials", "The links from the issue could not be read"),
    ("reporter lookup", "The reporter's other issues could not be looked up"),
)
HTTP_STATUS_RE = re.compile(r"\bHTTP (\d{3})\b")


def days(count: int) -> str:
    return "1 day" if count == 1 else f"{count:,} days"


def age(count: int) -> str:
    if count <= 60:
        return days(count)
    if count < 2 * 365:
        return f"about {round(count / 30.44)} months"
    return f"about {round(count / 365.25)} years"


def _matched(error: str, table: tuple[tuple[str, str], ...]) -> str | None:
    lowered = error.lower()
    return next((text for marker, text in table if marker in lowered), None)


def probe_label(profile: str) -> str:
    return PROBE_LABELS.get(profile, f"{profile[:1].upper()}{profile[1:]} page request")


def capture_problem(error: str) -> str:
    return _matched(error, CAPTURE_PROBLEMS) or "the bot's browser reported a problem while it loaded the page"


def request_problem(error: str) -> str:
    found = _matched(error, REQUEST_PROBLEMS)
    if found:
        return found
    status = HTTP_STATUS_RE.search(error)
    if status:
        return f"it answered HTTP {status.group(1)}"
    return "the request failed"


def download_failure(name: str, error: str) -> str:
    return f"The published list {name} could not be downloaded, because {request_problem(error)}"


def capture_result(outcome: str, status: int | None) -> str:
    answered = f"HTTP {status}" if status is not None else "an error"
    code = f" (HTTP {status})" if status is not None else ""
    return {
        "rendered": f"the page loaded{code}",
        "partial": f"the page loaded only in part{code}",
        "insufficient": f"the page was empty or nearly empty{code}",
        "challenge": f"the site answered with a bot challenge or a refusal, so the bot saw no page. {NOT_OFFLINE}",
        "http_error": f"the site answered {answered}, so the bot saw no page. {NOT_OFFLINE}",
        "failed": f"the page did not load. {NOT_OFFLINE}",
    }.get(outcome, "the bot's browser opened the address")


def probe_result(status: int | None, final_url: str, outcome: str, error: str | None) -> str:
    if status is None:
        return f"no answer, because {request_problem(error or '')}. That does not show the site is offline."
    answer = f"the server answered HTTP {status} at {final_url or 'an unknown address'}."
    if outcome == "challenge":
        return f"{answer} The answer was a bot challenge or a refusal, so the bot saw no page. {NOT_OFFLINE}."
    if status >= 400:
        return f"{answer} An error answer to the bot does not mean the site is offline."
    return answer


def check_failure(failure: str) -> str:
    label, _, detail = failure.partition(": ")
    if label == "screenshot" and detail and not re.match(r"[A-Za-z]+(?:Error|Exception|Timeout)?: ", detail):
        return f"Browser capture: {capture_problem(detail)}"
    if label == "screenshot":
        return "The browser capture failed, so there is no screenshot"
    return next((text for marker, text in CHECK_FAILURES if label.startswith(marker)), f"The check named {label} failed")

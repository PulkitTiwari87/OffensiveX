"""Web crawl: which pages of the approved origin link to which. katana, run only
behind the egress filter (`EgressSandbox`, ADR-031).

**katana does not drive the crawl; this module does.** Left to recurse, katana
sends POST/PUT requests it reads from `hx-post`/`hx-put` attributes, has no flag
to stop that, and the egress filter cannot see methods inside an HTTPS tunnel. So
every katana run uses `-d 0`: it GETs exactly the URLs on its command line and
only *reports* the links it saw. Each link is checked here, before the next run,
and only an approved one becomes a request:

* a plain link (`<a href>`, `<area href>`, `<iframe src>`, `<frame src>`) or a
  redirect `Location`, reported with method GET. Forms, `formaction`, `ping`,
  htmx attributes, scripts and other resources are never requested;
* the target's own scheme, host and port, and the Scope Guard allows it;
* nothing in its decoded path or query looks state-changing (`_STATE_CHANGING`).
  That is a heuristic, not a guarantee: a GET can change state under any name.

An authorization with an exclude rule that cannot be enforced here is refused.
No JavaScript is executed, no browser is started, no form is filled in, no known
file is guessed, and katana's update check is off.

A crawl that did not work never reads as "no pages": `run()` raises on a timeout,
a non-zero exit, oversized or unreadable output, an entry page with no answer or a
5xx, a proxy line showing anything but a GET to the target was carried, and a
katana record of a fetch that was not a requested GET.
Deeper pages that did not answer are counted (`not_fetched`).

katana's output is hostile input. The artifact is built here: redacted URLs,
status codes, depths and counts. Nothing else leaves.

Limits: katana does not verify TLS certificates; inside an HTTPS tunnel the
filter sees neither method nor path, so those rest on this module and katana.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import unquote, urljoin

from offensivex.core.urls import HttpUrl, InvalidUrlError, parse_http_url, redact_url
from offensivex.sandbox.egress import (
    PROXY_URL,
    Destination,
    EgressResult,
    EgressSandbox,
    approve_destinations,
)
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.network_guard import NetworkPolicyError
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)
from offensivex.tools.scope_guard import (
    ScopeRuleLike,
    check_destination,
    is_unenforceable_exclusion,
)

IMAGE = (
    "projectdiscovery/katana@sha256:"
    "92ccca6e268149d01dc5d8f628fcfc2fc4b0f932f5d4d5f93eb3f1ba9cc74bcf"
)
MAX_DEPTH = 2  # the entry page is depth 0
MAX_PAGES = 20  # requests per crawl
MAX_LINKS = 2000  # distinct links examined per crawl
MAX_URL_CHARS = 500  # the asset key column
MAX_RESPONSE_BYTES = 524_288
RATE_PER_SECOND = 10
CONCURRENCY = 5
TIMEOUT_SECONDS = 120  # wall clock per depth level
OUTPUT_CAP_BYTES = 10_000_000

_LINKS = {("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src")}
_GATEWAY_ERRORS = {502, 503, 504}  # what the proxy answers when the origin did not
# Matched against the decoded path and query. Deliberately broad: a page wrongly
# skipped costs less than a state change.
_WORDS = (
    "log[-_]?out|log[-_]?off|sign[-_]?out|sign[-_]?off|delete|remove|destroy|disable|"
    "deactivate|reset|purchase|buy|checkout|pay|unsub|cancel|revoke|terminate|purge|wipe|"
    "erase|drop|truncate|shutdown|restart|reboot|kill|stop|uninstall|clear|empty|approve|"
    "reject|activate|enable|confirm|transfer|withdraw|refund|(?<![a-z])(?:del|rm)(?![a-z])"
)
_STATE_CHANGING = re.compile(_WORDS)
# Verbs that are common inside harmless words (`/updates`, `/address`): these match
# only a whole path segment, name or value. So `/add-user` still passes.
_WHOLE_VERBS = frozenset(
    "accept add archive assign ban create decline demote deploy edit exec execute grant "
    "import insert install invite lock modify move publish promote register rename "
    "restore resume rotate run save send set start submit subscribe suspend trigger "
    "unassign unban unlock unpublish update upload".split()
)
_TOKEN_BREAK = re.compile(r"[/;&=.:+, ]")
_PAGE_OFFSET = re.compile(r"(?<![^&])start=\d+(?![^&])")  # `?start=20` is pagination
# katana's own out-of-scope option, as a second layer. No commas: it splits on them.
_KATANA_OUT_OF_SCOPE = (
    r"(?i)^[a-z]+://[^/?#]*[/?#].*(log[-_]?out|log[-_]?off|sign[-_]?out|sign[-_]?off|delete|"
    r"remove|destroy|disable|deactivate|reset|purchase|buy|checkout|unsub)"
)
# What may go on the command line: no comma (katana splits on it), quote or space.
_SAFE_URL = re.compile(r"[A-Za-z0-9._~%/?=&+:@!$*()\[\];-]+")
_STATIC = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|mp[34]|webm|avi|mov|"
    r"pdf|zip|gz|tgz|tar|rar|7z|exe|msi|iso|dmg|apk)$"
)


class Sandbox(Protocol):
    def run(self, argv: list[str]) -> EgressResult: ...


def _decoded(text: str) -> str:
    """Percent-decoded until nothing changes (`log%256Fut` is `logout`)."""
    while (once := unquote(text)) != text:
        text = once
    return text.lower()


def is_state_changing(url: HttpUrl) -> bool:
    path, query = _decoded(url.path), _decoded(url.query)
    if _STATE_CHANGING.search(f"{path}?{query}"):
        return True
    tokens = _TOKEN_BREAK.split(f"{path}&{_PAGE_OFFSET.sub('', query)}")
    return not _WHOLE_VERBS.isdisjoint(tokens)


def _candidate(raw: str, entry: HttpUrl, rules: list[ScopeRuleLike]) -> HttpUrl | str:
    """The URL to request, or why it must not be requested."""
    try:
        url = parse_http_url(raw.partition("#")[0], allow_query=True)
    except InvalidUrlError:
        return "invalid"
    if (url.scheme, url.host, url.port) != (entry.scheme, entry.host, entry.port):
        return "off_origin"
    if not check_destination(url.host, rules, url.port).allowed:
        return "out_of_scope"
    if is_state_changing(url):
        return "state_changing"
    stored = redact_url(url.url)
    if max(len(url.url), len(stored)) > MAX_URL_CHARS:
        return "invalid"
    if not _SAFE_URL.fullmatch(url.url):
        return "unsupported"
    if _STATIC.search(_decoded(url.path)):
        return "static"
    return url


def _records(result: EgressResult) -> list[dict[str, Any]]:
    if result.overflowed:
        raise RuntimeError("Web crawl output exceeded the size cap.")
    if result.timed_out or result.exit_status != 0:
        reason = "timed out" if result.timed_out else f"exit status {result.exit_status}"
        raise RuntimeError(f"Web crawl failed ({reason}).")
    if len(result.stdout) >= OUTPUT_CAP_BYTES:
        raise RuntimeError("Web crawl output exceeded the size cap.")
    try:
        records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        for record in records:
            request = record["request"]
            if not isinstance(request["endpoint"], str) or not isinstance(request["method"], str):
                raise TypeError
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RuntimeError("katana produced no readable JSON.") from exc
    if not records:
        raise RuntimeError("katana produced no output; nothing was crawled.")
    return records


def _check_proxy_log(result: EgressResult, entry: HttpUrl) -> None:
    """A denied line is the filter working (katana also probes `burpsuite`).
    Anything carried must be this target, and for http a GET."""
    method = "CONNECT" if entry.scheme == "https" else "GET"
    expected = ["OXLOG", method, entry.host, str(entry.port)]
    for line in result.proxy_log:
        if "DENIED" not in line and line.split(" ")[:4] != expected:
            raise RuntimeError("The proxy carried an unexpected request; the crawl is unusable.")


def _check_fetches(records: list[dict[str, Any]], level: list[str]) -> None:
    """A tagged record is a link katana saw and may not have an answer. Any other
    record is a fetch, and must be a GET of a URL this level asked for."""
    for record in records:
        request = record["request"]
        if "tag" in request:
            fetched = record.get("response") is not None
        else:
            fetched = request["method"] != "GET" or request["endpoint"] not in level
        if fetched:
            raise RuntimeError("katana reports a fetch it did not ask for; the crawl is unusable.")


def _status_and_location(record: dict[str, Any]) -> tuple[int | None, str | None]:
    response = record.get("response")
    if not isinstance(response, dict):
        return None, None
    status = response.get("status_code")
    if type(status) is not int or not 100 <= status <= 599 or status in _GATEWAY_ERRORS:
        return None, None
    headers = response.get("headers")
    location = next(
        (
            value
            for name, value in (headers if isinstance(headers, dict) else {}).items()
            if name.lower() == "location" and isinstance(value, str)
        ),
        None,
    )
    return status, location if 300 <= status < 400 else None


class WebCrawlAdapter:
    """`request = {"url": "https://example.com/"}`: where to start. No query."""

    def __init__(
        self,
        resolver: Resolver = _resolve_hostname,
        *,
        sandbox: Callable[[list[Destination]], Sandbox] | None = None,
        egress_network: str = "bridge",
    ) -> None:
        # `sandbox` and `egress_network` are test seams. The default is the only
        # production path: the egress filter.
        self._resolver = resolver
        self._sandbox = sandbox or (
            lambda destinations: EgressSandbox(
                IMAGE,
                destinations,
                timeout_seconds=TIMEOUT_SECONDS,
                output_cap_bytes=OUTPUT_CAP_BYTES,
                egress_network=egress_network,
            )
        )
        self.meta = AdapterMeta(
            name="katana_web_crawl",
            capability="web_crawl",
            # MEDIUM (deep assessments only): many requests, following links.
            intrusiveness=Intrusiveness.MEDIUM,
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        entry = parse_http_url(request["url"], allow_query=False)
        if len(entry.url) > MAX_URL_CHARS or not _SAFE_URL.fullmatch(entry.url):
            raise ValueError("web_crawl cannot start from this URL.")
        if is_state_changing(entry):
            raise ValueError("web_crawl does not start from a URL that looks state-changing.")
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[entry.host],
            request={"url": entry.url},
            ports=[entry.port],
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        if plan.network is None:
            raise NetworkPolicyError("No network policy context was supplied (fail-closed).")
        rules = list(plan.network.rules)
        # The registry refuses these too; a crawl follows links, so check again.
        if any(is_unenforceable_exclusion(rule) for rule in rules):
            raise NetworkPolicyError(
                "The scope has an exclude rule that a crawl cannot enforce; not crawling."
            )
        destinations = approve_destinations(plan, self._resolver)
        entry = parse_http_url(plan.request["url"], allow_query=False)

        endpoints: dict[str, dict[str, Any]] = {}  # redacted URL -> what answered
        skipped: Counter[str] = Counter()
        seen_links: set[tuple[str, bool]] = set()
        queued = {entry.url}
        level = [entry.url]
        requested = capped = not_fetched = truncated = 0

        for depth in range(MAX_DEPTH + 1):
            requested += len(level)
            result = self._sandbox(destinations).run(self._argv(entry, level))
            records = _records(result)
            _check_proxy_log(result, entry)
            _check_fetches(records, level)

            answers: dict[str, dict[str, Any]] = {}
            links: list[tuple[str, bool]] = []  # (absolute URL, is a plain GET link)
            for record in records:
                request = record["request"]
                if "tag" not in request:
                    answers[request["endpoint"]] = record
                elif request.get("source") in level:
                    plain = (
                        request["method"] == "GET"
                        and (request.get("tag"), request.get("attribute")) in _LINKS
                    )
                    links.append((request["endpoint"], plain))

            for url in level:
                record = answers.get(url, {})
                status, location = _status_and_location(record)
                if status is None or (depth == 0 and status >= 500):
                    if depth == 0:
                        raise RuntimeError("The entry page did not answer; nothing was crawled.")
                    not_fetched += 1
                    continue
                length = record["response"].get("content_length")
                truncated += length == MAX_RESPONSE_BYTES
                stored = redact_url(url)
                endpoints.setdefault(stored, {"url": stored, "status_code": status, "depth": depth})
                if location is not None:
                    try:
                        links.append((urljoin(url, location), True))
                    except ValueError:
                        skipped["invalid"] += 1

            level = []
            for link in links:
                if link in seen_links:
                    continue
                if len(seen_links) >= MAX_LINKS:
                    capped += 1
                    continue
                seen_links.add(link)
                raw, plain = link
                if not plain:
                    skipped["not_a_link"] += 1
                    continue
                found = _candidate(raw, entry, rules)
                if isinstance(found, str):
                    skipped[found] += 1
                elif found.url not in queued:
                    queued.add(found.url)
                    if depth == MAX_DEPTH or requested + len(level) >= MAX_PAGES:
                        capped += 1
                    else:
                        level.append(found.url)
            if not level:
                break

        return json.dumps(
            {
                "endpoints": list(endpoints.values()),
                "skipped": dict(skipped),
                "capped": capped,
                "not_fetched": not_fetched,
                "truncated": truncated,
            }
        ).encode()

    def _argv(self, entry: HttpUrl, urls: list[str]) -> list[str]:
        """Fixed flags. The variable parts are URLs that passed `_candidate`."""
        return [
            "-list", ",".join(urls),
            "-proxy", PROXY_URL,
            "-d", "0",  # follow nothing: see the module docstring
            "-ct", "30s",
            "-dr",  # never follow a redirect
            "-duc",  # no update check
            "-duf",  # report every page, even identical ones
            "-ndef",  # no extension filter silently dropping a requested URL
            "-cs", "^" + re.escape(f"{entry.scheme}://{entry.host_header}") + "/",
            "-cos", _KATANA_OUT_OF_SCOPE,
            "-jsonl", "-or", "-ob", "-silent",
            "-retry", "0",
            "-timeout", "8",
            "-rl", str(RATE_PER_SECOND),
            "-p", str(CONCURRENCY),
            "-c", "1",
            "-mrs", str(MAX_RESPONSE_BYTES),
        ]  # fmt: skip

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(capability=self.meta.capability, data=json.loads(raw_artifact))

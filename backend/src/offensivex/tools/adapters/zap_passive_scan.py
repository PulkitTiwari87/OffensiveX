"""OWASP ZAP, passive rules only: GET a short list of URLs and report what ZAP's
passive scanner reads in the responses. Run only behind the egress filter
(`EgressSandbox`, ADR-031).

The automation plan has exactly three jobs: `requestor` (one GET per listed URL;
it does not follow redirects), `passiveScan-wait` and `report`. No spider, AJAX
spider, active scan or fuzzer job exists in it, and `-silent` stops add-on
installs, updates and calls home. The plan is JSON (so also YAML), built here and
passed as argv data to a constant script that writes it to the container's /tmp.

URLs: the entry URL and at most four more of the same origin. Query and path
parameter values are redacted before anything is sent, and a URL that looks
state-changing is refused (the crawler's heuristic: not a guarantee). A URL with
brackets or a stray `%` in its path or query is not requested: skipped and counted
(`unsupported`), or refused when it is the entry URL.

A failed scan must never read as "no alerts", so `run()` raises on: a timeout, an
unexpected exit status, oversized or unreadable output, a listed URL with no
answer (or a gateway error) from the origin, an unfinished passive scan or report,
an alert for a URL that was not asked for, and a proxy log showing anything but
the expected requests. Each request declares that it expects status 599, so ZAP
states the status it actually received: that line is the proof of the fetch.

ZAP's output is hostile input. Only the requested URLs, status codes and fixed
condition names from this module leave `run()`; no response text does. Alerts of
every other rule are dropped: they repeat existing checks or are too weak.

Limits: pattern matching on one response per URL; ZAP does not verify TLS
certificates; inside an HTTPS tunnel the filter sees neither method nor path, so
those rest on this plan and on ZAP; IPv4 only.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any, Protocol

from offensivex.core.urls import HttpUrl, parse_http_url, redact_url
from offensivex.sandbox.egress import (
    PROXY_URL,
    Destination,
    EgressResult,
    EgressSandbox,
    approve_destinations,
)
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.adapters.web_crawl import _SAFE_URL, MAX_URL_CHARS, is_state_changing
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

IMAGE = "zaproxy/zap-stable@sha256:c2d63bbb2d907a5c5257914fb20e26e969c92b25f265def7f89f08203f912882"
MAX_URLS = 5  # the entry URL included
TIMEOUT_SECONDS = 240  # a lab run takes about 20 s, almost all of it JVM start
MEMORY_LIMIT = "1536m"
# zap.sh would size the heap from the host's memory, not the container's limit.
_HEAP = "-Xmx768m"
OUTPUT_CAP_BYTES = 2_000_000  # a lab report is about 40 KB

# ZAP passive rule id -> condition. Only rules no other check here covers.
_RULES = {
    "2": "private IP address in the response",
    "10023": "debug error message in the response",
    "90022": "application error message in the response",
}
CONDITIONS = tuple(_RULES.values())

_REWRITTEN = re.compile(r"[\[\]]|%(?![0-9A-Fa-f]{2})")
_NEVER_SEEN = 599
_GATEWAY_ERRORS = {502, 503, 504}  # what the proxy answers when the origin did not
_PROXY_HOST, _PROXY_PORT = PROXY_URL.removeprefix("http://").split(":")
_ZAP_ARGV = [
    "/zap/zap.sh", _HEAP, "-cmd", "-silent", "-dir", "/tmp/zap",  # noqa: S108
    "-config", "network.connection.httpProxy.enabled=true",
    "-config", f"network.connection.httpProxy.host={_PROXY_HOST}",
    "-config", f"network.connection.httpProxy.port={_PROXY_PORT}",
    "-autorun", "/tmp/plan.yaml",  # noqa: S108
]  # fmt: skip
# Runs inside the container. ZAP's own output goes to stderr, the report to stdout.
WRAPPER = f"""
import subprocess, sys
with open('/tmp/plan.yaml', 'w') as plan:
    plan.write(sys.argv[1])
done = subprocess.run({_ZAP_ARGV!r}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
sys.stderr.buffer.write(done.stdout[:{OUTPUT_CAP_BYTES}])
try:
    with open('/tmp/report.json', 'rb') as report:
        sys.stdout.buffer.write(report.read({OUTPUT_CAP_BYTES}))
except FileNotFoundError:
    pass
sys.exit(done.returncode)
"""


class Sandbox(Protocol):
    def run(self, argv: list[str]) -> EgressResult: ...


def _checked_url(raw: Any) -> HttpUrl:
    """The URL as it will be requested (query values redacted), or ValueError."""
    given = parse_http_url(raw, allow_query=True)
    url = parse_http_url(redact_url(given.url), allow_query=True)
    # No braces get through `_SAFE_URL`, so ZAP has no `${var}` to substitute.
    if len(url.url) > MAX_URL_CHARS or not _SAFE_URL.fullmatch(url.url):
        raise ValueError("zap_passive_scan cannot request this URL.")
    if is_state_changing(given):
        raise ValueError("zap_passive_scan does not request a URL that looks state-changing.")
    return url


def _zap_accepts(url: HttpUrl) -> bool:
    """ZAP rejects or rewrites these, and then the whole batch is unusable."""
    return not _REWRITTEN.search(f"{url.path}?{url.query}")


def _origin(url: HttpUrl) -> tuple[str, str, int]:
    return url.scheme, url.host, url.port


def _zap_plan(entry: HttpUrl, urls: list[str]) -> str:
    root = f"{entry.scheme}://{entry.host_header}/"
    return json.dumps(
        {
            "env": {
                "contexts": [{"name": "target", "urls": [root]}],
                "parameters": {"failOnError": True, "progressToStdout": True},
            },
            "jobs": [
                {
                    "type": "requestor",
                    "requests": [
                        {"url": url, "method": "GET", "responseCode": _NEVER_SEEN} for url in urls
                    ],
                },
                # 0: until the queue is empty. A limit would cut the scan off silently.
                {"type": "passiveScan-wait", "parameters": {"maxDuration": 0}},
                {
                    "type": "report",
                    "parameters": {
                        "template": "traditional-json",
                        "reportDir": "/tmp",  # noqa: S108 - the tmpfs inside the container
                        "reportFile": "report.json",
                    },
                },
            ],
        }
    )


def _check_proxy_log(result: EgressResult, entry: HttpUrl, count: int) -> None:
    """Nothing but the listed requests: ZAP may not have tried anything else. Over
    https only tunnels are seen: no more of them than requests."""
    if entry.scheme == "https":
        head = f"OXLOG CONNECT {entry.host} {entry.port} "
        ok = 0 < len(result.proxy_log) <= count and all(
            line == f"{head}TCP_TUNNEL/200" for line in result.proxy_log
        )
    else:
        head = f"OXLOG GET {entry.host} {entry.port} "
        ok = len(result.proxy_log) == count and all(
            line.startswith(head) and "DENIED" not in line for line in result.proxy_log
        )
    if not ok:
        raise RuntimeError("The egress proxy log does not show exactly the listed requests.")


def _statuses(output: str, urls: list[str]) -> dict[str, int]:
    for marker in ("Job passiveScan-wait finished", "Job report generated report"):
        if not re.search(rf"^{marker}", output, re.MULTILINE):
            raise RuntimeError("ZAP did not finish the passive scan and its report.")
    statuses = {}
    for url in urls:
        seen = set(
            re.findall(
                rf"^Difference in response code values for message GET {re.escape(url)} "
                rf"Expected : {_NEVER_SEEN} Received : (\d{{3}})\r?$",
                output,
                re.MULTILINE,
            )
        )
        if len(seen) != 1 or int(next(iter(seen))) in _GATEWAY_ERRORS:
            raise RuntimeError("A listed URL was not fetched; the scan is unusable.")
        statuses[url] = int(seen.pop())
    return statuses


def _conditions(report: bytes, urls: list[str]) -> dict[str, set[str]]:
    """The report -> the allow-listed conditions per requested URL."""
    found: dict[str, set[str]] = {url: set() for url in urls}
    try:
        for site in json.loads(report)["site"]:
            for alert in site["alerts"]:
                condition = _RULES.get(alert["pluginid"])
                if condition is None:
                    continue
                for instance in alert["instances"]:
                    found[instance["uri"]].add(condition)
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RuntimeError("ZAP produced no usable report.") from exc
    return found


class ZapPassiveScanAdapter:
    """`request = {"url": "https://example.com/", "endpoints": ["https://example.com/a"]}`.
    `endpoints` is optional."""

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
                memory_limit=MEMORY_LIMIT,
                cpu_limit=2.0,
                pids_limit=512,
                output_cap_bytes=OUTPUT_CAP_BYTES,
                egress_network=egress_network,
            )
        )
        self.meta = AdapterMeta(
            name="zap_passive_scan",
            capability="zap_passive_scan",
            # MEDIUM (deep assessments only): a heavy tool, several pages.
            intrusiveness=Intrusiveness.MEDIUM,
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        entry = _checked_url(request["url"])
        if not _zap_accepts(entry):
            raise ValueError("zap_passive_scan cannot request this URL.")
        more = request.get("endpoints") or []
        if not isinstance(more, list):
            raise ValueError("`endpoints` must be a list of URLs.")
        others = [_checked_url(raw) for raw in more]
        if any(_origin(url) != _origin(entry) for url in others):
            raise ValueError("Every URL must have the same scheme, host and port.")
        extra = [u for u in dict.fromkeys(url.url for url in others) if u != entry.url]
        if len(extra) >= MAX_URLS:
            raise ValueError(f"At most {MAX_URLS - 1} URLs besides `url`.")
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[entry.host],
            request={"url": entry.url, **({"endpoints": extra} if extra else {})},
            ports=[entry.port],
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        [destination] = approve_destinations(plan, self._resolver)
        listed = [plan.request["url"], *plan.request.get("endpoints", [])]
        urls = [u for u in listed if _zap_accepts(parse_http_url(u, allow_query=True))]
        entry = parse_http_url(urls[0], allow_query=True)
        argv = ["python3", "-I", "-c", WRAPPER, _zap_plan(entry, urls)]
        result = self._sandbox([destination]).run(argv)
        if result.overflowed:
            raise RuntimeError("ZAP output exceeded the size cap.")
        # 2: finished with warnings, which the 599 expectations always produce.
        if result.timed_out or result.exit_status not in (0, 2):
            reason = "timed out" if result.timed_out else f"exit status {result.exit_status}"
            raise RuntimeError(f"ZAP passive scan failed ({reason}).")
        if max(len(result.stdout), len(result.stderr)) >= OUTPUT_CAP_BYTES:
            raise RuntimeError("ZAP output exceeded the size cap.")
        statuses = _statuses(result.stderr.decode(errors="replace"), urls)
        _check_proxy_log(result, entry, len(urls))
        found = _conditions(result.stdout, urls)
        return json.dumps(
            {
                "pages": [
                    {"url": url, "status_code": statuses[url], "conditions": sorted(found[url])}
                    for url in urls
                ],
                "unsupported": len(listed) - len(urls),  # listed, never requested
            }
        ).encode()

    def retained(self, raw_artifact: bytes) -> bytes:
        return raw_artifact  # URLs, status codes and fixed condition names only

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(capability=self.meta.capability, data=json.loads(raw_artifact))

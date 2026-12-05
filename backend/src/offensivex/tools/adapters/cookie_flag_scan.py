"""Cookie flag scan: which cookies are set without `HttpOnly`, `SameSite` or,
over HTTPS, `Secure`.

Composes `HttpProbeAdapter` (one pinned GET, as the security header scan does);
this module only evaluates the `Set-Cookie` values, which the probe has already
masked. Only cookie names and flag names leave `parse()`: its result goes into
LLM prompts and findings. A cookie name is untrusted text, so names are limited
to RFC 6265 token characters and bounded in length and number; anything else is
counted as not checked.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from offensivex.core.urls import parse_http_url
from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

MAX_COOKIES = 50
MAX_COOKIE_NAME_CHARS = 64
# No space, `:`, `<`, `>` or quotes, so "<name>: <flag>" is unambiguous.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


class CookieFlagScanAdapter:
    """`request = {"url": "https://example.com/"}`, as for `HttpProbeAdapter`."""

    def __init__(self, http_probe: HttpProbeAdapter | None = None) -> None:
        self._http_probe = http_probe or HttpProbeAdapter()
        self.meta = AdapterMeta(
            name="cookie_flag_scan",
            capability="cookie_flag_scan",
            intrusiveness=Intrusiveness.LOW,  # one GET request, same as http_probe
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        probe_plan = self._http_probe.plan(request)
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=probe_plan.destinations,
            request=probe_plan.request,
            ports=probe_plan.ports,
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        probe_plan = replace(self._http_probe.plan(plan.request), network=plan.network)
        # `parse()` sees only these bytes, and `Secure` depends on the scheme.
        scheme = parse_http_url(probe_plan.request["url"], allow_query=True).scheme
        return scheme.encode("ascii") + b"\n" + self._http_probe.run(probe_plan)

    def retained(self, raw_artifact: bytes) -> bytes:
        scheme, _, probe_artifact = raw_artifact.partition(b"\n")
        return scheme + b"\n" + self._http_probe.retained(probe_artifact)

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        scheme, _, probe_artifact = raw_artifact.partition(b"\n")
        probe = self._http_probe.parse(probe_artifact)
        required = ["HttpOnly", "SameSite"] + (["Secure"] if scheme == b"https" else [])

        names: dict[str, None] = {}  # ordered sets
        missing: dict[str, None] = {}
        not_checked = 0
        for cookie in probe.data["header_values"].get("set-cookie", []):
            first, *attributes = cookie.split(";")
            name, equals, _ = first.partition("=")
            name = name.strip()
            if (
                not equals
                or len(name) > MAX_COOKIE_NAME_CHARS
                or not _TOKEN.fullmatch(name)
                or (name not in names and len(names) >= MAX_COOKIES)
            ):
                not_checked += 1
                continue
            names[name] = None
            present = {a.partition("=")[0].strip().lower() for a in attributes}
            for flag in required:
                if flag.lower() not in present:
                    missing[f"{name}: {flag}"] = None

        return ParsedResult(
            capability=self.meta.capability,
            data={
                "status_code": probe.data.get("status_code"),
                "cookies": list(names),
                "missing_cookie_flags": list(missing),
                "cookies_not_checked": not_checked,
            },
        )

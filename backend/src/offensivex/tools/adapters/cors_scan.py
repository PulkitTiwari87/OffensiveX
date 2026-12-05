"""CORS scan: which `Access-Control-Allow-*` headers answer an unrelated origin.

One pinned GET through `HttpProbeAdapter`, with the constant `Origin` that probe
can send. Nothing but the URL is taken from the request, so no header can be set
from outside. A condition is reported only when the response says it: the probe
origin echoed back, or a literal `null` with credentials. A bare `*` is not one,
and duplicate `Access-Control-Allow-*` headers are ambiguous and yield nothing.
Only fixed condition names leave `parse()`, never a header value.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from offensivex.tools.adapters.http_probe import CORS_PROBE_ORIGIN, HttpProbeAdapter
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

REFLECTS_WITH_CREDENTIALS = "reflects any origin with credentials"
REFLECTS = "reflects any origin"
NULL_WITH_CREDENTIALS = "null origin allowed with credentials"


class CorsScanAdapter:
    """`request = {"url": "https://example.com/"}`; every other key is dropped."""

    def __init__(self, http_probe: HttpProbeAdapter | None = None) -> None:
        self._http_probe = http_probe or HttpProbeAdapter(send_cors_origin=True)
        if not self._http_probe.send_cors_origin:
            # Without the Origin every endpoint would look clean.
            raise ValueError("The CORS scan needs a probe that sends the Origin header.")
        self.meta = AdapterMeta(
            name="cors_scan",
            capability="cors_scan",
            intrusiveness=Intrusiveness.LOW,  # one GET request, same as http_probe
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        probe_plan = self._http_probe.plan({"url": request["url"]})
        return replace(probe_plan, capability=self.meta.capability)

    def run(self, plan: ExecutionPlan) -> bytes:
        probe_plan = replace(self.plan(plan.request), network=plan.network)
        return self._http_probe.run(probe_plan)

    def retained(self, raw_artifact: bytes) -> bytes:
        return self._http_probe.retained(raw_artifact)

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        probe = self._http_probe.parse(raw_artifact)
        headers = probe.data["header_values"]
        origins = headers.get("access-control-allow-origin", [])
        credentials = headers.get("access-control-allow-credentials", [])
        ambiguous = len(origins) > 1 or len(credentials) > 1
        # Exact, case-sensitive values: what a browser accepts.
        with_credentials = credentials == ["true"]

        conditions: list[str] = []
        if not ambiguous:
            if origins == [CORS_PROBE_ORIGIN]:
                conditions = [REFLECTS_WITH_CREDENTIALS if with_credentials else REFLECTS]
            elif origins == ["null"] and with_credentials:
                conditions = [NULL_WITH_CREDENTIALS]

        return ParsedResult(
            capability=self.meta.capability,
            data={
                "status_code": probe.data.get("status_code"),
                "cors_conditions": conditions,
                "ambiguous": ambiguous,
            },
        )

"""The real Recon Agent — Phase 6, refactored in Phase 7 to register its
capability handlers on the generalized `ObservationNormalizer`
(offensivex.observations.normalizer) instead of hardcoding its own
dispatch.

docs/agents/recon-agent.md's toolset: `dns_resolution` and `http_probe`
(the MVP recon surface), plus `port_scan` (Nmap in the sandbox, ADR-027)
and `web_crawl` (katana behind the egress filter, ADR-031) in `deep` scans
only. No service/version detection and no subdomain enumeration.

`run_recon_agent()` works with any `offensivex.llm.base.LLMProvider`: a
scripted double in tests, a real model in production. The model decides
*which* in-scope hostnames/URLs to resolve and probe and in what order, from
the authorized scope given in its prompt; it cannot widen that scope — the
Scope Guard refuses anything outside it regardless of what the model asks
for — and it never writes rows: the deterministic normalizers below turn tool
results into Asset/Observation rows.
"""

from __future__ import annotations

from dataclasses import asdict, replace
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.definition import AgentDefinition
from offensivex.agents.runtime import AgentRunResult, AgentSession
from offensivex.core.urls import parse_http_url
from offensivex.db import models
from offensivex.fingerprint.rules import MAX_VERSIONS_PER_PRODUCT, fingerprint
from offensivex.llm.base import LLMProvider
from offensivex.observations.normalizer import (
    ObservationNormalizer,
    get_or_create_asset,
    write_observation,
)
from offensivex.tools.registry import ParsedResult, ToolRegistry


class ReconAgentOutput(BaseModel):
    assets_discovered: int
    summary: str


RECON_AGENT_DEFINITION = AgentDefinition(
    agent_type=models.AgentType.RECON,
    allowed_capabilities=frozenset({"dns_resolution", "http_probe"}),
    system_prompt=(
        "You are the Recon Agent for an authorized security assessment "
        "(docs/agents/recon-agent.md). Map the in-scope attack surface "
        "using only the capabilities you have been given: dns_resolution "
        "and http_probe. If the assessment context gives an entry_point URL, "
        "start there and use its exact scheme, host and port. Sequence your "
        "work based on what you learn — "
        "e.g. resolve a host before probing HTTP on it. You are strictly "
        "read-only and must never request a capability outside your "
        "toolset. When you have mapped what is achievable, finish with a "
        "summary."
    ),
    output_schema=ReconAgentOutput,
    max_turns=20,
    capability_requests={
        "dns_resolution": '{"hostname": "<an in-scope hostname>"}',
        "http_probe": '{"url": "<http(s) URL on an in-scope host; start from entry_point>"}',
    },
)


_MAX_CRAWLS_PER_RUN = 2  # e.g. the http and the https origin


class WebCrawlBudget:
    """One crawl per origin and two per recon run: the model has 20 turns, and
    each crawl is already up to `web_crawl.MAX_PAGES` requests."""

    def __init__(self) -> None:
        self._origins: set[tuple[str, str, int]] = set()

    def __call__(self, capability: str, request: dict[str, Any]) -> str | None:
        if capability != "web_crawl":
            return None
        url = parse_http_url(request["url"], allow_query=False)
        origin = (url.scheme, url.host, url.port)
        if origin in self._origins:
            return "this origin has already been crawled in this run."
        if len(self._origins) >= _MAX_CRAWLS_PER_RUN:
            return "no more crawls are allowed in this run."
        self._origins.add(origin)
        return None


def recon_definition(scan_mode: models.ScanMode) -> AgentDefinition:
    """Port discovery and the web crawl are offered only in `deep` scans
    (ADR-027, ADR-031). The Tool Registry's intrusiveness ceiling refuses them
    elsewhere regardless."""
    if scan_mode is not models.ScanMode.DEEP:
        return RECON_AGENT_DEFINITION
    base = RECON_AGENT_DEFINITION
    return replace(
        base,
        allowed_capabilities=base.allowed_capabilities | {"port_scan", "web_crawl"},
        system_prompt=(
            base.system_prompt.replace(
                "dns_resolution and http_probe.",
                "dns_resolution, http_probe, port_scan and web_crawl.",
            )
            + " This is a deep scan: use port_scan once per in-scope host, listing only "
            "ports that the scope names. Use web_crawl once from the entry_point to find "
            "linked pages. Neither can reach loopback addresses."
        ),
        capability_requests={
            **base.capability_requests,
            "port_scan": '{"host": "<an in-scope host>", "ports": "<in-scope ports, e.g. 80,443>"}',
            "web_crawl": '{"url": "<the entry_point or an in-scope http(s) URL, no query>"}',
        },
    )


def _normalize_web_crawl(
    session: Session, assessment: models.Assessment, request: dict[str, Any], result: ParsedResult
) -> None:
    crawl = {key: result.data[key] for key in ("skipped", "capped", "not_fetched", "truncated")}
    for position, found in enumerate(result.data["endpoints"]):
        url = found["url"]
        known = session.scalar(
            select(models.Asset.id).where(
                models.Asset.assessment_id == assessment.id,
                models.Asset.asset_type == models.AssetType.ENDPOINT,
                models.Asset.canonical_key == url,
            )
        )
        asset = get_or_create_asset(
            session,
            assessment_id=assessment.id,
            asset_type=models.AssetType.ENDPOINT,
            canonical_key=url,
            # `discovered_by` only on a new asset: it limits what is scanned further.
            attributes={}
            if known
            else {"status_code": found["status_code"], "discovered_by": "web_crawl"},
        )
        write_observation(
            session,
            observation_type=models.ObservationType.ENDPOINT_DISCOVERED,
            source="web_crawl",
            asset=asset,
            tool_execution_id=result.tool_execution_id,
            confidence=1.0,
            # The entry page (always first) carries what the crawl left out.
            data={**found, "crawl": crawl} if position == 0 else dict(found),
        )


def _normalize_port_scan(
    session: Session, assessment: models.Assessment, request: dict[str, Any], result: ParsedResult
) -> None:
    host = request["host"]
    get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.HOST,
        canonical_key=host,
        attributes={},
    )
    for found in result.data["open_ports"]:
        asset = get_or_create_asset(
            session,
            assessment_id=assessment.id,
            asset_type=models.AssetType.PORT,
            canonical_key=f"{host}:{found['port']}",
            attributes={"protocol": found["protocol"], "service_guess": found["service_guess"]},
        )
        write_observation(
            session,
            observation_type=models.ObservationType.PORT_DISCOVERED,
            source="port_scan",
            asset=asset,
            tool_execution_id=result.tool_execution_id,
            confidence=1.0,
            data={**found, "address": result.data["address"]},
        )


def _normalize_dns_resolution(
    session: Session, assessment: models.Assessment, request: dict[str, Any], result: ParsedResult
) -> None:
    hostname = request["hostname"]
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.HOST,
        canonical_key=hostname,
        attributes={"resolved_addresses": result.data["addresses"]},
    )
    write_observation(
        session,
        observation_type=models.ObservationType.HOST_DISCOVERED,
        source="dns_resolution",
        asset=asset,
        tool_execution_id=result.tool_execution_id,
        confidence=1.0,
        data={"addresses": result.data["addresses"]},
    )


def _normalize_http_probe(
    session: Session, assessment: models.Assessment, request: dict[str, Any], result: ParsedResult
) -> None:
    url = request["url"]
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key=url,
        attributes={
            "status_code": result.data.get("status_code"),
            "pinned_ip": result.data.get("pinned_ip"),
        },
    )
    write_observation(
        session,
        observation_type=models.ObservationType.ENDPOINT_DISCOVERED,
        source="http_probe",
        asset=asset,
        tool_execution_id=result.tool_execution_id,
        confidence=1.0,
        data={
            "url": url,
            "status_code": result.data.get("status_code"),
            "headers": result.data.get("headers"),
        },
    )
    _record_fingerprints(session, assessment, url, result)


def _record_fingerprints(
    session: Session, assessment: models.Assessment, url: str, result: ParsedResult
) -> None:
    """Announced software versions (docs/security/version-cve-matching.md
    section 4.1). Observations only: Recon creates no finding."""
    found = fingerprint(result.data.get("header_values", {}))
    if not found:
        return
    probed = parse_http_url(url, allow_query=True)
    host = f"[{probed.host}]" if ":" in probed.host else probed.host
    service = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key=f"{probed.scheme}://{host}:{probed.port}",
        attributes={},
    )
    # The per-response cap again, across every probe of this service.
    versions = {
        (seen.data["product"], seen.data["version"])
        for seen in session.scalars(
            select(models.Observation).where(
                models.Observation.asset_id == service.id,
                models.Observation.type == models.ObservationType.TECHNOLOGY_DISCOVERED,
                models.Observation.source == "http_probe",
            )
        )
    }
    for item in found:
        if (item.product, item.version) not in versions:
            if sum(p == item.product for p, _ in versions) >= MAX_VERSIONS_PER_PRODUCT:
                continue
            versions.add((item.product, item.version))
        write_observation(
            session,
            observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
            source="http_probe",
            asset=service,
            tool_execution_id=result.tool_execution_id,
            confidence=1.0,
            # The exact URL: the asset key has no path, and another path can
            # answer with a different banner.
            data={"url": url, **asdict(item)},
        )


def build_recon_normalizer() -> ObservationNormalizer:
    normalizer = ObservationNormalizer()
    normalizer.register("dns_resolution", _normalize_dns_resolution)
    normalizer.register("http_probe", _normalize_http_probe)
    normalizer.register("port_scan", _normalize_port_scan)
    normalizer.register("web_crawl", _normalize_web_crawl)
    return normalizer


def run_recon_agent(
    session: Session,
    *,
    llm_provider: LLMProvider,
    tool_registry: ToolRegistry,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
) -> AgentRunResult:
    normalizer = build_recon_normalizer()

    def on_tool_result(capability: str, request: dict[str, Any], result: ParsedResult) -> None:
        normalizer.normalize(session, assessment, capability, request, result)

    rules = assessment.authorization.scope_rules
    agent_session = AgentSession(
        session,
        definition=recon_definition(assessment.scan_mode),
        llm_provider=llm_provider,
        tool_registry=tool_registry,
        assessment=assessment,
        agent_run=agent_run,
        on_tool_result=on_tool_result,
        request_guard=WebCrawlBudget(),
        task_context={
            "target": assessment.target.name,
            # The operator-configured, validated starting URL (None for targets
            # that predate the field). Exact scheme/host/port to begin with —
            # never infer a port from the target name. It grants nothing: the
            # Scope Guard still checks every call against the scope below.
            "entry_point": assessment.target.entry_point,
            # `ports` absent = the web defaults (80, 443) for an in-scope rule; an
            # excluded rule without `ports` is excluded on every port.
            "in_scope": [
                {"type": r.rule_type, "pattern": r.pattern, "ports": r.ports or "80,443"}
                for r in rules
                if not r.is_exclusion
            ],
            "excluded": [
                {"type": r.rule_type, "pattern": r.pattern, "ports": r.ports or "all"}
                for r in rules
                if r.is_exclusion
            ],
            "scan_mode": assessment.scan_mode.value,
        },
    )
    return agent_session.run()

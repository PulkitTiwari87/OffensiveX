"""The deterministic graph-construction engine + bounded path search —
Phase 12.

docs/roadmap/architecture-risks.md risk #9 warns against building rules
for all nine relationship types (docs/data/attack-graph.md) before the
engine itself is proven: "P12 ships with the minimal rule set that makes
the vertical slice's one finding class produce one correct edge." This
module shipped with one curated header rule, for the first finding class
(missing security headers, Phase 8) — specifically the
X-Frame-Options case, because it is the one of the three checked headers
with a plausible, honestly-describable escalation (clickjacking can
coerce an already-authenticated victim into performing an action). The
other two checked headers (Strict-Transport-Security,
X-Content-Type-Options) deliberately have no rule yet — they are real
hardening gaps but do not, on their own, grant reachable access the way
this project's attack graph models it. A rule is added when a finding/
asset class actually justifies it, never speculatively (CLAUDE.md
section 20).

Rules v2 (docs/security/version-cve-matching.md section 4.7) adds CVE
version matches: an edge only when the source, the CVSS v3 vector (network,
no login, no user action, confidentiality or integrity impact) and the CWE
all qualify. A rule has its own match condition and confidence floor.
Edges are one hop from the entry node; no chains are derived.

Evidence level follows docs/security/attack-path-analysis.md's four-level
model directly from the causing `Finding`'s status: `CONFIRMED` (only
ever reached via the Validation Agent's checked outcome or an explicit
analyst override, Phase 10) maps to `verified`; a `SUSPECTED`/
`INVESTIGATING` finding at or above its rule's confidence floor maps to
`potential` ("well-evidenced suspected findings," per
docs/agents/attack-graph-agent.md); `REJECTED` or low-confidence findings
produce no edge at all. No rule here ever produces `observed` or
`inferred` — this engine has no asset-relationship data (e.g. real IAM
trust edges) to derive those from yet; claiming otherwise would be
exactly the fabrication Guardrail.md section 3 forbids.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.db import models

ENTRY_ACCESS_LEVEL = "unauthenticated_access"
RULES_VERSION = "v2"

# Confidence floor for a non-CONFIRMED finding to still produce a
# "potential" edge. No document specifies an exact number; 0.8 is the
# smallest reasonable reading of "well-evidenced" (docs/agents/
# attack-graph-agent.md) for deterministic header checks.
_HEADER_CONFIDENCE_FLOOR = 0.8
# CVE version matches carry 0.5, or 0.3 with a distribution marker
# (docs/security/version-cve-matching.md section 4.7).
_CVE_CONFIDENCE_FLOOR = 0.3

_EVIDENCE_RANK: dict[models.EvidenceLevel, int] = {
    models.EvidenceLevel.POTENTIAL: 0,
    models.EvidenceLevel.INFERRED: 1,
    models.EvidenceLevel.OBSERVED: 2,
    models.EvidenceLevel.VERIFIED: 3,
}


# The eight CVSS v3.x base metrics and their legal values.
_BASE_METRICS = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "NLH",
    "I": "NLH",
    "A": "NLH",
}
# Temporal and environmental metrics: legal in a vector, ignored by the rule.
_OTHER_METRICS = frozenset(
    ("E", "RL", "RC", "CR", "IR", "AR") + ("MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA")
)

_ACCESS_LEVEL_BY_CWE = {
    "CWE-77": "code_execution",
    "CWE-78": "code_execution",
    "CWE-94": "code_execution",
    "CWE-502": "code_execution",
    "CWE-89": "data_access",
    "CWE-22": "file_access",
    "CWE-287": "authentication_bypass",
    "CWE-306": "authentication_bypass",
    "CWE-918": "internal_request",
}


@dataclass(frozen=True)
class AttackGraphRule:
    rule_id: str
    matches: Callable[[models.Finding], bool]
    relationship: models.AttackRelationship
    target_access_level: str
    confidence_floor: float
    # ATT&CK technique ids, only where one has been verified for the rule.
    mitre_attack: tuple[str, ...] = ()


def _parse_cvss3(vector: str | None) -> dict[str, str] | None:
    """The metrics of a well-formed CVSS v3.x vector, else None."""
    prefix, _, body = (vector or "").partition("/")
    if prefix not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        if not re.fullmatch(r"[A-Z]+:[A-Z]+", part):
            return None
        key, value = part.split(":")
        if key in metrics or (key not in _BASE_METRICS and key not in _OTHER_METRICS):
            return None
        metrics[key] = value
    for key, legal in _BASE_METRICS.items():
        value = metrics.get(key, "")
        if len(value) != 1 or value not in legal:
            return None
    return metrics


def _remotely_reachable(vector: str | None) -> bool:
    """Network, no login, no user action, and reads or changes something."""
    metrics = _parse_cvss3(vector)
    return (
        metrics is not None
        and (metrics["AV"], metrics["PR"], metrics["UI"]) == ("N", "N", "N")
        and (metrics["C"] != "N" or metrics["I"] != "N")
    )


def _cve_rule(access_level: str) -> AttackGraphRule:
    def matches(finding: models.Finding) -> bool:
        return (
            finding.source == "cve_version_match"
            and _ACCESS_LEVEL_BY_CWE.get(finding.cwe or "") == access_level
            and _remotely_reachable(finding.cvss_vector)
        )

    return AttackGraphRule(
        rule_id=f"cve-network-unauth-{access_level.replace('_', '-')}-v1",
        matches=matches,
        relationship=models.AttackRelationship.EXPLOITS,
        target_access_level=access_level,
        confidence_floor=_CVE_CONFIDENCE_FLOOR,
        # T1190 "Exploit Public-Facing Application":
        # https://attack.mitre.org/techniques/T1190/
        mitre_attack=("T1190",),
    )


RULES: list[AttackGraphRule] = [
    AttackGraphRule(
        rule_id="missing-x-frame-options-clickjacking-v1",
        matches=lambda finding: finding.affected_component == "X-Frame-Options",
        relationship=models.AttackRelationship.EXPLOITS,
        target_access_level="clickjacking_assisted_action",
        confidence_floor=_HEADER_CONFIDENCE_FLOOR,
    ),
    *(_cve_rule(level) for level in dict.fromkeys(_ACCESS_LEVEL_BY_CWE.values())),
]


def _rule_for(finding: models.Finding) -> AttackGraphRule | None:
    return next((rule for rule in RULES if rule.matches(finding)), None)


def mitre_attack_for(rule_id: str | None) -> list[str]:
    """Empty for an unmapped, unknown or retired rule."""
    return next((list(rule.mitre_attack) for rule in RULES if rule.rule_id == rule_id), [])


def _evidence_level_for_finding(
    finding: models.Finding, confidence_floor: float = _HEADER_CONFIDENCE_FLOOR
) -> models.EvidenceLevel | None:
    if finding.status is models.FindingStatus.CONFIRMED:
        return models.EvidenceLevel.VERIFIED
    if (
        finding.status in (models.FindingStatus.SUSPECTED, models.FindingStatus.INVESTIGATING)
        and finding.confidence >= confidence_floor
    ):
        return models.EvidenceLevel.POTENTIAL
    return None  # REJECTED, DISCOVERED, or below the confidence floor


def _get_or_create_node(
    session: Session, *, assessment_id: UUID, asset_id: UUID, access_level: str
) -> models.AttackNode:
    existing = session.scalar(
        select(models.AttackNode).where(
            models.AttackNode.assessment_id == assessment_id,
            models.AttackNode.asset_id == asset_id,
            models.AttackNode.access_level == access_level,
        )
    )
    if existing is not None:
        return existing
    node = models.AttackNode(
        assessment_id=assessment_id, asset_id=asset_id, access_level=access_level
    )
    session.add(node)
    session.flush()
    return node


def _get_or_create_edge(
    session: Session,
    *,
    src_node_id: UUID,
    dst_node_id: UUID,
    relationship_type: models.AttackRelationship,
    cause_id: UUID,
    rule_id: str,
    evidence_level: models.EvidenceLevel,
) -> models.AttackEdge:
    existing = session.scalar(
        select(models.AttackEdge).where(
            models.AttackEdge.src_node_id == src_node_id,
            models.AttackEdge.dst_node_id == dst_node_id,
            models.AttackEdge.cause_id == cause_id,
        )
    )
    if existing is not None:
        # The causing finding's status may have changed (e.g. DISCOVERED
        # -> CONFIRMED) since the last build pass — refresh, don't
        # duplicate.
        existing.evidence_level = evidence_level
        existing.rule_id = rule_id
        session.flush()
        return existing
    edge = models.AttackEdge(
        src_node_id=src_node_id,
        dst_node_id=dst_node_id,
        relationship_type=relationship_type,
        cause_type=models.AttackEdgeCauseType.FINDING,
        cause_id=cause_id,
        rule_id=rule_id,
        evidence_level=evidence_level,
    )
    session.add(edge)
    session.flush()
    return edge


def build_attack_graph(session: Session, assessment: models.Assessment) -> list[models.AttackEdge]:
    """Deterministic: the same findings always produce the same edges.
    Idempotent: re-running adds or refreshes edges, and removes any whose
    finding no longer qualifies (risk scoring counts every edge it finds)."""
    findings = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    ).all()

    edges: list[models.AttackEdge] = []
    for finding in findings:
        rule = _rule_for(finding)
        if rule is None:
            continue
        evidence_level = _evidence_level_for_finding(finding, rule.confidence_floor)
        if evidence_level is None:
            continue

        entry_node = _get_or_create_node(
            session,
            assessment_id=assessment.id,
            asset_id=finding.asset_id,
            access_level=ENTRY_ACCESS_LEVEL,
        )
        target_node = _get_or_create_node(
            session,
            assessment_id=assessment.id,
            asset_id=finding.asset_id,
            access_level=rule.target_access_level,
        )
        edge = _get_or_create_edge(
            session,
            src_node_id=entry_node.id,
            dst_node_id=target_node.id,
            relationship_type=rule.relationship,
            cause_id=finding.id,
            rule_id=rule.rule_id,
            evidence_level=evidence_level,
        )
        edges.append(edge)

    kept = {edge.id for edge in edges}
    for stale in session.scalars(
        select(models.AttackEdge)
        .join(models.AttackNode, models.AttackEdge.src_node_id == models.AttackNode.id)
        .where(
            models.AttackNode.assessment_id == assessment.id,
            models.AttackEdge.cause_type == models.AttackEdgeCauseType.FINDING,
        )
    ):
        if stale.id not in kept:
            session.delete(stale)
    session.flush()
    return edges


def find_attack_paths(
    session: Session,
    assessment: models.Assessment,
    *,
    max_depth: int = 5,
    rules_version: str = RULES_VERSION,
) -> list[models.AttackPath]:
    """Bounded reachability search from every entry node
    (`access_level == ENTRY_ACCESS_LEVEL`) to every node reachable within
    `max_depth` hops, per docs/security/attack-path-analysis.md: "If an
    attacker compromises this component, what can they reach next?"

    Recomputed every pass, not incrementally maintained — "a path is a
    query result, not independently mutable state" (Phase 1's
    `AttackPath` docstring) — so existing rows for this assessment are
    replaced, not appended to.
    """
    nodes = session.scalars(
        select(models.AttackNode).where(models.AttackNode.assessment_id == assessment.id)
    ).all()
    node_ids = {node.id for node in nodes}
    edges = session.scalars(
        select(models.AttackEdge).where(models.AttackEdge.src_node_id.in_(node_ids))
    ).all()

    adjacency: dict[UUID, list[models.AttackEdge]] = {}
    for edge in edges:
        adjacency.setdefault(edge.src_node_id, []).append(edge)

    entry_nodes = [node for node in nodes if node.access_level == ENTRY_ACCESS_LEVEL]

    discovered: list[tuple[UUID, UUID, list[models.AttackEdge]]] = []
    for entry in entry_nodes:
        stack: list[tuple[UUID, list[models.AttackEdge], frozenset[UUID]]] = [
            (entry.id, [], frozenset({entry.id}))
        ]
        while stack:
            current_id, path_edges, visited = stack.pop()
            if len(path_edges) >= max_depth:
                continue
            for edge in adjacency.get(current_id, []):
                if edge.dst_node_id in visited:
                    continue  # no cycles in a bounded search
                new_path_edges = [*path_edges, edge]
                new_visited = visited | {edge.dst_node_id}
                discovered.append((entry.id, edge.dst_node_id, new_path_edges))
                stack.append((edge.dst_node_id, new_path_edges, new_visited))

    session.query(models.AttackPath).filter_by(assessment_id=assessment.id).delete()
    session.flush()

    result: list[models.AttackPath] = []
    for entry_id, target_id, path_edges in discovered:
        weakest = min(path_edges, key=lambda e: _EVIDENCE_RANK[e.evidence_level])
        attack_path = models.AttackPath(
            assessment_id=assessment.id,
            entry_node_id=entry_id,
            target_node_id=target_id,
            edge_ids=[str(edge.id) for edge in path_edges],
            evidence_level=weakest.evidence_level,
            rules_version=rules_version,
        )
        session.add(attack_path)
        result.append(attack_path)
    session.flush()
    return result

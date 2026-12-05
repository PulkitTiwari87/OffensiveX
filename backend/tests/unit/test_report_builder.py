"""Unit tests for report rendering/grounding — no DB (Phase 14)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from offensivex.reporting.builder import (
    ExecutiveSummaryOutput,
    UngroundedCitationError,
    _bounded_prompt,
    _escape_markdown,
    generate_executive_summary,
    render_markdown,
)


class _ScriptedProvider:
    name = "scripted"

    def __init__(self, output: ExecutiveSummaryOutput) -> None:
        self._output = output

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        return self._output


def _data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "assessment_id": "a1",
        "scope": {"target_name": "t", "scope_rules": []},
        "attack_surface": [],
        "findings": [],
        "confirmed_vulnerabilities": [],
        "evidence": [{"id": "e1", "finding_id": "f1", "kind": "validation_result", "excerpt": "x"}],
        "attack_paths": [],
        "risk_analysis": {"band_counts": {"high": 0}},
        "remediation": [],
        "technical_appendix": {"risk_model_version": "v1", "agent_run_ids": []},
        "executive_summary": None,
    }
    data.update(overrides)
    return data


def test_escape_markdown_neutralizes_formatting_characters() -> None:
    escaped = _escape_markdown("# [click](http://evil) `x` *b*")
    for ch in "#[]()`*":
        assert f"\\{ch}" in escaped


def test_untrusted_finding_title_cannot_inject_markdown() -> None:
    data = _data(
        findings=[
            {
                "id": "f1",
                "title": "# Injected heading",
                "status": "confirmed",
                "severity": "medium",
                "risk_score": 1.0,
            }
        ]
    )
    md = render_markdown(data)
    assert "\n## Injected" not in md
    assert "\\# Injected heading" in md


def test_evidence_excerpt_with_code_fence_cannot_break_out() -> None:
    data = _data(
        evidence=[{"id": "e1", "kind": "x", "excerpt": "```\n# Owned\n<script>x</script>"}]
    )
    md = render_markdown(data)
    # Every excerpt line is indented as a code block, so none starts a heading.
    assert "\n# Owned" not in md
    assert "    # Owned" in md


def test_executive_summary_is_labeled_ai_generated() -> None:
    provider = _ScriptedProvider(ExecutiveSummaryOutput(summary="ok", cited_evidence_ids=["e1"]))
    summary = generate_executive_summary(provider, _data())  # type: ignore[arg-type]
    assert summary["ai_generated"] is True
    md = render_markdown(_data(executive_summary=summary))
    assert "## Executive Summary (AI-generated)" in md


def test_ungrounded_citation_is_rejected() -> None:
    provider = _ScriptedProvider(
        ExecutiveSummaryOutput(summary="claim", cited_evidence_ids=["does-not-exist"])
    )
    with pytest.raises(UngroundedCitationError):
        generate_executive_summary(provider, _data())  # type: ignore[arg-type]


def test_no_summary_section_without_a_provider() -> None:
    assert "Executive Summary" not in render_markdown(_data())


def test_summary_digest_keeps_the_strongest_attack_paths() -> None:
    weak = [{"evidence_level": "potential", "edge_count": 1}] * 80
    paths = [*weak, {"evidence_level": "observed", "edge_count": 2}]
    paths.append({"evidence_level": "verified", "edge_count": 3})
    data = _data(attack_paths=paths, findings=[])

    prompt, _ = _bounded_prompt(data, 60_000)

    body = prompt.split("<untrusted_data>\n", 1)[1].rsplit("\n</untrusted_data>", 1)[0]
    kept = [path["evidence_level"] for path in json.loads(body)["attack_paths"]]
    assert kept[:2] == ["verified", "observed"]


@pytest.mark.parametrize("title", ["Findings", "Attack Paths"])
def test_an_empty_section_after_a_partial_scan_is_not_a_clean_result(title: str) -> None:
    coverage = {
        "assessment_status": "completed_with_errors",
        "failed_stages": [{"agent": "recon", "error": "synthetic\n## Injected"}],
        "not_checked": ["http://synthetic.test nginx version unknown: version unknown"],
    }

    md = render_markdown(_data(coverage=coverage))

    section = md.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]
    assert "not a clean result" in section
    assert _escape_markdown("completed_with_errors") in section
    assert "Failed stage: recon" in section and "synthetic" in section
    assert "Not checked: http://synthetic" in section
    assert "\n## Injected" not in md


def test_the_coverage_section_is_always_rendered() -> None:
    empty = render_markdown(_data()).split("## Coverage\n", 1)[1].split("\n## ", 1)[0]
    assert "Unsuccessful tool executions: none recorded" in empty
    assert "Crawl gaps: none recorded" in empty

    coverage = {
        "unsuccessful_tool_executions": [
            {"capability": "web_crawl", "status": "killed", "count": 2}
        ],
        "crawl_gaps": [
            {
                "url": "http://synthetic.test/# not a heading",
                "skipped": {"state_changing": 3},
                "capped": 4,
                "not_fetched": 5,
                "truncated": 6,
            }
        ],
    }
    findings = [
        {"id": "f1", "title": "t", "status": "confirmed", "severity": "low", "risk_score": 1.0}
    ]
    md = render_markdown(_data(coverage=coverage, findings=findings))

    section = md.split("## Coverage\n", 1)[1].split("\n## ", 1)[0]
    assert _escape_markdown("web_crawl: killed x2") in section
    assert _escape_markdown("state_changing 3") in section
    for part in ("capped 4", "not fetched 5", "truncated 6"):
        assert part in section
    assert "\\# not a heading" in section


def test_an_empty_section_without_recorded_gaps_is_still_not_a_clean_result() -> None:
    md = render_markdown(_data())
    section = md.split("## Findings\n", 1)[1].split("\n## ", 1)[0]
    assert "not a clean result" in section
    assert "Failed stages: none recorded" in section


def test_cloud_coverage_notes_are_escaped_on_one_line() -> None:
    md = render_markdown(_data(coverage={"cloud_scan": ["<b>arn\n## Findings *x*"]}))

    section = md.split("## Coverage\n", 1)[1].split("\n## ", 1)[0]
    assert "- Cloud scan: " + _escape_markdown("<b>arn ## Findings *x*") in section


@pytest.mark.parametrize("key", ["cloud_scan", "code_scan"])
def test_empty_sections_never_claim_nothing_went_unchecked_beside_scan_notes(key: str) -> None:
    md = render_markdown(_data(coverage={key: ["synthetic: one thing was not checked"]}))

    for heading in ("Findings", "Attack Paths"):
        section = md.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
        assert "none recorded; only what" not in section
        assert "Not checked items: none" not in section
        assert "were not, or may not have been, checked; see ## Coverage" in section


@pytest.mark.parametrize(
    "status", ["completed", "completed_with_errors", "failed", "cancelled", "running", None]
)
def test_only_a_completed_assessment_may_say_nothing_went_unchecked(status: str | None) -> None:
    md = render_markdown(_data(coverage={"assessment_status": status}))

    section = md.split("## Findings\n", 1)[1].split("\n## ", 1)[0]
    assert ("Not checked items: none recorded" in section) is (status == "completed")
    assert ("may not have been, checked; see ## Coverage" in section) is (status != "completed")

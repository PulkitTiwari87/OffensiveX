"""Golden files for the Markdown report (implementation-blueprint.md, P14).

The input is a fixed `report_data` dict full of hostile target text, so the
expected file shows exactly how each string is escaped. After an intended
change, rewrite the files with `OFFENSIVEX_UPDATE_GOLDEN=1` and review the diff.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from offensivex.reporting.builder import render_markdown

GOLDEN = Path(__file__).parent / "golden"
HOSTILE = (
    "<script>alert(1)</script> [x](http://evil.invalid) **bold** `tick` | pipe\n# heading\n===\n~~~"
)


def full_report() -> dict[str, Any]:
    return {
        "assessment_id": "00000000-0000-0000-0000-000000000001",
        "executive_summary": {"text": f"One confirmed issue. {HOSTILE}", "ai_generated": True},
        "ai_summary": {"status": "generated"},
        "scope": {
            "target_name": f"lab {HOSTILE}",
            "entry_point": "http://lab.example.test:8443/",
            "scope_rules": [
                {
                    "rule_type": "domain",
                    "pattern": "lab.example.test",
                    "is_exclusion": False,
                    "ports": "8443",
                    "regions": None,
                },
                {
                    "rule_type": "url_prefix",
                    "pattern": f"http://lab.example.test/{HOSTILE}",
                    "is_exclusion": True,
                    "ports": None,
                    "regions": None,
                },
            ],
        },
        "attack_surface": [
            {
                "asset_type": "endpoint",
                "canonical_key": f"http://lab.example.test/{HOSTILE}",
                "scope_state": "in_scope",
            }
        ],
        "technologies": [],
        "cve_data": None,
        "coverage": {
            "unsuccessful_tool_executions": [
                {"capability": "http_probe", "status": "killed", "count": 2}
            ],
            "crawl_gaps": [],
            "code_scan": [],
            "cloud_scan": [],
            "assessment_status": "completed_with_errors",
            "failed_stages": [{"agent": "recon", "error": HOSTILE}],
            "not_checked": [],
        },
        "package_inventory": [],
        "findings": [
            {
                "id": "f-1",
                "title": f"Missing security header: X-Frame-Options {HOSTILE}",
                "severity": "medium",
                "status": "confirmed",
                "status_note": None,
                "risk_score": 3.75,
                "cve": None,
                "cwe": None,
                "cvss_score": None,
                "cvss_vector": None,
                "exploit": None,
                "caveat": None,
            }
        ],
        "confirmed_vulnerabilities": ["f-1"],
        "confirmed_vulnerabilities_note": None,
        "evidence": [{"id": "e-1", "kind": "validation_result", "excerpt": f"```\n{HOSTILE}\n```"}],
        "attack_paths": [{"id": "p-1", "evidence_level": "verified"}],
        "risk_analysis": {
            "band_counts": {"critical": 0, "high": 0, "medium": 0, "low": 1},
            "exploit_data": [],
        },
        "remediation": [
            {
                "affected_component": "X-Frame-Options",
                "advice": "Set the X-Frame-Options response header.",
            },
            {"affected_component": HOSTILE, "advice": "Fixed advice."},
        ],
        "remediation_note": None,
        "technical_appendix": {"risk_model_version": "risk_model_v2", "agent_run_ids": ["a", "b"]},
    }


def empty_report() -> dict[str, Any]:
    data = full_report()
    data.update(
        executive_summary=None,
        ai_summary={"status": "failed"},
        findings=[],
        confirmed_vulnerabilities=[],
        evidence=[],
        attack_paths=[],
        remediation=[],
    )
    return data


@pytest.mark.parametrize(
    ("name", "build"), [("report_full.md", full_report), ("report_empty.md", empty_report)]
)
def test_markdown_matches_the_golden_file(name: str, build: Any) -> None:
    rendered = render_markdown(build())
    path = GOLDEN / name
    if os.environ.get("OFFENSIVEX_UPDATE_GOLDEN") == "1":
        GOLDEN.mkdir(exist_ok=True)
        path.write_bytes(rendered.encode("utf-8"))

    assert rendered == path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def test_the_golden_file_holds_no_live_markup() -> None:
    """Outside indented code blocks, no hostile string survives unescaped."""
    text = (GOLDEN / "report_full.md").read_bytes().decode("utf-8").replace("\r\n", "\n")
    prose = "\n".join(line for line in text.split("\n") if not line.startswith("    "))

    assert "<script>" not in prose
    assert "](http://evil.invalid)" not in prose
    assert "\n# heading" not in prose
    # Neither can turn a line above into a heading or open a fence over what follows.
    assert not any(line.startswith(("===", "~~~")) for line in prose.split("\n"))

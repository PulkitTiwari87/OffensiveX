"""CVE findings in the report and the AI summary prompt
(docs/security/version-cve-matching.md sections 4.4, 4.9). No DB.

All CVE ids, scores and descriptions here are synthetic.
"""

from __future__ import annotations

import json
from typing import Any

from offensivex.reporting.builder import (
    CVE_CAVEAT,
    ExecutiveSummaryOutput,
    caveat_for,
    generate_executive_summary,
    render_markdown,
)

SECRET = "SYNTHETIC-DESCRIPTION-SENTINEL"
CAP = 8000


class _Recorder:
    name = "scripted"

    def __init__(self, cited: list[str]) -> None:
        self.cited = cited
        self.prompts: list[str] = []

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        self.prompts.append(prompt)
        return ExecutiveSummaryOutput(summary="ok", cited_evidence_ids=self.cited)


def _finding(index: int, **over: Any) -> dict[str, Any]:
    finding = {
        "id": f"f{index}",
        "title": f"CVE-2099-{index:04d} (nginx 1.18.0) " + "x" * 250,
        "severity": "critical",
        "status": "suspected",
        "confidence": 0.5,
        "source": "cve_version_match",
        "affected_component": f"CVE-2099-{index:04d} (nginx 1.18.0)",
        "risk_score": 2.88,
        "risk_band": "low",
        "cve": f"CVE-2099-{index:04d}",
        "cwe": "CWE-94",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N",
        "caveat": CVE_CAVEAT,
        # Not a report field; present to prove the digest never copies it.
        "description": SECRET,
    }
    finding.update(over)
    return finding


def _many(count: int) -> dict[str, Any]:
    header = _finding(
        count,
        id="header",
        title="Missing security header: X-Frame-Options",
        source="security_header_scan",
        status="confirmed",
        severity="medium",
        cve=None,
        caveat=None,
    )
    findings = [_finding(i) for i in range(count)] + [header]
    return {
        "assessment_id": "a1",
        "scope": {"target_name": "t", "scope_rules": []},
        "attack_surface": [],
        "findings": findings,
        "confirmed_vulnerabilities": ["header"],
        "evidence": [
            {"id": f"e-{f['id']}", "finding_id": f["id"], "kind": "header", "excerpt": "y" * 900}
            for f in findings
        ],
        "attack_paths": [{"evidence_level": "potential", "edge_count": 1}] * count,
        "risk_analysis": {"band_counts": {"low": count}},
        "remediation": [],
        "technical_appendix": {"risk_model_version": "v1", "agent_run_ids": []},
        "executive_summary": None,
    }


def _digest(prompt: str) -> dict[str, Any]:
    body = prompt.split("<untrusted_data>\n", 1)[1].rsplit("\n</untrusted_data>", 1)[0]
    parsed: dict[str, Any] = json.loads(body)
    return parsed


def test_a_large_match_count_stays_under_the_cap_and_says_what_was_left_out() -> None:
    data = _many(1200)
    model = _Recorder(["e-header"])

    summary = generate_executive_summary(model, data, max_prompt_chars=CAP)  # type: ignore[arg-type]

    (prompt,) = model.prompts
    assert len(prompt) <= CAP
    assert SECRET not in prompt
    digest = _digest(prompt)
    # The confirmed header finding is not crowded out by 1200 leads.
    assert digest["findings"][0]["finding_id"] == "header"
    assert digest["evidence"][0]["evidence_id"] == "e-header"
    omitted = digest["omitted_from_digest"]
    assert omitted["findings"] == 1201 - len(digest["findings"]) > 0
    assert omitted["evidence"] == 1201 - len(digest["evidence"]) > 0
    assert omitted["attack_paths"] == 1200 - len(digest["attack_paths"]) > 0
    assert summary["omitted"] == omitted
    assert summary["cited_evidence_ids"] == ["e-header"]


def test_the_default_cap_also_holds_with_a_large_match_count() -> None:
    model = _Recorder(["e-header"])
    generate_executive_summary(model, _many(3000))  # type: ignore[arg-type]
    assert len(model.prompts[0]) <= 60000


def test_the_digest_marks_version_matches_as_unconfirmed() -> None:
    model = _Recorder(["e-header"])
    generate_executive_summary(model, _many(2))  # type: ignore[arg-type]
    digest = _digest(model.prompts[0])
    assert digest["version_match_note"] == CVE_CAVEAT
    assert {f["source"] for f in digest["findings"]} == {
        "cve_version_match",
        "security_header_scan",
    }
    assert digest["omitted_from_digest"] == {"findings": 0, "evidence": 0, "attack_paths": 0}


def test_caveat_comes_from_the_source_only() -> None:
    assert caveat_for("cve_version_match") == (
        "Version match, unconfirmed: the version is the server's own claim. It can be false, "
        "and distributions often fix flaws without changing it."
    )
    assert caveat_for("security_header_scan") is None


def test_markdown_escapes_every_cve_and_technology_value() -> None:
    hostile = "# [x](http://evil) <b>"
    data = _many(0)
    data["findings"] = [
        _finding(1, title="t", cve=hostile, cwe=hostile, cvss_vector=hostile),
    ]
    data["remediation"] = [{"affected_component": hostile, "advice": "a"}]
    data["technologies"] = [
        {
            "asset": hostile,
            "url": hostile,
            "product": hostile,
            "version": hostile,
            "distro_marker": True,
            "result": "not_checked",
            "reason": hostile,
            "matched": 0,
            "unscored": 0,
            "unchecked": 0,
            "snapshot_sha256": hostile,
        }
    ]
    data["cve_data"] = {"snapshot_sha256": hostile, "imported_at": hostile}

    md = render_markdown(data)

    assert "](http://evil)" not in md
    assert "<b>" not in md
    assert "\n# [x]" not in md


def test_empty_technologies_section_is_not_a_clean_result() -> None:
    md = render_markdown(_many(0))
    section = md.split("## Technologies", 1)[1].split("\n## ", 1)[0]
    assert "None recorded" in section
    assert "not a clean result" in section
    assert "safe" not in section.lower() and "not vulnerable" not in section.lower()

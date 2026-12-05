"""`risk_model_v2` (ADR-030) against the test database: golden values,
monotonicity, the importer's atomic replace, the report and migration 0009.
All CVE ids and exploit data are synthetic."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, delete, inspect, select, text
from sqlalchemy.orm import Session

from offensivex import admin
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.observations.normalizer import get_or_create_asset, get_or_create_finding
from offensivex.reporting.builder import build_report_data, render_markdown
from offensivex.risk.engine import RISK_MODEL_VERSION, compute_risk, score_finding
from tests.integration.test_phase13_risk_engine import _make_assessment
from tests.unit.test_exploit_importer import write_epss, write_kev

pytestmark = pytest.mark.integration

_BACKEND_DIR = Path(__file__).resolve().parents[2]
LISTED = "CVE-2099-0001"
SCORED = "CVE-2099-0002"
ABSENT = "CVE-2099-0003"
NO_DATA_FLAG = "exploit data (neutral: exploit_factor = 1.0)"
NO_KEV_FLAG = "kev (no CISA KEV list imported)"


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch) -> Generator[Session, None, None]:
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, connect_args={"connect_timeout": 2})
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL is not reachable ({exc.__class__.__name__}).")
    # The admin command reads DATABASE_URL: it must hit the database asserted on.
    monkeypatch.setenv("OFFENSIVEX_DATABASE_URL", url)
    with Session(engine) as db:
        db.execute(delete(models.ExploitSnapshot))
        db.commit()
        yield db
        db.rollback()
        db.execute(delete(models.ExploitSnapshot))
        db.commit()
    engine.dispose()


def _finding(
    session: Session,
    cve: str | None,
    *,
    severity: models.FindingSeverity = models.FindingSeverity.MEDIUM,
    level: models.ImpactLevel = models.ImpactLevel.MEDIUM,
) -> models.Finding:
    assessment = _make_assessment(session, criticality=level, exposure=level)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key="http://localhost:1/",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="synthetic",
        severity=severity,
        confidence=1.0,
        source="synthetic",
        affected_component=str(cve),
    )
    finding.cve = cve
    session.flush()
    return finding


def _import(tmp_path: Path, *, kev: list[str] | None = None, epss: list[str] | None = None) -> int:
    args = ["import-exploit-data"]
    if kev is not None:
        args += ["--kev", str(write_kev(tmp_path / "kev.csv", *kev))]
    if epss is not None:
        args += ["--epss", str(write_epss(tmp_path / "epss.csv.gz", *epss))]
    return admin.main(args)


def _snapshots(session: Session) -> dict[str, str]:
    session.rollback()
    return {s.source: s.sha256 for s in session.scalars(select(models.ExploitSnapshot))}


def _audit_ids(session: Session) -> set[object]:
    session.rollback()
    query = select(models.AuditLogEntry.id).where(
        models.AuditLogEntry.action == "exploit_data.import"
    )
    return set(session.scalars(query))


# --- scoring ------------------------------------------------------------------


def test_version_is_v2() -> None:
    assert RISK_MODEL_VERSION == "risk_model_v2"


@pytest.mark.parametrize(
    ("cve", "severity", "expected", "factor"),
    [
        (LISTED, models.FindingSeverity.MEDIUM, 3.75, 1.5),  # 2.5 * 1.5
        (LISTED, models.FindingSeverity.CRITICAL, 7.5, 1.5),  # 5.0 * 1.5
        (LISTED, models.FindingSeverity.LOW, 2.25, 1.5),  # 1.5 * 1.5
        (SCORED, models.FindingSeverity.MEDIUM, 3.5, 1.4),  # 2.5 * (1 + 0.5 * 0.8)
        (SCORED, models.FindingSeverity.CRITICAL, 7.0, 1.4),  # 5.0 * 1.4
        (ABSENT, models.FindingSeverity.MEDIUM, 2.5, 1.0),
        (None, models.FindingSeverity.MEDIUM, 2.5, 1.0),
    ],
)
def test_golden_values(
    session: Session,
    tmp_path: Path,
    cve: str | None,
    severity: models.FindingSeverity,
    expected: float,
    factor: float,
) -> None:
    assert _import(tmp_path, kev=[LISTED], epss=[f"{SCORED},0.8,0.9"]) == 0
    result = compute_risk(session, _finding(session, cve, severity=severity))
    assert result.score == expected
    assert result.breakdown["exploit_factor"] == pytest.approx(factor)
    assert result.breakdown["model_version"] == "risk_model_v2"


def test_score_is_still_clamped_to_ten(session: Session, tmp_path: Path) -> None:
    assert _import(tmp_path, kev=[LISTED]) == 0
    finding = _finding(
        session,
        LISTED,
        severity=models.FindingSeverity.CRITICAL,
        level=models.ImpactLevel.CRITICAL,
    )
    assert compute_risk(session, finding).score == 10.0


def test_breakdown_records_the_data_used(session: Session, tmp_path: Path) -> None:
    assert _import(tmp_path, kev=[LISTED], epss=[f"{SCORED},0.8,0.9", f"{LISTED},0.1,0.2"]) == 0
    hashes = _snapshots(session)

    listed = compute_risk(session, _finding(session, LISTED)).breakdown
    assert (listed["kev"], listed["epss"], listed["exploit_factor"]) == (True, 0.1, 1.5)
    assert NO_DATA_FLAG not in listed["unknowns_defaulted"]
    assert listed["kev_snapshot"]["sha256"] == hashes["kev"]
    assert listed["kev_snapshot"]["imported_at"]
    assert listed["epss_snapshot"]["sha256"] == hashes["epss"]
    assert listed["epss_snapshot"]["score_date"] == "2099-01-02T00:00:00+0000"
    assert listed["epss_snapshot"]["model_version"] == "v2099.01.01"

    scored = compute_risk(session, _finding(session, SCORED)).breakdown
    assert (scored["kev"], scored["epss"]) == (False, 0.8)
    assert NO_DATA_FLAG not in scored["unknowns_defaulted"]

    absent = compute_risk(session, _finding(session, ABSENT)).breakdown
    assert (absent["kev"], absent["epss"], absent["exploit_factor"]) == (False, None, 1.0)
    assert NO_DATA_FLAG in absent["unknowns_defaulted"]

    plain = compute_risk(session, _finding(session, None)).breakdown
    assert (plain["kev"], plain["epss"], plain["exploit_factor"]) == ("unknown", None, 1.0)
    assert (plain["kev_snapshot"], plain["epss_snapshot"]) == (None, None)
    assert NO_DATA_FLAG in plain["unknowns_defaulted"]


def test_nothing_imported_is_unknown_not_false(session: Session) -> None:
    result = compute_risk(session, _finding(session, LISTED))
    assert result.score == 2.5
    assert (result.breakdown["kev"], result.breakdown["epss"]) == ("unknown", None)
    assert {NO_DATA_FLAG, NO_KEV_FLAG} <= set(result.breakdown["unknowns_defaulted"])


def test_epss_without_a_kev_list_is_used_and_kev_flagged(session: Session, tmp_path: Path) -> None:
    assert _import(tmp_path, epss=[f"{SCORED},0.8,0.9"]) == 0
    result = compute_risk(session, _finding(session, SCORED))
    assert (result.score, result.breakdown["kev"]) == (3.5, "unknown")
    assert NO_KEV_FLAG in result.breakdown["unknowns_defaulted"]


def test_monotonic_in_epss_and_kev(session: Session, tmp_path: Path) -> None:
    finding = _finding(session, SCORED)
    scores = [compute_risk(session, finding).score]  # no data
    for probability in ("0", "0.1", "0.5", "0.9", "1"):
        session.commit()  # release this session's read locks before the import
        assert _import(tmp_path, epss=[f"{SCORED},{probability},0.5"]) == 0
        scores.append(compute_risk(session, finding).score)
    assert scores[0] == scores[1] == 2.5
    assert scores == sorted(scores)

    session.commit()
    assert _import(tmp_path, kev=[SCORED]) == 0
    assert compute_risk(session, finding).score >= scores[-1]


def test_scoring_persists_the_v2_version(session: Session) -> None:
    finding = score_finding(session, _finding(session, None))
    assert (finding.risk_score, finding.risk_model_version) == (2.5, "risk_model_v2")


# --- importer -----------------------------------------------------------------


def test_each_file_replaces_only_its_own_snapshot(session: Session, tmp_path: Path) -> None:
    before = _audit_ids(session)
    assert _import(tmp_path, kev=[LISTED], epss=[f"{SCORED},0.8,0.9"]) == 0
    first = _snapshots(session)
    assert set(first) == {"kev", "epss"}
    assert len(_audit_ids(session) - before) == 2

    assert _import(tmp_path, kev=[ABSENT]) == 0
    second = _snapshots(session)
    assert second["epss"] == first["epss"] and second["kev"] != first["kev"]
    assert list(session.scalars(select(models.KevEntry.cve_id))) == [ABSENT]
    assert list(session.scalars(select(models.EpssScore.cve_id))) == [SCORED]
    assert len(_audit_ids(session) - before) == 3


def test_a_bad_file_imports_nothing(
    session: Session, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _import(tmp_path, kev=[LISTED]) == 0
    kept, audited = _snapshots(session), _audit_ids(session)

    assert _import(tmp_path, kev=[ABSENT], epss=[f"{SCORED},7,0.9"]) == 1
    assert "error:" in capsys.readouterr().err
    assert _snapshots(session) == kept
    assert list(session.scalars(select(models.KevEntry.cve_id))) == [LISTED]
    assert _audit_ids(session) == audited


def test_a_failure_while_storing_rolls_everything_back(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from offensivex.vuln_match import exploit_importer

    assert _import(tmp_path, kev=[LISTED], epss=[f"{SCORED},0.8,0.9"]) == 0
    kept = _snapshots(session)
    real = exploit_importer.audit.record

    def fail_on_second(*args: object, **kwargs: object) -> object:
        if kwargs["details"]["source"] == "epss":  # type: ignore[index]
            raise RuntimeError("synthetic failure")
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(exploit_importer.audit, "record", fail_on_second)
    with pytest.raises(RuntimeError):
        _import(tmp_path, kev=[ABSENT], epss=[f"{ABSENT},0.1,0.1"])
    assert _snapshots(session) == kept
    assert list(session.scalars(select(models.KevEntry.cve_id))) == [LISTED]


def test_at_least_one_file_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    assert admin.main(["import-exploit-data"]) == 1
    assert "--kev" in capsys.readouterr().err


# --- report -------------------------------------------------------------------


def test_report_shows_factor_dates_and_attribution(session: Session, tmp_path: Path) -> None:
    assert _import(tmp_path, kev=[LISTED], epss=[f"{SCORED},0.8,0.9"]) == 0
    finding = score_finding(session, _finding(session, SCORED))
    data = build_report_data(session, finding.assessment)

    assert data["findings"][0]["exploit"] == {"kev": False, "epss": 0.8, "exploit_factor": 1.4}
    sources = {item["source"]: item for item in data["risk_analysis"]["exploit_data"]}
    assert sources["epss"]["score_date"] == "2099-01-02T00:00:00+0000"

    md = render_markdown(data)
    assert "exploit factor: 1.4" in md
    assert "not in the imported list (this does not mean it is not exploited)" in md
    assert "FIRST" in md and "https://www.first.org/epss/" in md
    assert "CISA" in md
    assert "2099" in md and _snapshots(session)["epss"] in md
    assert "not exploited)" not in md.replace("it is not exploited)", "")


def test_report_without_a_cve_shows_no_exploit_data(session: Session) -> None:
    finding = score_finding(session, _finding(session, None))
    data = build_report_data(session, finding.assessment)
    assert data["findings"][0]["exploit"] is None
    assert data["risk_analysis"]["exploit_data"] == []
    md = render_markdown(data)
    assert "KEV" not in md and "EPSS" not in md


# --- migration ----------------------------------------------------------------


def test_migration_0009_up_check_down_up() -> None:
    settings = Settings(environment="test")
    url = settings.test_database_url
    if not url:
        pytest.skip("OFFENSIVEX_TEST_DATABASE_URL is not set; never downgrade another database.")
    cfg = Config(str(_BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(_BACKEND_DIR / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    engine = create_engine(url)
    tables = {"exploit_snapshots", "kev_entries", "epss_scores"}
    try:
        command.upgrade(cfg, "head")
        command.check(cfg)  # models and migrations agree
        assert tables <= set(inspect(engine).get_table_names())
        command.downgrade(cfg, "0008_cve_snapshot")
        assert tables.isdisjoint(inspect(engine).get_table_names())
        command.upgrade(cfg, "head")
        assert tables <= set(inspect(engine).get_table_names())
    finally:
        command.upgrade(cfg, "head")
        engine.dispose()

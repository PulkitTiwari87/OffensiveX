"""`import-cve-data` against the test database: atomic replace, whole-import
failure and the audit row. All feeds are synthetic."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.orm import Session

from offensivex import admin
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.services import audit
from tests.unit.test_cve_importer import APACHE, NGINX, all_products, cve, match, write_feed

pytestmark = pytest.mark.integration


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
    # The command reads DATABASE_URL: it must hit the same database as the asserts.
    monkeypatch.setenv("OFFENSIVEX_DATABASE_URL", url)
    with Session(engine) as db:
        db.execute(delete(models.CveSnapshot))
        db.commit()
        yield db
        db.rollback()
        db.execute(delete(models.CveSnapshot))
        db.commit()
    engine.dispose()


def run_import(*paths: Path) -> int:
    return admin.main(["import-cve-data", *map(str, paths)])


def state(session: Session) -> tuple[list[str], list[str], int]:
    session.rollback()  # see what the command committed
    snapshots = [s.sha256 for s in session.scalars(select(models.CveSnapshot))]
    records = sorted(session.scalars(select(models.CveRecord.cve_id)))
    ranges = len(list(session.scalars(select(models.CveProductRange.id))))
    return snapshots, records, ranges


def audit_ids(session: Session) -> set[object]:
    session.rollback()
    query = select(models.AuditLogEntry.id).where(models.AuditLogEntry.action == "cve_data.import")
    return set(session.scalars(query))


def test_import_stores_the_snapshot_and_writes_an_audit_row(
    session: Session, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = audit_ids(session)
    feed = write_feed(
        tmp_path / "synthetic.json.gz",
        all_products(),
        cve(1, match(versionStartIncluding="1.0.0", versionEndIncluding="1.5.0"), vulnStatus="x"),
    )
    assert run_import(feed) == 0

    snapshot = session.scalars(select(models.CveSnapshot)).one()
    assert (snapshot.record_count, snapshot.range_count) == (2, 4)
    assert snapshot.product_counts == {"nginx": 2, "apache_httpd": 1, "php": 1}
    assert snapshot.source_files[0]["name"] == "synthetic.json.gz"
    record = session.get(models.CveRecord, "CVE-2099-0001")
    assert record is not None
    assert (record.description, record.cwe, record.cvss_score) == ("synthetic record 1", None, None)
    stored = session.scalars(
        select(models.CveProductRange).where(models.CveProductRange.cve_id == "CVE-2099-0001")
    ).one()
    assert (stored.product, stored.start_including, stored.end_including) == (
        "nginx",
        "1.0.0",
        "1.5.0",
    )
    assert stored.unchecked_reason is None

    (new_id,) = audit_ids(session) - before
    entry = session.get(models.AuditLogEntry, new_id)
    assert entry is not None
    assert entry.actor_username is not None and entry.actor_username.startswith("cli:")
    assert entry.target_id == str(snapshot.id)
    assert entry.details["sha256"] == snapshot.sha256
    assert entry.details["files"] == snapshot.source_files
    assert entry.details["product_counts"] == snapshot.product_counts
    assert (entry.details["record_count"], entry.details["range_count"]) == (2, 4)
    assert str(tmp_path) not in str(entry.details)
    assert snapshot.sha256 in capsys.readouterr().out


def test_a_second_import_replaces_the_first(session: Session, tmp_path: Path) -> None:
    assert run_import(write_feed(tmp_path / "a-synthetic.json.gz", all_products(1000))) == 0
    first_hash = state(session)[0]
    assert run_import(write_feed(tmp_path / "b-synthetic.json.gz", all_products(2000))) == 0
    snapshots, records, ranges = state(session)
    assert len(snapshots) == 1 and snapshots != first_hash
    assert (records, ranges) == (["CVE-2099-2000"], 3)


def test_failure_after_the_delete_keeps_the_previous_snapshot(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run_import(write_feed(tmp_path / "a-synthetic.json.gz", all_products(1000))) == 0
    before = state(session)

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(audit, "record", boom)
    with pytest.raises(RuntimeError, match="synthetic failure"):
        run_import(write_feed(tmp_path / "b-synthetic.json.gz", all_products(2000)))
    assert state(session) == before


@pytest.mark.parametrize("problem", ["malformed", "zero_product", "oversized_id"])
def test_a_bad_import_changes_nothing(
    session: Session, tmp_path: Path, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    assert run_import(write_feed(tmp_path / "a-synthetic.json.gz", all_products(1000))) == 0
    before = state(session)
    audited = audit_ids(session)

    good = write_feed(tmp_path / "b-synthetic.json.gz", all_products(2000))
    bad = tmp_path / "c-synthetic.json.gz"
    if problem == "malformed":
        bad.write_bytes(b"not gzip")
        paths = [good, bad]
    elif problem == "zero_product":
        paths = [write_feed(bad, cve(3000, match(NGINX), match(APACHE)))]
    else:  # an id longer than the column is refused by parsing, not by Postgres
        paths = [good, write_feed(bad, cve(int("9" * 60)))]

    assert run_import(*paths) == 1
    assert capsys.readouterr().err.startswith("error: ")
    assert state(session) == before
    assert audit_ids(session) == audited

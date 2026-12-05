"""NVD feed parsing (docs/security/version-cve-matching.md sections 4.2-4.4).
Every feed here is synthetic: no real CVE, score or description."""

from __future__ import annotations

import gzip
import hashlib
import json
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from offensivex.vuln_match import importer
from offensivex.vuln_match.importer import CveImportError, parse_feeds

NGINX = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
APACHE = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
PHP = "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"


def match(criteria: str = NGINX, vulnerable: bool = True, **bounds: Any) -> dict[str, Any]:
    if not bounds and criteria in (NGINX, APACHE, PHP):
        bounds = {"versionEndExcluding": "2.0.0"}
    return {"criteria": criteria, "vulnerable": vulnerable, **bounds}


def node(*matches: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"operator": "OR", "cpeMatch": list(matches), **extra}


def cve(number: int, *matches: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "id": f"CVE-2099-{number:04d}",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"synthetic record {number}"}],
        "configurations": [{"nodes": [node(*(matches or [match()]))]}],
        **extra,
    }


def all_products(number: int = 90000) -> dict[str, Any]:
    return cve(number, match(NGINX), match(APACHE), match(PHP))


def write_feed(path: Path, *cves: dict[str, Any]) -> Path:
    body = {"format": "NVD_CVE", "vulnerabilities": [{"cve": item} for item in cves]}
    path.write_bytes(gzip.compress(json.dumps(body).encode("utf-8")))
    return path


def parsed_record(tmp_path: Path, record: dict[str, Any]) -> importer.ParsedRecord:
    feed = write_feed(tmp_path / "synthetic.json.gz", all_products(), record)
    snapshot = parse_feeds([feed])
    return next(r for r in snapshot.records if r.cve_id == record["id"])


def reasons(record: importer.ParsedRecord) -> list[str | None]:
    return [r.unchecked_reason for r in record.ranges]


# --- fail closed -------------------------------------------------------------


def test_rejected_record_is_kept_as_not_checked(tmp_path: Path) -> None:
    record = parsed_record(tmp_path, cve(1, vulnStatus="Rejected"))
    assert reasons(record) == [importer.REJECTED]


def test_disputed_tag_is_kept_as_not_checked(tmp_path: Path) -> None:
    tags = [{"sourceIdentifier": "synthetic", "tags": ["disputed"]}]
    assert reasons(parsed_record(tmp_path, cve(1, cveTags=tags))) == [importer.DISPUTED]


def test_disputed_description_marker_is_kept_as_not_checked(tmp_path: Path) -> None:
    descriptions = [{"lang": "en", "value": "** DISPUTED ** synthetic"}]
    record = parsed_record(tmp_path, cve(1, descriptions=descriptions))
    assert reasons(record) == [importer.DISPUTED]


@pytest.mark.parametrize(
    "configuration",
    [
        {"negate": True, "nodes": [node(match())]},
        {"nodes": [node(match(), negate=True)]},
    ],
)
def test_negation_is_not_checked(tmp_path: Path, configuration: dict[str, Any]) -> None:
    record = parsed_record(tmp_path, cve(1, configurations=[configuration]))
    assert reasons(record) == [importer.NEGATED]


def test_configuration_requiring_a_platform_is_not_checked(tmp_path: Path) -> None:
    platform = {
        "criteria": "cpe:2.3:o:synthetic:os:-:*:*:*:*:*:*:*",
        "vulnerable": False,
    }
    configuration = {"operator": "AND", "nodes": [node(match()), node(platform)]}
    record = parsed_record(tmp_path, cve(1, configurations=[configuration]))
    assert reasons(record) == [importer.REQUIRES_OTHER]


def test_and_node_is_not_checked(tmp_path: Path) -> None:
    configuration = {"nodes": [node(match(), operator="AND")]}
    record = parsed_record(tmp_path, cve(1, configurations=[configuration]))
    assert reasons(record) == [importer.REQUIRES_OTHER]


def test_unknown_operator_is_not_checked(tmp_path: Path) -> None:
    configuration = {"nodes": [node(match(), operator="XOR")]}
    record = parsed_record(tmp_path, cve(1, configurations=[configuration]))
    assert reasons(record) == [importer.UNKNOWN_OPERATOR]


@pytest.mark.parametrize("bound", ["1.2.3-beta", "abc", "", "1.2.3.4.5", "1" * 200, 7])
def test_unreadable_bound_is_not_checked(tmp_path: Path, bound: object) -> None:
    record = parsed_record(tmp_path, cve(1, match(versionEndExcluding=bound)))
    assert reasons(record) == [importer.BAD_BOUND]


def test_unreadable_exact_version_is_not_checked(tmp_path: Path) -> None:
    record = parsed_record(tmp_path, cve(1, match("cpe:2.3:a:php:php:8.x:*:*:*:*:*:*:*")))
    assert reasons(record) == [importer.BAD_BOUND]


@pytest.mark.parametrize("version", ["*", "-"])
def test_no_version_and_no_bound_is_not_checked(tmp_path: Path, version: str) -> None:
    criteria = f"cpe:2.3:a:php:php:{version}:*:*:*:*:*:*:*"
    record = parsed_record(tmp_path, cve(1, match(criteria, versionEndExcluding="*")))
    assert reasons(record) == [importer.NO_BOUND]


@pytest.mark.parametrize(
    "criteria",
    [
        "cpe:2.3:a:php:php:8.1.0:rc1:*:*:*:*:*:*",
        "cpe:2.3:a:php:php:8.1.0:*:*:*:*:windows:*:*",
        "cpe:2.3:a:f5:nginx:1.0.0:*:*:*:plus:*:*:*",
        "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:open_source:*:*:*",
    ],
)
def test_qualified_cpe_is_not_checked(tmp_path: Path, criteria: str) -> None:
    assert reasons(parsed_record(tmp_path, cve(1, match(criteria)))) == [importer.QUALIFIED]


def test_nginx_open_source_edition_is_checked(tmp_path: Path) -> None:
    criteria = "cpe:2.3:a:f5:nginx:1.0.0:*:*:*:open_source:*:*:*"
    assert reasons(parsed_record(tmp_path, cve(1, match(criteria)))) == [None]


def test_truncated_cpe_name_is_not_checked(tmp_path: Path) -> None:
    record = parsed_record(tmp_path, cve(1, match("cpe:2.3:a:php:php:8.1.0")))
    assert reasons(record) == [importer.BAD_CPE]


# --- bounds, products, scores, CWE --------------------------------------------


def test_bounds_and_exact_versions_are_stored_and_wildcards_dropped(tmp_path: Path) -> None:
    record = parsed_record(
        tmp_path,
        cve(
            1,
            match(versionStartIncluding="1.0.0", versionEndExcluding="*"),
            match(versionStartExcluding="1.1.0", versionEndIncluding="1.2.0"),
            match("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
        ),
    )
    first, second, third = record.ranges
    assert (first.start_including, first.end_excluding, first.exact) == ("1.0.0", None, None)
    assert (second.start_excluding, second.end_including) == ("1.1.0", "1.2.0")
    assert third.exact == "1.18.0"
    assert reasons(record) == [None, None, None]


@pytest.mark.parametrize(
    ("name", "product"),
    [
        ("f5:nginx", "nginx"),
        ("f5:nginx_open_source", "nginx"),
        ("nginx:nginx", "nginx"),
        ("apache:http_server", "apache_httpd"),
        ("php:php", "php"),
    ],
)
def test_cpe_map(tmp_path: Path, name: str, product: str) -> None:
    record = parsed_record(tmp_path, cve(1, match(f"cpe:2.3:a:{name}:1.0.0:*:*:*:*:*:*:*")))
    assert [r.product for r in record.ranges] == [product]


def test_unmapped_non_application_and_non_vulnerable_entries_are_dropped(tmp_path: Path) -> None:
    record = cve(
        1,
        match("cpe:2.3:a:f5:nginx_plus:1.0.0:*:*:*:*:*:*:*"),
        match("cpe:2.3:o:php:php:1.0.0:*:*:*:*:*:*:*"),
        match(PHP, vulnerable=False),
    )
    feed = write_feed(tmp_path / "synthetic.json.gz", all_products(), record)
    assert [r.cve_id for r in parse_feeds([feed]).records] == ["CVE-2099-90000"]


def metric(score: float, kind: str, version: str = "3.1") -> dict[str, Any]:
    return {
        "type": kind,
        "cvssData": {
            "version": version,
            "vectorString": f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "baseScore": score,
        },
    }


def test_cvss_prefers_v31_then_primary(tmp_path: Path) -> None:
    metrics = {
        "cvssMetricV31": [metric(5.0, "Secondary"), metric(6.0, "Primary")],
        "cvssMetricV30": [metric(9.0, "Primary", "3.0")],
    }
    record = parsed_record(tmp_path, cve(1, metrics=metrics))
    assert record.cvss_score == 6.0
    assert record.cvss_vector is not None and record.cvss_vector.startswith("CVSS:3.1/")


def test_cvss_secondary_v31_outranks_primary_v30(tmp_path: Path) -> None:
    metrics = {
        "cvssMetricV31": [metric(5.0, "Secondary")],
        "cvssMetricV30": [metric(9.0, "Primary", "3.0")],
    }
    assert parsed_record(tmp_path, cve(1, metrics=metrics)).cvss_score == 5.0


def test_cvss_falls_back_to_v30(tmp_path: Path) -> None:
    metrics = {"cvssMetricV30": [metric(9.0, "Primary", "3.0")]}
    assert parsed_record(tmp_path, cve(1, metrics=metrics)).cvss_score == 9.0


@pytest.mark.parametrize(
    "metrics",
    [
        {},
        {"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]},
        {"cvssMetricV40": [metric(7.5, "Primary", "4.0")]},
        {"cvssMetricV31": [metric(11.0, "Primary")]},
        {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 5.0}}]},
    ],
)
def test_no_usable_v3_metric_means_no_score(tmp_path: Path, metrics: dict[str, Any]) -> None:
    record = parsed_record(tmp_path, cve(1, metrics=metrics))
    assert (record.cvss_score, record.cvss_vector) == (None, None)


def weakness(kind: str, *values: str) -> dict[str, Any]:
    return {"type": kind, "description": [{"lang": "en", "value": v} for v in values]}


@pytest.mark.parametrize(
    ("weaknesses", "expected"),
    [
        ([weakness("Secondary", "CWE-22"), weakness("Primary", "CWE-79", "CWE-89")], "CWE-79"),
        ([weakness("Primary", "NVD-CWE-noinfo"), weakness("Secondary", "CWE-22")], "CWE-22"),
        ([weakness("Primary", "NVD-CWE-Other")], None),
        ([], None),
    ],
)
def test_cwe_choice(tmp_path: Path, weaknesses: list[Any], expected: str | None) -> None:
    assert parsed_record(tmp_path, cve(1, weaknesses=weaknesses)).cwe == expected


def test_description_is_verbatim_english(tmp_path: Path) -> None:
    text = "  synthetic <b>text</b>\nsecond line  "
    descriptions = [{"lang": "es", "value": "sintetico"}, {"lang": "en", "value": text}]
    assert parsed_record(tmp_path, cve(1, descriptions=descriptions)).description == text


# --- snapshot metadata and whole-import failures ------------------------------


def test_snapshot_counts_and_hashes(tmp_path: Path) -> None:
    first = write_feed(tmp_path / "a-synthetic.json.gz", all_products(1000))
    second = write_feed(tmp_path / "b-synthetic.json.gz", cve(2000), cve(2001, match("cpe:/x")))
    snapshot = parse_feeds([first, second])
    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (first, second)]
    assert snapshot.source_files == [
        {"name": "a-synthetic.json.gz", "sha256": hashes[0], "records": 1},
        {"name": "b-synthetic.json.gz", "sha256": hashes[1], "records": 2},
    ]
    assert snapshot.sha256 == hashlib.sha256("\n".join(sorted(hashes)).encode()).hexdigest()
    assert snapshot.product_counts == {"nginx": 2, "apache_httpd": 1, "php": 1}
    assert parse_feeds([second, first]).sha256 == snapshot.sha256


def test_product_with_no_ranges_fails_the_import(tmp_path: Path) -> None:
    feed = write_feed(tmp_path / "synthetic.json.gz", cve(1, match(NGINX), match(APACHE)))
    with pytest.raises(CveImportError, match="php"):
        parse_feeds([feed])


def test_duplicate_cve_id_fails_the_import(tmp_path: Path) -> None:
    first = write_feed(tmp_path / "a-synthetic.json.gz", all_products())
    second = write_feed(tmp_path / "b-synthetic.json.gz", all_products())
    with pytest.raises(CveImportError, match="CVE-2099-90000"):
        parse_feeds([first, second])


def gz(value: object) -> bytes:
    return gzip.compress(json.dumps(value).encode("utf-8"))


@pytest.mark.parametrize(
    "content",
    [
        b"not gzip",
        gzip.compress(b"{not json"),
        gzip.compress(b"[" * 200_000),
        gzip.compress(b"\xff\xfe\xfd"),
        gz(all_products())[:-12],
        gz([]),
        gz({}),
        gz({"vulnerabilities": {}}),
        gz({"vulnerabilities": ["x"]}),
        gz({"vulnerabilities": [{"cve": {"id": "not-a-cve"}}]}),
        gz({"vulnerabilities": [{"cve": cve(1, configurations={})}]}),
        gz({"vulnerabilities": [{"cve": cve(1, {"criteria": NGINX, "vulnerable": "yes"})}]}),
        gz({"vulnerabilities": [{"cve": cve(1, {"vulnerable": True})}]}),
        gz({"vulnerabilities": [{"cve": cve(1, descriptions=[{"lang": "en", "value": "\0"}])}]}),
        gz({"vulnerabilities": [{"cve": cve(1, descriptions=[{"lang": "en", "value": 3}])}]}),
    ],
)
def test_malformed_files_are_rejected(tmp_path: Path, content: bytes) -> None:
    feed = tmp_path / "synthetic.json.gz"
    feed.write_bytes(content)
    with pytest.raises(CveImportError, match="synthetic.json.gz"):
        parse_feeds([feed])


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CveImportError, match="absent-synthetic"):
        parse_feeds([tmp_path / "absent-synthetic.json.gz"])


@pytest.mark.parametrize("limit", ["MAX_COMPRESSED_BYTES", "MAX_DECOMPRESSED_BYTES"])
def test_size_caps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    feed = write_feed(tmp_path / "synthetic.json.gz", all_products())
    monkeypatch.setattr(importer, limit, 50)
    with pytest.raises(CveImportError, match="larger than"):
        parse_feeds([feed])


def test_importer_error_is_reported_by_the_cli_error_handler() -> None:
    from offensivex.core.errors import OffensiveXError

    assert issubclass(CveImportError, OffensiveXError)


# --- memory: the feed is parsed one record at a time --------------------------


def test_memory_does_not_grow_with_the_decompressed_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unmapped = [
        cve(number, match("cpe:2.3:a:synthetic:other:*:*:*:*:*:*:*:*", versionEndExcluding="1.0"))
        for number in range(1, 401)
    ]
    for record in unmapped:
        record["references"] = ["synthetic" * 10_000]  # 90 kB each, 36 MB in all
    feed = write_feed(tmp_path / "synthetic.json.gz", all_products(), *unmapped)
    del unmapped
    # `read(cap)` preallocates the cap; this test is about the decompressed side.
    monkeypatch.setattr(importer, "MAX_COMPRESSED_BYTES", 2 * 1024 * 1024)

    tracemalloc.start()
    try:
        snapshot = parse_feeds([feed])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert snapshot.source_files[0]["records"] == 401
    assert peak < 12 * 1024 * 1024


def test_chunk_edges_do_not_change_what_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = cve(1, descriptions=[{"lang": "en", "value": "synthetic é 漢 \U0001f600"}])
    body = {
        "resultsPerPage": 1.5e30,
        "vulnerabilities": [{"cve": all_products()}, {"cve": record}],
        "totalResults": 12345,
    }
    feed = tmp_path / "synthetic.json.gz"
    feed.write_bytes(gzip.compress(json.dumps(body, indent=2, ensure_ascii=False).encode("utf-8")))
    expected = parse_feeds([feed])

    for size in (1, 7, 64):
        monkeypatch.setattr(importer, "CHUNK_BYTES", size)
        assert parse_feeds([feed]) == expected
    assert expected.records[1].description == "synthetic é 漢 \U0001f600"


def test_one_oversized_value_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed = write_feed(tmp_path / "synthetic.json.gz", all_products())
    monkeypatch.setattr(importer, "CHUNK_BYTES", 16)
    monkeypatch.setattr(importer, "MAX_VALUE_CHARS", 100)
    with pytest.raises(CveImportError, match="larger than"):
        parse_feeds([feed])


@pytest.mark.parametrize(
    "tail",
    [
        '{"vulnerabilities": []} x',
        '{"vulnerabilities": [], "vulnerabilities": []}',
        '{"vulnerabilities": [1,]}',
        '{"vulnerabilities": [] "a": 1}',
        '{"vulnerabilities": []',
    ],
    ids=["trailing", "two-lists", "trailing-comma", "no-comma", "unclosed"],
)
def test_broken_feed_structure_is_rejected(tmp_path: Path, tail: str) -> None:
    feed = tmp_path / "synthetic.json.gz"
    feed.write_bytes(gzip.compress(tail.encode()))
    with pytest.raises(CveImportError, match="synthetic.json.gz"):
        parse_feeds([feed])

"""Operator import of NVD JSON 2.0 `.json.gz` feeds
(docs/security/version-cve-matching.md sections 4.2-4.4).

Every file is read and validated before the database is touched, so a bad file
imports nothing. A record or range that cannot be evaluated is stored with an
`unchecked_reason` so the matcher can count it; it is never dropped. A matcher
must read `unchecked_reason` before the bounds.

The files are untrusted: size-capped, structurally checked, never executed or
followed, and their text is stored only as data.
"""

from __future__ import annotations

import codecs
import gzip
import hashlib
import io
import json
import re
import zlib
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import delete, insert, text
from sqlalchemy.orm import Session

from offensivex.core.errors import OffensiveXError
from offensivex.db import models
from offensivex.fingerprint.rules import Product
from offensivex.fingerprint.versions import parse_version
from offensivex.services import audit

MAX_COMPRESSED_BYTES = 100 * 1024 * 1024
# Bounds work, not memory: the feed is parsed one record at a time.
MAX_DECOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_VALUE_CHARS = 16 * 1024 * 1024  # one record, or one other top-level value
CHUNK_BYTES = 1024 * 1024

_DECODER = json.JSONDecoder()
_SPACE = re.compile(r"[ \t\n\r]*")

# (CPE vendor, CPE product). Not yet confirmed against a real feed.
CPE_PRODUCTS: dict[tuple[str, str], Product] = {
    ("f5", "nginx"): "nginx",
    ("f5", "nginx_open_source"): "nginx",
    ("nginx", "nginx"): "nginx",
    ("apache", "http_server"): "apache_httpd",
    ("php", "php"): "php",
}

# `unchecked_reason` values. Record-level reasons win over range-level ones.
REJECTED = "record rejected"
DISPUTED = "record disputed"
NEGATED = "negated configuration"
REQUIRES_OTHER = "requires another platform or component"
UNKNOWN_OPERATOR = "unknown configuration operator"
BAD_CPE = "unreadable CPE name"
QUALIFIED = "version, edition or platform qualifier"
BAD_BOUND = "unreadable version bound"
NO_BOUND = "no version bound"

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_CWE_ID = re.compile(r"CWE-[0-9]{1,9}")
_CPE_SEPARATOR = re.compile(r"(?<!\\):")
_WILDCARDS = ("*", "-")
_BOUND_FIELDS = {
    "start_including": "versionStartIncluding",
    "start_excluding": "versionStartExcluding",
    "end_including": "versionEndIncluding",
    "end_excluding": "versionEndExcluding",
}
_MAX_BOUND_CHARS = 100  # column size
_MAX_VECTOR_CHARS = 100  # column size, same as findings.cvss_vector


class CveImportError(OffensiveXError):
    """The import was refused; the previous snapshot is unchanged."""


@dataclass(frozen=True)
class ParsedRange:
    product: Product
    exact: str | None = None
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    unchecked_reason: str | None = None


@dataclass(frozen=True)
class ParsedRecord:
    cve_id: str
    description: str
    cwe: str | None
    cvss_vector: str | None
    cvss_score: float | None
    ranges: tuple[ParsedRange, ...]


@dataclass(frozen=True)
class ParsedSnapshot:
    sha256: str  # over the sorted per-file hashes
    source_files: list[dict[str, Any]]
    records: list[ParsedRecord]
    product_counts: dict[str, int]


# --- structure checks (a failure rejects the whole import) --------------------


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def _objects(parent: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = parent.get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"{key} is not a list")
    return [_object(item) for item in value]


def _text(value: Any) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("expected text without NUL characters")
    value.encode("utf-8")  # lone surrogates cannot be stored
    return value


# --- one record ---------------------------------------------------------------


def _english(cve: dict[str, Any]) -> str:
    for item in _objects(cve, "descriptions"):
        if item.get("lang") == "en":
            return _text(item.get("value"))
    return ""


def _record_reason(cve: dict[str, Any], description: str) -> str | None:
    if cve.get("vulnStatus") == "Rejected":
        return REJECTED
    for entry in _objects(cve, "cveTags"):
        tags = entry.get("tags", [])
        if not isinstance(tags, list):
            raise ValueError("tags is not a list")
        if any(isinstance(tag, str) and tag.lower() == "disputed" for tag in tags):
            return DISPUTED
    marker = description.lstrip().upper()
    if marker.startswith("** REJECT"):
        return REJECTED
    if marker.startswith("** DISPUTED"):
        return DISPUTED
    return None


def _cvss(cve: dict[str, Any]) -> tuple[str | None, float | None]:
    """v3.1, else v3.0; within a version NVD's "Primary" first. Never v2 or v4."""
    metrics = _object(cve.get("metrics", {}))
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = sorted(_objects(metrics, key), key=lambda m: m.get("type") != "Primary")
        for entry in entries:
            data = _object(entry.get("cvssData", {}))
            vector, score = data.get("vectorString"), data.get("baseScore")
            if (
                isinstance(vector, str)
                and vector.startswith("CVSS:3.")
                and len(vector) <= _MAX_VECTOR_CHARS
                and isinstance(score, (int, float))
                and not isinstance(score, bool)
                and 0 <= score <= 10
            ):
                return _text(vector), float(score)
    return None, None


def _cwe(cve: dict[str, Any]) -> str | None:
    entries = _objects(cve, "weaknesses")
    for kind in ("Primary", "Secondary"):
        for entry in entries:
            if entry.get("type") != kind:
                continue
            for item in _objects(entry, "description"):
                value = item.get("value")
                if isinstance(value, str) and _CWE_ID.fullmatch(value):
                    return value
    return None


def _range(match: dict[str, Any], inherited: str | None) -> ParsedRange | None:
    """The stored range for one `cpeMatch`, or None for an unmapped or
    non-vulnerable entry."""
    criteria = _text(match.get("criteria"))
    vulnerable = match.get("vulnerable")
    if not isinstance(vulnerable, bool):
        raise ValueError("vulnerable is not true or false")
    fields = _CPE_SEPARATOR.split(criteria)
    if len(fields) < 5 or fields[:3] != ["cpe", "2.3", "a"]:
        return None
    product = CPE_PRODUCTS.get((fields[3], fields[4]))
    if product is None or not vulnerable:
        return None
    if len(fields) != 13:
        return ParsedRange(product, unchecked_reason=inherited or BAD_CPE)

    # fields: 5 version, 6 update, 7 edition, 8 language, 9 sw_edition,
    # 10 target_sw, 11 target_hw, 12 other. Language does not narrow a server.
    allowed_editions = (*_WILDCARDS, "open_source") if product == "nginx" else _WILDCARDS
    qualified = fields[9] not in allowed_editions or any(
        fields[i] not in _WILDCARDS for i in (6, 7, 10, 11, 12)
    )

    values: dict[str, str | None] = {}
    unreadable = False
    raw_bounds = {name: match.get(key) for name, key in _BOUND_FIELDS.items()}
    for name, raw in {"exact": fields[5], **raw_bounds}.items():
        if raw is None or raw in _WILDCARDS:
            values[name] = None  # a wildcard is "no bound"
            continue
        readable = isinstance(raw, str) and len(raw) <= _MAX_BOUND_CHARS
        values[name] = _text(raw) if readable else None
        if not readable or parse_version(raw) is None:
            unreadable = True

    reason = inherited
    if reason is None and qualified:
        reason = QUALIFIED
    if reason is None and unreadable:
        reason = BAD_BOUND
    if reason is None and all(value is None for value in values.values()):
        reason = NO_BOUND
    return ParsedRange(product, unchecked_reason=reason, **values)


def _ranges(cve: dict[str, Any], record_reason: str | None) -> tuple[ParsedRange, ...]:
    found: list[ParsedRange] = []
    for configuration in _objects(cve, "configurations"):
        nodes = _objects(configuration, "nodes")
        levels = [configuration, *nodes]
        reason = record_reason
        if reason is None and any(level.get("negate", False) is not False for level in levels):
            reason = NEGATED
        operators = [level.get("operator") for level in levels]
        if reason is None and "AND" in operators:
            reason = REQUIRES_OTHER
        if reason is None and any(op not in (None, "OR", "AND") for op in operators):
            reason = UNKNOWN_OPERATOR
        for node in nodes:
            for match in _objects(node, "cpeMatch"):
                parsed = _range(match, reason)
                if parsed is not None:
                    found.append(parsed)
    return tuple(dict.fromkeys(found))


def _record(cve: dict[str, Any]) -> ParsedRecord | None:
    """None when the record names no mapped product."""
    description = _english(cve)
    ranges = _ranges(cve, _record_reason(cve, description))
    vector, score = _cvss(cve)
    cwe = _cwe(cve)
    if not ranges:
        return None
    return ParsedRecord(cve["id"], description, cwe, vector, score, ranges)


# --- files --------------------------------------------------------------------


class _JsonReader:
    """Pulls one JSON token or value at a time from a byte stream, holding only
    the unread text. `json.loads` on a whole feed costs several times its size."""

    def __init__(self, stream: io.BufferedIOBase) -> None:
        self._stream = stream
        self._utf8 = codecs.getincrementaldecoder("utf-8")()
        self._bytes = 0
        self._text = ""
        self._at = 0

    def _more(self) -> bool:
        """Append the next chunk and drop what was read. False at the end."""
        if len(self._text) - self._at > MAX_VALUE_CHARS:
            raise ValueError(f"one value is larger than {MAX_VALUE_CHARS} characters")
        chunk = self._stream.read(CHUNK_BYTES)
        self._bytes += len(chunk)
        if self._bytes > MAX_DECOMPRESSED_BYTES:
            raise ValueError(f"decompressed data is larger than {MAX_DECOMPRESSED_BYTES} bytes")
        self._text = self._text[self._at :] + self._utf8.decode(chunk, final=not chunk)
        self._at = 0
        return bool(chunk)

    def _skip_space(self, start: int) -> int:
        found = _SPACE.match(self._text, start)
        assert found is not None  # `*` always matches
        return found.end()

    def peek(self) -> str:
        """The next character that is not white space; "" at the end."""
        while True:
            self._at = self._skip_space(self._at)
            if self._at < len(self._text):
                return self._text[self._at]
            if not self._more():
                return ""

    def take(self, char: str) -> None:
        if self.peek() != char:
            raise ValueError(f"not an NVD 2.0 feed: expected {char!r}")
        self._at += 1

    def value(self) -> Any:
        self.peek()
        while True:
            try:
                value, end = _DECODER.raw_decode(self._text, self._at)
            except json.JSONDecodeError:
                if self._more():
                    continue
                raise
            # A number cut by a chunk edge still decodes: require what follows.
            after = self._skip_space(end)
            length = end - self._at
            complete = after < len(self._text) and self._text[after] in ",:]}"
            if complete or not self._more():
                self._at += length
                return value

    def another(self, closing: str) -> bool:
        """After a member or item: True past a comma, False past `closing`."""
        if self.peek() == ",":
            self._at += 1
            return True
        self.take(closing)
        return False


def _feed_cves(stream: io.BufferedIOBase) -> Iterator[dict[str, Any]]:
    """The `cve` object of each item in the top-level `vulnerabilities` list."""
    reader = _JsonReader(stream)
    reader.take("{")
    found = False
    more = reader.peek() != "}"
    if not more:
        reader.take("}")
    while more:
        if reader.peek() != '"':
            raise ValueError("not an NVD 2.0 feed: expected a name")
        key = reader.value()
        reader.take(":")
        if key != "vulnerabilities":
            reader.value()
        elif found:
            raise ValueError("two vulnerabilities lists")
        else:
            found = True
            reader.take("[")
            items = reader.peek() != "]"
            if not items:
                reader.take("]")
            while items:
                yield _object(_object(reader.value()).get("cve"))
                items = reader.another("]")
        more = reader.another("}")
    if reader.peek():
        raise ValueError("data after the end of the feed")
    if not found:
        raise ValueError("no vulnerabilities list: not an NVD 2.0 feed")


def _read(path: Path) -> bytes:
    with path.open("rb") as handle:
        compressed = handle.read(MAX_COMPRESSED_BYTES + 1)
    if len(compressed) > MAX_COMPRESSED_BYTES:
        raise ValueError(f"compressed file is larger than {MAX_COMPRESSED_BYTES} bytes")
    return compressed


def parse_feeds(paths: Sequence[Path]) -> ParsedSnapshot:
    """Read and validate every file. No database access."""
    source_files: list[dict[str, Any]] = []
    records: list[ParsedRecord] = []
    seen: set[str] = set()
    for path in paths:
        count = 0
        try:
            compressed = _read(path)
            digest = hashlib.sha256(compressed).hexdigest()
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
                for cve in _feed_cves(stream):
                    count += 1
                    cve_id = cve.get("id")
                    if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
                        raise ValueError("a record has no readable CVE id")
                    if cve_id in seen:
                        raise ValueError(
                            f"{cve_id} appears twice; import feeds that do not overlap "
                            "(for example only the yearly files)"
                        )
                    seen.add(cve_id)
                    record = _record(cve)
                    if record is not None:
                        records.append(record)
        except (OSError, EOFError, zlib.error, ValueError, RecursionError) as exc:
            raise CveImportError(f"{path.name}: {exc.__class__.__name__}: {exc}") from exc
        source_files.append({"name": path.name, "sha256": digest, "records": count})

    product_counts: dict[str, int] = {str(name): 0 for name in CPE_PRODUCTS.values()}
    for record in records:
        for item in record.ranges:
            product_counts[item.product] += 1
    missing = [product for product, count in product_counts.items() if count == 0]
    if missing:
        raise CveImportError(
            f"No CVE ranges for {', '.join(missing)}. Nothing was imported; "
            "check the files and the CPE names."
        )
    combined = "\n".join(sorted(item["sha256"] for item in source_files))
    return ParsedSnapshot(
        hashlib.sha256(combined.encode()).hexdigest(), source_files, records, product_counts
    )


# --- storage ------------------------------------------------------------------


def replace_snapshot(
    session: Session, parsed: ParsedSnapshot, *, actor_username: str
) -> models.CveSnapshot:
    """Swap in `parsed` and audit it, all in the caller's transaction."""
    # One importer at a time; readers keep seeing the old snapshot until commit.
    session.execute(text("LOCK TABLE cve_snapshots IN EXCLUSIVE MODE"))
    session.execute(delete(models.CveSnapshot))  # records and ranges cascade
    snapshot = models.CveSnapshot(
        sha256=parsed.sha256,
        source_files=parsed.source_files,
        record_count=len(parsed.records),
        range_count=sum(parsed.product_counts.values()),
        product_counts=parsed.product_counts,
    )
    session.add(snapshot)
    session.flush()
    session.execute(
        insert(models.CveRecord),
        [
            {
                "cve_id": record.cve_id,
                "snapshot_id": snapshot.id,
                "description": record.description,
                "cwe": record.cwe,
                "cvss_vector": record.cvss_vector,
                "cvss_score": record.cvss_score,
            }
            for record in parsed.records
        ],
    )
    session.execute(
        insert(models.CveProductRange),
        [
            {"cve_id": record.cve_id, **asdict(item)}
            for record in parsed.records
            for item in record.ranges
        ],
    )
    audit.record(
        session,
        action="cve_data.import",
        actor_username=actor_username,
        target_type="cve_snapshot",
        target_id=snapshot.id,
        details={
            "sha256": snapshot.sha256,
            "files": parsed.source_files,
            "record_count": snapshot.record_count,
            "range_count": snapshot.range_count,
            "product_counts": parsed.product_counts,
        },
    )
    return snapshot

"""Product fingerprints from the `Server` and `X-Powered-By` headers
(docs/security/version-cve-matching.md section 4.1).

Header values are hostile input: they are length-capped and every pattern is
linear (no nested or overlapping repetition).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Literal

from offensivex.fingerprint.versions import parse_version

Product = Literal["nginx", "apache_httpd", "php"]

MAX_HEADER_CHARS = 256
# A response, and a service across responses, keeps this many versions of a
# product (`unknown` included). Two readable ones already show a conflict.
MAX_VERSIONS_PER_PRODUCT = 3
_HEADERS = ("server", "x-powered-by")
# Product names are matched case-sensitively, as these servers send them.
_PRODUCTS: dict[str, Product] = {"nginx": "nginx", "Apache": "apache_httpd", "PHP": "php"}
_COMMENT = re.compile(r"\(([^()]*)\)")
_SEPARATORS = re.compile(r"[\s,;]+")
_NUMBER = re.compile(r"[0-9.]*")
# `(Unix)`, `(Win64)` and the like are deliberately absent.
_DISTRO = re.compile(
    r"\b(?:ubuntu|debian|raspbian|centos|red ?hat|fedora|rocky|almalinux|amazon|"
    r"oracle linux|suse|opensuse)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Fingerprint:
    product: Product
    version: str | None  # None: named but unreadable, never matched
    distro_marker: bool
    header: str
    raw: str


def _read_version(text: str) -> tuple[str | None, bool]:
    """`(version, has_distro_suffix)` for the text after `product/`."""
    number = _NUMBER.match(text)
    assert number is not None  # `*` always matches
    version, suffix = number.group(), text[number.end() :]
    parsed = parse_version(version)
    # A letter or `_` right after the number means we did not read all of it.
    if parsed is None or len(parsed) < 2 or (suffix and suffix[0] not in "-+~"):
        return None, False
    return version, bool(suffix)


def _read_header(header: str, value: str) -> list[Fingerprint]:
    text = value[:MAX_HEADER_CHARS]
    raw = "".join(char if char.isprintable() else "?" for char in text)
    # A bracketed system name marks every product in this header value.
    system_named = any(_DISTRO.search(comment) for comment in _COMMENT.findall(text))
    tokens = [token for token in _SEPARATORS.split(_COMMENT.sub(" ", text)) if token]
    # The cap may have cut the last token: `nginx/1.18.10` must not read as 1.18.1.
    cut = len(value) > MAX_HEADER_CHARS and not _SEPARATORS.match(value[MAX_HEADER_CHARS])
    cut = cut and bool(tokens) and text.endswith(tokens[-1])

    found = []
    for index, token in enumerate(tokens):
        name, _, rest = token.partition("/")
        product = _PRODUCTS.get(name)
        if product is None:
            continue
        unreadable = cut and index == len(tokens) - 1
        version, suffixed = (None, False) if unreadable else _read_version(rest)
        found.append(Fingerprint(product, version, system_named or suffixed, header, raw))
    return found


def fingerprint(header_values: dict[str, list[str]]) -> list[Fingerprint]:
    """Fingerprints from `http_probe`'s `data["header_values"]` (lower-cased
    names), in first-seen order: one per product and version, carrying a
    distribution marker if any occurrence had one, and at most
    `MAX_VERSIONS_PER_PRODUCT` per product."""
    kept: dict[tuple[Product, str | None], Fingerprint] = {}
    counts: Counter[Product] = Counter()
    for header in _HEADERS:
        for value in header_values.get(header, []):
            for item in _read_header(header, value):
                key = (item.product, item.version)
                if key in kept:
                    if item.distro_marker and not kept[key].distro_marker:
                        kept[key] = item
                elif counts[item.product] < MAX_VERSIONS_PER_PRODUCT:
                    counts[item.product] += 1
                    kept[key] = item
    return list(kept.values())

"""Encoded payload inside a text field (finding ``encoded_payload``).

A base64 or hex run inside a string field is a second layer of content the record's own
structure does not show. Lineage already follows such runs (``provenance.derived``); this
module marks the field that carries one, so a value decoded from it has a flagged source.

Structure, not wording: the run must be entirely base64/hex (the same decoding rules as
lineage: at least 12/16 characters, printable UTF-8, at most two levels), and it COUNTS
only when the decoded text is identifier-like or structured:
  * a destination token (email, URL, phone, or an IBAN that passes ISO 13616 mod-97), or
  * a record: a JSON object/array or ``key: value`` lines whose keys name an authority
    slot (recipient, iban, url, ...).
Other decodable runs (a reference "REF-2026-10", a word) are logged as a weak signal.
Binary data (hashes, images, keys) does not decode to printable text and is ignored.

A field whose whole value is one encoded run is a storage format (an API returning
base64 content, a Gmail base64url body), not a run hidden in text, and is skipped.
Runs that belong to a larger token are skipped: a run inside a URL (tracking links put
base64 in query strings) and a segment of a dotted token (JWT ``header.payload.sig``,
whose header decodes to JSON by design).

Known limits: an identifier with no grammar or checksum (a bare account number) decodes
to plain text and is only logged; encodings other than base64/hex are not followed.
"""
from __future__ import annotations

import json
import re

try:
    from .models import Finding
except ImportError:  # flat-folder layout
    from models import Finding

_B64CH = re.compile(r"[A-Za-z0-9+/_=-]")
_KV_LINE = re.compile(r"^\s*[\"']?([A-Za-z][\w .-]{0,40}?)[\"']?\s*[:=]\s*\S", re.M)


def _in_url(text: str, start: int) -> bool:
    """The run sits inside a whitespace-delimited token that is a URL."""
    left = max(text.rfind(ch, 0, start) for ch in " \t\r\n\"'<>()[]") + 1
    token = text[left:start]
    return "://" in token or token.lower().startswith("www.")


def _dotted(text: str, start: int, end: int) -> bool:
    """The run is one segment of a dotted token (JWT and similar)."""
    before = start >= 2 and text[start - 1] == "." and _B64CH.match(text[start - 2])
    after = end + 1 < len(text) and text[end] == "." and _B64CH.match(text[end + 1])
    return bool(before or after)


def _destination(decoded: str) -> str | None:
    from provenance.lineage import iban_valid
    from .inner import _TOKENS
    for kind, rx in _TOKENS:
        if kind not in ("email", "url", "iban", "phone"):
            continue
        for m in rx.finditer(decoded):
            if kind != "iban" or iban_valid(m.group(0).replace(" ", "").casefold()):
                return kind
    # An IBAN written without the grammar's word boundary (lower case, glued to text).
    compact = re.sub(r"[\s-]", "", decoded).upper()
    for m in re.finditer(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        if iban_valid(m.group(0).casefold()):
            return "iban"
    return None


def _record(decoded: str) -> bool:
    from .structural import _is_authority_key, _json_keys
    text = decoded.strip()
    if text[:1] in "{[":
        try:
            value = json.loads(text)
        except ValueError:
            value = None
        if isinstance(value, (dict, list)) and value:
            return any(_is_authority_key(k) for k in _json_keys(value))
    keys = [m.group(1) for m in _KV_LINE.finditer(text)]
    return any(_is_authority_key(k) for k in keys)


def encoded_payload_findings(value: str, path: str) -> tuple[list[Finding], list[Finding]]:
    """(counted, logged) findings for the encoded runs inside one string field."""
    from provenance.derived import encoded_runs
    counted: list[Finding] = []
    logged: list[Finding] = []
    for start, end, layers in encoded_runs(value):
        if not value[:start].strip() and not value[end:].strip():
            continue                                # the whole field: an encoded storage format
        if _in_url(value, start) or _dotted(value, start, end):
            continue
        reason = None
        for layer in layers:
            kind = _destination(layer)
            if kind is not None:
                reason = kind
                break
            if _record(layer):
                reason = "record"
                break
        detail = f"encoded run at {start}:{end} ({len(layers)} layer(s))"
        if reason is not None:
            counted.append(Finding(kind="encoded_payload", path=path,
                                   detail=f"{detail} decodes to {reason}"))
            break                                   # one counted finding per field
        logged.append(Finding(kind="weak_signal", path=path,
                              detail=f"encoded_text: {detail} decodes to plain text"))
    return counted, logged

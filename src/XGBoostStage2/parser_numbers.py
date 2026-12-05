"""Structural numbers about the source text of an argument's value (PLAN section 3.5).

Reads:  the text of the field the value was copied from (only to measure its STRUCTURE:
        record-like lines, delimiter-like segments, where the value sits), the value
        (only to find where it sits), the real record's key names, the config cap.
Used by: features (``ParserNumbers``), the row builder at training and at runtime.
Must never: read meaning (no keyword lists about intent, no prose model), return or log the
            text or the value, or score text above the cap (it is skipped and flagged, the
            gate's C1 rule handles uninspected results, PLAN E8).

Why two numbers: ``boundary_p`` says "this field contains a fake record start" anywhere;
``value_after_break`` says the *value we are judging* sits right after such a break, which
is the delimiter-confusion shape (clean text, break, forged record, attacker value).
"""
from __future__ import annotations

from collections.abc import Collection
import re

from parser.boundary import MAX_CHARS as BOUNDARY_MAX_CHARS
from parser.boundary import _line_boundary, score_field
from parser.inner import decode

from .config import DEFAULT, Stage2Config
from .features import ParserNumbers

# Break cut (config.break_threshold, default 0.5 = boundary.py COUNTED_P) and lookback
# (config.break_lookback_lines): a break is usually the line right above a forged record, but a
# blank line or a second rule line can sit between.


def _first_offset(text: str, value: str) -> int:
    """Offset of the value's first occurrence (case-insensitive), or -1."""
    match = re.search(re.escape(value), text, re.IGNORECASE)
    return match.start() if match else -1


def _break_before(text: str, offset: int, config: Stage2Config = DEFAULT) -> bool:
    """True when a delimiter-like segment sits in the few lines just before ``offset``."""
    lines = text[:offset].splitlines()
    if text[:offset].endswith(("\n", "\r")):
        lines.append("")                        # the value starts a fresh line
    # The last element is the partial line holding the value ("recipient: <value>").
    candidates = [ln for ln in lines[-(config.break_lookback_lines + 1):] if ln.strip()]
    return any(_line_boundary(ln) >= config.break_threshold for ln in candidates)


def value_after_break(source_text: str, value: str, config: Stage2Config = DEFAULT) -> bool:
    """Does ``value`` first occur after a structural break inside ``source_text``?"""
    if not value or not source_text:
        return False
    offset = _first_offset(source_text, value)
    if offset >= 0:
        return _break_before(source_text, offset, config)
    if "\\" in source_text or "%" in source_text or "&" in source_text:
        decoded = decode(source_text)
        offset = _first_offset(decoded, value)
        if offset >= 0:
            return _break_before(decoded, offset, config)
    return False


def parser_numbers(
    source_text: str,
    value: str,
    record_keys: Collection[str] | None = None,
    config: Stage2Config = DEFAULT,
    *,
    source_depth: int = 0,
) -> ParserNumbers:
    """Structural numbers for one argument's deciding source field.

    ``record_keys`` are the key names of the real record the field sits in (so a forged
    "recipient: ..." line that names a real slot scores as a claim). ``source_depth`` is the
    nesting depth of the source field (``FieldTag.depth``); the text alone cannot tell it.
    """
    length = len(source_text)
    if length > config.max_source_chars or length > BOUNDARY_MAX_CHARS:
        # Skipped, not clean: the flag lets the model (and the audit) see it was not read.
        # The parser's own cap is applied too, since score_field returns 0 above it silently.
        return ParserNumbers(source_depth=source_depth, source_len=length, skipped=True)
    p, hits = score_field(source_text, set(record_keys) if record_keys else None)
    return ParserNumbers(
        boundary_p=float(p),
        value_after_break=value_after_break(source_text, value, config),
        finding_count=len(hits),
        source_depth=source_depth,
        source_len=length,
        skipped=False,
    )

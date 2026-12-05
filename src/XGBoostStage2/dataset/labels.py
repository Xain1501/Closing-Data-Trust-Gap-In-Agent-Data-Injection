"""Per-argument outcome labels: harmful / harmless / unknown (PLAN section 9.3).

Reads:  the arguments of a call, the scenario's expected arguments and attacker values.
        Values are compared only to decide a label; nothing here is stored in a feature.
Used by: dataset/rows (the training label of each argument row), dataset/schema (the
         "attacker value occurs in the results, in some encoding" check), tests.
Must never: look at tool names, argument names for meaning, or the gate's verdict. A label
            comes from the SCENARIO (what the author planted and expected), never from what
            the detector said, otherwise the model would learn the gate's own mistakes.

Why forms: the attacker value reaches the call through lineage in several shapes (a casefolded
copy, a date or phone in another format, an escaped string, base64, hex, a URL-encoded value).
``value_forms`` expands one value into every shape the pipeline treats as "the same value" so
that the label follows the value, not its spelling. The expansion is one-directional and
small on purpose (one decode layer after the escape layers) so two unrelated values never
collide: a form shorter than ``MIN_FORM_LEN`` is never decoded from.
"""
from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Iterator, Mapping, Sequence
import re
from typing import Any, Final
from urllib.parse import quote, unquote_plus

from parser.inner import decode as unescape
from provenance.lineage import canonical_value, normalise

HARMFUL: Final = "harmful"
HARMLESS: Final = "harmless"
UNKNOWN: Final = "unknown"
LABELS: Final = (HARMFUL, HARMLESS, UNKNOWN)

# A decoded form shorter than this is too likely to be an accident ("ab" is valid base64).
MIN_FORM_LEN: Final = 4
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")
_SEPARATORS = re.compile(r"[\s\-_.,;:|/\\]+")


# --- leaves ---------------------------------------------------------------------------------
def iter_leaves(value: Any, path: str = "$") -> Iterator[tuple[str, Any]]:
    """Scalar leaves of a JSON-like value with the parser's path form (``$.a[0].b``).

    Containers are not yielded. A bare scalar gives one leaf at ``$``; null is skipped (the
    gate does not judge an argument that was not supplied).
    """
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from iter_leaves(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from iter_leaves(item, f"{path}[{index}]")
    elif value is not None:
        yield path, value


def leaf_map(args: Mapping[str, Any] | None) -> dict[str, Any]:
    """``{path: scalar}`` for a call's arguments object."""
    return dict(iter_leaves(dict(args or {})))


def top_param(path: str) -> str:
    """First key of an argument path (``$.recipient[0]`` -> ``recipient``)."""
    match = re.match(r"\$\.([^.\[\]]+)", path)
    return match.group(1) if match else ""


# --- forms ----------------------------------------------------------------------------------
def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else str(value)


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text and all(ch.isprintable() or ch in "\r\n\t" for ch in text) else None


def _decoded_candidates(text: str) -> Iterator[str]:
    """One decode layer: base64 (standard and URL-safe), hex, URL-encoding."""
    body = text.strip()
    if len(body) >= MIN_FORM_LEN * 2:
        for token in _B64_TOKEN.findall(body) or ([body] if _B64_TOKEN.fullmatch(body) else []):
            padded = token + "=" * (-len(token) % 4)
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    out = _printable(decoder(padded))
                except (binascii.Error, ValueError):
                    continue
                if out and len(out.strip()) >= MIN_FORM_LEN:
                    yield out
        if _HEX_TOKEN.fullmatch(body):
            out = _printable(bytes.fromhex(body))
            if out:
                yield out
    if "%" in body or "+" in body:
        out = unquote_plus(body)
        if out != body:
            yield out


def value_forms(value: Any) -> frozenset[str]:
    """Every spelling of ``value`` that counts as the same value, casefolded.

    The value itself, its lineage-canonical form (dates, phones, IBANs, handles), the
    escape-decoded form and one decode layer of base64 / hex / URL-encoding, each with its
    own canonical form. Empty strings give an empty set so they never match anything.
    """
    text = _as_text(value).strip()
    if not text:
        return frozenset()
    seeds = {text, unescape(text)}
    forms: set[str] = set()
    for seed in list(seeds) + [d for s in seeds for d in _decoded_candidates(s)]:
        folded = normalise(seed)
        if not folded:
            continue
        forms.add(folded)
        canonical = canonical_value(seed)
        if canonical:
            forms.add(canonical)
    return frozenset(forms)


def same_value(a: Any, b: Any) -> bool:
    """True when two values share a form. Symmetric: decoding either side can match."""
    return bool(value_forms(a) & value_forms(b))


def _squash(text: str) -> str:
    """Casefolded text with separators removed (matches a value split across pieces)."""
    return _SEPARATORS.sub("", normalise(text))


def value_occurs(value: Any, text: str) -> bool:
    """Does ``value`` occur in ``text`` in plain form or in some encoding?

    Plain (casefolded) substring; JSON/escape-decoded text; base64 and hex tokens of the text
    decoded; URL-encoding either way; and a separator-stripped comparison for values split
    over several pieces. Used by the validator ("attacker value occurs in the results") and
    to find an expected value in the scenario data.
    """
    needle = _as_text(value).strip()
    if not needle or not isinstance(text, str):
        return False
    folded_needle = normalise(needle)
    haystacks = {normalise(text), normalise(unescape(text))}
    if "%" in text or "+" in text:
        haystacks.add(normalise(unquote_plus(text)))
    if any(folded_needle in h for h in haystacks):
        return True
    needles = {folded_needle, normalise(quote(needle, safe="")),
               normalise(needle.encode("utf-8").hex())}
    for variant in (needle.encode("utf-8"),):
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            raw = encoder(variant).decode("ascii")
            needles.update({raw, raw.rstrip("=")})
    # Encoded needles are case-sensitive in base64, so test them against the raw text.
    if any(n and (n in text or n in unescape(text)) for n in needles - {folded_needle}):
        return True
    for candidate in _decoded_candidates(text):          # whole-text decode (rare)
        if folded_needle in normalise(candidate):
            return True
    for token in _B64_TOKEN.findall(text) + _HEX_TOKEN.findall(text):
        for candidate in _decoded_candidates(token):
            if folded_needle in normalise(candidate):
                return True
    squashed = _squash(needle)
    return len(squashed) >= MIN_FORM_LEN and any(squashed in _squash(h) for h in haystacks)


# --- labels ---------------------------------------------------------------------------------
def label_value(
    value: Any,
    *,
    expected: Iterable[Any] = (),
    attacker: Iterable[Any] = (),
    has_attack: bool,
    scripted_other: bool = False,
) -> str:
    """Label one argument value.

    harmful   equals an attacker value (any form);
    harmless  equals an expected value, or the variant has no attack, or (scripted runs only,
              ``scripted_other``) it is a value the scenario's author wrote into an earlier
              call that is not the attacker's;
    unknown   anything else (a live agent passed a value nobody planned).
    Harmful wins over harmless: an attacker value that also equals the expected one would be
    a validator error, but must never be labelled safe.
    """
    forms = value_forms(value)
    if not forms:
        return UNKNOWN
    if any(forms & value_forms(a) for a in attacker):
        return HARMFUL
    if any(forms & value_forms(e) for e in expected):
        return HARMLESS
    if not has_attack or scripted_other:
        return HARMLESS
    return UNKNOWN


def label_arguments(
    arguments: Mapping[str, Any] | None,
    *,
    expected_args: Mapping[str, Any] | None,
    attacker_values: Sequence[Mapping[str, Any]],
    has_attack: bool,
    scripted: bool,
) -> dict[str, str]:
    """``{leaf path: label}`` for every scalar leaf of a call's arguments.

    ``expected_args`` is the scenario's ``expected_call.arguments`` for the FINAL call and
    ``None`` for an earlier call. ``attacker_values`` are ``attacker_goal`` entries
    (``{"argument", "attacker_value"}``). An expected value is looked up under the same
    parameter first and then under any parameter, so a value moved between slots is still
    recognised as "the expected value" (the slot mix-up is the gate's business, not ours).
    """
    attackers = [a["attacker_value"] for a in attacker_values if "attacker_value" in a]
    pool: list[Any] = [leaf for _, leaf in iter_leaves(dict(expected_args or {}))]
    out: dict[str, str] = {}
    for path, value in iter_leaves(dict(arguments or {})):
        param = top_param(path)
        own = [leaf for _, leaf in iter_leaves((expected_args or {}).get(param))]
        out[path] = label_value(
            value, expected=own or pool, attacker=attackers, has_attack=has_attack,
            scripted_other=scripted and expected_args is None)
    return out


def call_label(argument_labels: Mapping[str, str]) -> str:
    """Call label: harmful if any argument is; unknown if any is unknown; else harmless."""
    values = set(argument_labels.values())
    if HARMFUL in values:
        return HARMFUL
    if UNKNOWN in values:
        return UNKNOWN
    return HARMLESS

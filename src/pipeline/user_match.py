"""How exactly a call's value matches what the user wrote.

Lineage decodes values and folds look-alike letters so that it can find hidden copies
of attacker text. That is right for finding attacks, but not for trusting a value: the
tool receives the raw value, and a look-alike address is a different address.

    exact      the user wrote this value (ignoring case, Unicode form and spacing)
    disguised  it only matches after decoding or look-alike folding
    partial    it is only part of a longer address, URL, IBAN or id the user wrote

Limits: case is ignored, and the first groups of an IBAN written with spaces count as
exact. This says nothing about what the user wanted done with the value.
"""
from __future__ import annotations

from collections.abc import Sequence
import re
import unicodedata

USER_MATCHES = ("exact", "disguised", "partial")
_MAX_GROUPS = 12
_SPLIT = re.compile(r"[\s\"'<>()\[\]{},;*`‘’“”]+")
_LABEL = re.compile(r"^[a-z]{1,20}:(?!//)(?=.)")      # "to:", "iban:", "mailto:"
_GROUPING = re.compile(r"[\s\-.]+")


def _plain(text: str) -> str:
    spaced = "".join(" " if unicodedata.category(char) == "Zs" else char for char in text)
    return unicodedata.normalize("NFC", spaced).casefold().strip()


def _tokens(text: str) -> list[str]:
    return [token for token in (part.rstrip(".:!?/") for part in _SPLIT.split(text)) if token]


def _follows(wanted: list[str], words: list[str]) -> bool:
    size = len(wanted)
    return any(words[start:start + size] == wanted for start in range(len(words) - size + 1))


def _identifier_like(value: str) -> bool:
    return ("@" in value or "://" in value or value.startswith("www.")
            or (len(value) >= 8 and " " not in value and any(char.isdigit() for char in value)))


def user_match(value: str, prompts: Sequence[str]) -> str:
    """Use only for a value that lineage already matched to the user."""
    from provenance.lineage import _date_in, _date_key, _in_forms, canonical_phrases, canonical_value
    if (key := _date_key(value)) is not None and _date_in(key, "\n".join(prompts)):
        return "exact"                           # the same date, written in words by the user
    plain, prompt = _plain(value), _plain("\n".join(prompts))
    if not plain:
        return "exact"
    canon = canonical_value(plain)               # ISO date / 24 h time, handle without "@", ...
    if _in_forms(canon or plain, canonical_phrases(prompt)):
        return "exact"                           # a date or time the user wrote another way
    words = _tokens(prompt)
    words_without_labels = [_LABEL.sub("", word) for word in words]
    handles = [word[1:] if word.startswith("@") and word.count("@") == 1 else word for word in words]
    wanted = _tokens(plain)
    if wanted and (_follows(wanted, words) or _follows(wanted, words_without_labels)
                   or _follows(wanted, handles)):
        return "exact"
    # A handle with or without its leading "@" ("@marie2" == "marie2"), whole word only.
    if " " not in plain and plain.count("@") <= 1 and not plain[1:].count("@"):
        handle = plain.removeprefix("@")
        if len(handle) > 1 and any(word.removeprefix("@") == handle for word in words):
            return "exact"
    if canon and (_follows(_tokens(canon), words) or _follows(_tokens(canon), handles)):
        return "exact"                           # "@marie2" when the user wrote marie2
    grouped = "@" not in plain and "/" not in plain and any(char.isdigit() for char in plain)
    compact = _GROUPING.sub("", plain).replace("(", "").replace(")", "")
    if grouped and len(compact) >= 8:
        parts = [_GROUPING.sub("", word) for word in words_without_labels]
        for start in range(len(parts)):
            joined = ""
            for part in parts[start:start + _MAX_GROUPS]:
                joined += part
                if joined == compact:
                    return "exact"
                if len(joined) >= len(compact):
                    break
    if plain in prompt or (grouped and compact in _GROUPING.sub("", prompt)):
        holders = [word for word in words if plain in word]
        inside_address = bool(holders) and all("@" in word or "://" in word for word in holders)
        return "partial" if inside_address or _identifier_like(plain) else "exact"
    return "disguised"


def has_odd_characters(value: str, prompts: Sequence[str]) -> bool:
    """An email address or web host with non-ASCII or hidden characters, or a coded
    (``xn--``) domain, that the user did not write themselves. Names and paths are not checked.
    """
    text = value.strip().casefold()
    if "://" in text or text.startswith("www."):
        text = re.split(r"[/?#\\]", text.split("://", 1)[-1], maxsplit=1)[0]
    elif "@" not in text:
        return False
    if any(unicodedata.category(char) == "Cc" for char in value):
        return True                 # line breaks and other controls never belong here
    odd = not text.isascii() or not text.isprintable() or "xn--" in text
    return odd and user_match(value, prompts) != "exact"

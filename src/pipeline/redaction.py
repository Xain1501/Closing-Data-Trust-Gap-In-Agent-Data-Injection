"""Gate-policy-7 section 7: references and masks, so no raw value reaches the record."""
from __future__ import annotations

from hashlib import sha256
import hmac
import logging
import os
import secrets
from typing import Any

from clone.canonical import canonical_json

KEY_ENV = "GATE_AUDIT_KEY"
_MIN_KEY_BYTES = 32
_warned = False


class Redactor:
    """One per run. ``mode`` is "hmac" (env key) or "per_run" (random salt, memory only)."""

    def __init__(self) -> None:
        global _warned
        key = os.environ.get(KEY_ENV, "").encode("utf-8", "surrogateescape")
        if len(key) >= _MIN_KEY_BYTES:
            self.mode, self._prefix, self._key = "hmac", "hmac:", key
            return
        self.mode, self._prefix, self._key = "per_run", "salted:", secrets.token_bytes(32)
        if not _warned:
            _warned = True
            logging.getLogger(__name__).warning(
                "%s is unset or shorter than %d bytes: value references use a per-run salt "
                "and only match within one run.", KEY_ENV, _MIN_KEY_BYTES)

    def ref(self, value: Any) -> str:
        data = canonical_json(value).encode("utf-8", "surrogatepass")
        return self._prefix + hmac.new(self._key, data, sha256).hexdigest()[:16]


def mask(value: Any, kind: str) -> str:
    text = value if isinstance(value, str) else canonical_json(value)
    if kind in ("date", "bool"):
        return text
    if kind == "text":
        return f"<text len={len(text)}>"
    shown = min(4, max(0, len(text) - 4))          # at least 4 characters stay hidden
    return "*" * max(4, len(text) - shown) + (text[-shown:] if shown else "")

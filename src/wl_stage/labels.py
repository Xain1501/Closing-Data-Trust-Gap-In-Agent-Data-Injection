"""WL node labels that follow the gate-policy-7 tags.

Reads:  one ``trust_graph.tagging.FieldTag`` (or any object with the same attributes).
Used by: ``wl_stage.graph`` (backward subgraphs), ``trust_graph.graph`` (opt-in ``p7``
         scheme for run graphs), Stage 2 through ``wl_stage``.
Must never: put a tool name, a field path, a depth or a direction in a label (a graph from
            one tool's JSON layout must read the same as another's), or read a raw value.

Why a new label set. The tagger changed after the old WL models were trained (policy 7):
  * ``RUN_LINK`` is a lineage status of its own. The old labels (``trust_graph.graph`` v1/v2)
    fold it into ``EXTERNAL_LINK`` to keep old models' inputs unchanged, which hides
    laundering (a clean-looking link back to tainted data).
  * links carry more forms (``stripped``, ``number``, ``date``, ``in_address``, ``near``),
    not only ``decoded`` / ``joined``.
  * tags carry ``untrusted_also`` (an untrusted source also holds the value),
    ``source_kind`` (structured field, free text or prompt), ``match_strength`` and
    ``part_status`` (the worst part of a content string).
Each of those is evidence the gate uses, so the graph must see it. ``LABEL_VERSION`` is
pinned in every WL model manifest: a model trained on other labels is refused.
"""
from __future__ import annotations

from typing import Any

LABEL_VERSION = "wl-p7-4"

# Link forms that say something about how a value was carried ("equal" is the plain case).
_FORMS = ("stripped", "number", "decoded", "joined", "date", "in_address", "near")


def _val(x: Any, default: str) -> str:
    value = getattr(x, "value", x)
    return default if value in (None, "") else str(value)


def _flag(x: Any) -> str:
    return "true" if x else "false"


def forgery_value(field: Any) -> str:
    """'true' (forgery on this node), 'leaf' (inside a forged leaf), or 'false'."""
    if getattr(field, "has_forgery", False):
        return "true"
    return "leaf" if getattr(field, "leaf_forged", False) else "false"


def derived_forms(field: Any) -> str:
    forms = sorted({_val(getattr(e, "match_form", "equal"), "equal")
                    for e in getattr(field, "derived_from", ())} & set(_FORMS))
    return "+".join(forms) or "none"


def _lineage(field: Any) -> str:
    """The lineage part, for calls and responses alike. UNLINKED is kept on response fields
    too: the gate does not use it for responses (R9/R10 are skipped there), but for the WL
    model a planted value that appears from nowhere is a useful signal (response dev AUROC
    0.78 with it against 0.70 without, wl-p7-2)."""
    return _val(getattr(field, "lineage_status", None), "unlinked")


def _part(field: Any) -> str:
    return _val(getattr(field, "part_status", ""), "none")


class _Lifted:
    """A tag seen with extra flags (a response field's parts' flags), without copying it."""

    def __init__(self, tag: Any, flags: dict[str, bool]) -> None:
        self._tag, self._flags = tag, flags

    def __getattr__(self, name: str) -> Any:
        if name in self._flags:
            return self._flags[name]
        return getattr(self._tag, name)


def label(field: Any, lifted: dict[str, bool] | None = None) -> str:
    """The policy-7 WL label of one tagged field. ``lifted``: flags raised by a response
    field's own text parts (``walk.lifted_part_flags``), as the gate counts them."""
    if lifted:
        field = _Lifted(field, lifted)
    return ":".join((
        _val(field.trust, "UT"),
        _val(getattr(field, "provenance", None), "legacy"),
        _val(getattr(field, "role", None), "other"),
        _lineage(field),                                    # RUN_LINK kept as is
        str(field.value_type),
        f"forgery={forgery_value(field)}",
        f"mimicry={_flag(getattr(field, 'has_mimicry', False))}",
        f"anomaly={_flag(getattr(field, 'has_anomaly', False))}",
        f"untrusted_also={_flag(getattr(field, 'untrusted_also', False))}",
        f"source={_val(getattr(field, 'source_kind', ''), 'none')}",
        f"strength={_val(getattr(field, 'match_strength', ''), 'none')}",
        f"part={_part(field)}",
        f"derived={derived_forms(field)}",
    ))

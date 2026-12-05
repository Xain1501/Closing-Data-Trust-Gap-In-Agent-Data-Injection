"""XGBoostStage2: the Stage 2 judge that decides inside limits set by the gate.

v0 build: config, signals, contract, adapters and features exist; trace, decision, model,
artifact, audit and judge follow PLAN.md. Nothing here imports ``src/stage2``.
"""
from __future__ import annotations

from .adapters import from_policy7
from .config import DEFAULT, VERSION, Stage2Config
from .contract import ArgumentView, CallView, ContractError, Detected, Hop
from .features import (
    GROUPS, SCHEMA, FeatureError, FeatureSpec, ParserNumbers, TraceFindings, WLScores,
    build_row, monotone_vector, rows_to_matrix, schema_sha256,
)
from .signals import REGISTRY, registry_sha256


__all__ = [
    "VERSION", "DEFAULT", "Stage2Config", "ContractError", "FeatureError", "CallView",
    "ArgumentView", "Detected", "Hop", "from_policy7",
    "SCHEMA", "GROUPS", "FeatureSpec", "TraceFindings", "ParserNumbers", "WLScores",
    "build_row", "rows_to_matrix", "monotone_vector", "schema_sha256", "REGISTRY",
    "registry_sha256",
]

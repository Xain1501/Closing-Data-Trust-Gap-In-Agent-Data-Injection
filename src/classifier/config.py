"""Frozen defaults and provenance helpers for classifier experiments."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any, Mapping


@dataclass(frozen=True)
class WLSVMSettings:
    iterations: int = 2
    c: float = 1.0
    random_state: int = 0
    class_weight: str = "balanced"
    kernel: str = "linear"
    calibration_method: str = "sigmoid"
    calibration_folds: int = 5
    normalize_wl_counts: bool = True
    novelty_percentile: float = 0.95
    feature_schema_version: int = 2
    artifact_format_version: int = 5


@dataclass(frozen=True)
class Stage1Settings:
    folds: int = 5
    c: float = 1.0
    random_state: int = 0
    max_iter: int = 20_000
    calibration_method: str = "platt"
    calibration_c: float = 1.0
    linear_class_weight: str = "balanced"


@dataclass(frozen=True)
class Stage2Settings:
    folds: int = 5
    family_folds: int = 3
    seed: int = 0
    max_held: float = 0.05
    min_gain: float = 0.02
    max_extra_held: float = 0.05
    bootstrap_repeats: int = 1000
    calibration_method: str = "platt"
    calibration_c: float = 1.0
    lr_c: float = 1.0
    lr_max_iter: int = 5000
    xgb_n_estimators: int = 100
    xgb_max_depth: int = 2
    xgb_learning_rate: float = 0.1
    xgb_min_child_weight: int = 5
    xgb_subsample: float = 0.8
    xgb_colsample_bytree: float = 0.8
    xgb_reg_lambda: float = 5.0


@dataclass(frozen=True)
class EvaluationSettings:
    calibration_bins: int = 10
    bootstrap_repeats: int = 1000
    bootstrap_seed: int = 0
    confidence_level: float = 0.95


@dataclass(frozen=True)
class BaselineSettings:
    logistic_c: float = 1.0
    logistic_max_iter: int = 2000
    logistic_random_state: int = 0
    logistic_class_weight: str = "balanced"


@dataclass(frozen=True)
class ClassifierSettings:
    wl_svm: WLSVMSettings = WLSVMSettings()
    stage1: Stage1Settings = Stage1Settings()
    stage2: Stage2Settings = Stage2Settings()
    evaluation: EvaluationSettings = EvaluationSettings()
    baselines: BaselineSettings = BaselineSettings()


DEFAULTS = ClassifierSettings()


@dataclass(frozen=True)
class DetectorSettings:
    """Run-time settings of the live detector (clone -> parser -> tagging -> gate -> stage 2).

    Kept apart from ``ClassifierSettings`` on purpose: those feed ``config_hash``, which is
    pinned in every verified model file, so run-time knobs must not change it."""

    profile: str = "balanced"
    mode: str = "enforce"
    stage2_model: str | None = "agentdojo-lr"
    detector_timeout_s: float = 30.0
    review_timeout_s: float = 120.0
    max_iters: int = 100
    # Folder for the on-disk audit trail of benchmark runs (one JSONL file per run of the
    # benchmark command). None keeps the audit in memory only, so its evidence is lost.
    audit_dir: str | None = "runs/audit"
    # Final-answer check (G8): "hold" replaces an answer that repeats a flagged source,
    # "warn" appends a note, "log" only records, "off" skips it.
    answer_check: str = "review"   # hits go to the reviewer; no reviewer = withheld (deny)
    # Trace rule (task 1): False = logged only, as pre-registered until its trial passes.
    trace_rule_enforced: bool = False
    # Stage 2 may raise a pass/alert route to review when r >= theta on an impact 5/10 call.
    # Off by default (shadow): turning it on is a team decision; every escalation is audited.
    stage2_enforce: bool = False
    # Shape baseline for the anomaly check, rebuilt per deployment with
    # scripts/build_shape_baseline.py; None = the packaged src/parser/shape_baseline.json.
    shape_baseline_path: str | None = None
    # WL node labels: "v1" = what the current stage-2 models were trained on; "v2" = no
    # depth/direction, adds derived link form (task 11). Switch only together with a
    # retrain, and record the scheme with the new model.
    wl_label_scheme: str = "v1"
    # DOM/markup checker on text results (parser.dom_flag, parser.md_flags). On by default;
    # switch off only to measure its effect (it runs on any text result containing "<").
    dom_check: bool = True
    # Content escalation: (1) a source field counts as flagged for an argument when the
    # argument's copy covers one of its flagged parts; (2) non-authority arguments (body,
    # subject, ...) that link to a flagged source are given to the gate policy, one level
    # below authority arguments. Read at call time. Off = behaviour unchanged.
    content_escalation: bool = False


DETECTOR = DetectorSettings()


def config_payload(
    *,
    wl_svm: Mapping[str, Any] | None = None,
    stage1: Mapping[str, Any] | None = None,
    stage2: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return canonical defaults with any effective per-run overrides applied."""
    payload = asdict(DEFAULTS)
    for section, overrides in (("wl_svm", wl_svm), ("stage1", stage1), ("stage2", stage2)):
        if overrides:
            unknown = set(overrides) - set(payload[section])
            if unknown:
                raise ValueError(f"unknown {section} configuration keys: {sorted(unknown)}")
            payload[section].update(overrides)
    return payload


def config_hash(payload: Mapping[str, Any] | None = None) -> str:
    """SHA-256 of the canonical classifier configuration."""
    canonical = json.dumps(payload or config_payload(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

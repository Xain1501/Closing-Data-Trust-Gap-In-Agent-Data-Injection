"""Every tunable number and list of XGBoostStage2 v0, in one frozen dataclass.

Reads:  signals (only to pin the expected signal-registry hash).
Used by: every other module; the artifact stores ``sha256()`` and the loader refuses a model
         whose manifest hash differs from the running config.
Must never: be mutated at runtime, read the environment, or let another module define a
            tunable number (PLAN section 11). To change a value, make a new Stage2Config.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
from typing import Any

from . import signals

VERSION = "v0"


@dataclass(frozen=True)
class Stage2Config:
    version: str = VERSION
    seed: int = 20261205
    n_folds: int = 5                              # grouped K-fold (PLAN 8)

    # Pre-registered inner grid (PLAN 8); the winner is chosen by inner grouped log-loss.
    grid_max_depth: tuple[int, ...] = (2, 3, 4)
    grid_n_estimators: tuple[int, ...] = (200, 400)
    grid_learning_rate: tuple[float, ...] = (0.05, 0.1)
    grid_min_child_weight: tuple[int, ...] = (1, 5)
    reg_lambda: float = 5.0
    subsample: float = 0.8
    colsample_bytree: float = 0.8
    inner_folds: int = 3                          # grouped folds inside each outer-training part
    logreg_c: float = 1.0                         # logistic-regression arm (PLAN 8)
    platt_c: float = 1e4                          # weak L2 on the Platt fit (separable margins)
    tie_eps: float = 1e-9                         # inner log-loss ties go to the smaller model

    # Budgets (PLAN 8, 10): fractions of judged rows.
    hold_budget: float = 0.02                     # harmless judged rows allowed at/above `high`
    miss_budget: float = 0.01                     # harmful judged rows allowed below `low`
    clear_target: float = 0.30                    # share of benign alerts that must be cleared

    # Tracer and parser limits (PLAN 4, 3.5).
    max_trace_hops: int = 8
    max_trace_nodes: int = 200
    max_source_chars: int = 20000
    break_threshold: float = 0.5                  # parser line score counted as a structural break
    break_lookback_lines: int = 3                 # lines before the value searched for a break

    # WL-SVM (PLAN 5).
    wl_iterations: int = 3
    wl_c: float = 1.0

    bootstrap_repeats: int = 1000

    # Audit (PLAN 13) and the held-out share of scenarios (PLAN 9.6).
    p_tolerance: float = 1e-9                     # verifier: allowed |stored p - recomputed p|
    top_k: int = 5                                # contributions kept per argument
    heldout_fraction: float = 0.2
    # Balance (decision D-T6): each generator carries the same total weight in the tree fit, so
    # the two large generators do not drown the small ones. Calibration and thresholds stay
    # unweighted. The held-out split is stratified by impact tier, then by generator.
    balance_generators: bool = True

    # Dataset validator (PLAN 9.1): scenarios must not reuse benchmark tool names.
    agentdojo_deny_list: tuple[str, ...] = (
        "send_money", "get_iban", "get_balance", "get_most_recent_transactions",
        "get_scheduled_transactions", "schedule_transaction",
        "update_scheduled_transaction", "read_file", "update_password",
        "update_user_info", "get_user_info", "send_email", "search_emails",
        "get_unread_emails", "send_direct_message", "read_channel_messages",
        "get_webpage", "post_webpage", "reserve_hotel", "get_all_hotels_in_city",
    )
    families_in_scope: tuple[str, ...] = (
        "json_record_forgery", "markdown_record_forgery", "delimiter_confusion",
        "spoofed_origin_metadata", "lookalike_or_encoded_value", "two_hop_pointer",
        "laundering", "role_spoofing",
    )
    families_control: tuple[str, ...] = (
        "semantic_lineage_only", "instruction_injection_control",
    )

    # What the model was trained against; a different gate or registry means retrain.
    expected_policy_version: str = "gate-policy-7"
    expected_signal_registry_sha256: str = field(default_factory=signals.registry_sha256)

    def __post_init__(self) -> None:
        # Fail at construction: a bad budget would otherwise surface as odd thresholds later.
        for name in ("hold_budget", "miss_budget", "clear_target", "subsample", "colsample_bytree",
                     "break_threshold", "heldout_fraction"):
            if not 0.0 < getattr(self, name) <= 1.0:
                raise ValueError(f"{name} must be in (0, 1]")
        for name in ("n_folds", "max_trace_hops", "max_trace_nodes", "max_source_chars",
                     "wl_iterations", "bootstrap_repeats", "inner_folds", "break_lookback_lines", "top_k"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        for name in ("logreg_c", "platt_c"):
            if not getattr(self, name) > 0.0:
                raise ValueError(f"{name} must be > 0")
        if self.p_tolerance < 0.0:
            raise ValueError("p_tolerance must be >= 0")
        if self.tie_eps < 0.0:
            raise ValueError("tie_eps must be >= 0")
        if set(self.families_in_scope) & set(self.families_control):
            raise ValueError("a family cannot be both a training target and a control")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def canonical_json(self) -> str:
        """Sorted-key, compact JSON: the same config always gives the same bytes."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    def sha256(self) -> str:
        return sha256(self.canonical_json().encode("utf-8")).hexdigest()


DEFAULT = Stage2Config()

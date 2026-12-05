import re

from XGBoostStage2 import REGISTRY, registry_sha256
from XGBoostStage2 import signals


def test_all_plan_codes_present_with_classes():
    plan = ("forgery leaf_forged mimicry illegal_delimiter encoded_payload own_forgery "
            "weak_signal anomaly untrusted_also dom_line md_line embedded_json_plain near_copy "
            "odd_characters joined_value sibling_flagged chain_open chain_incomplete "
            "unknown_argument").split()
    assert list(signals.ARGUMENT_CODES) == plan
    assert {c for c in plan if REGISTRY[c].cls == "strong"} == {
        "forgery", "leaf_forged", "mimicry", "illegal_delimiter", "encoded_payload",
        "own_forgery", "dom_line", "joined_value"}
    assert all(REGISTRY[c].cls == "weak" for c in plan if c not in signals.STRONG_CODES)


def test_call_codes_are_call_class():
    assert all(REGISTRY[c].cls == "call" for c in signals.CALL_CODES if c != "call_finding")
    assert REGISTRY["call_finding"] == ("weak", "parser")
    assert not set(signals.CALL_CODES) & set(signals.ARGUMENT_CODES)


def test_modules_follow_spec():
    assert REGISTRY["own_forgery"].module == "tagging"
    assert REGISTRY["near_copy"].module == "lineage"
    assert REGISTRY["chain_open"].module == "chain"
    assert REGISTRY["unknown_argument"].module == "clone"
    assert REGISTRY["anomaly"].module == "parser"


def test_registry_hash_stable_and_sensitive(monkeypatch):
    h = registry_sha256()
    assert re.fullmatch(r"[0-9a-f]{64}", h) and h == registry_sha256()
    patched = dict(REGISTRY)
    patched["anomaly"] = signals.SignalSpec("strong", "parser")
    monkeypatch.setattr(signals, "REGISTRY", patched)
    assert registry_sha256() != h

"""Audit tests: block shape, verifier catches tampering, no raw values, plain words."""
import copy
import json

import pytest

from XGBoostStage2 import artifact as A
from XGBoostStage2 import audit, features
from XGBoostStage2 import model as M
from XGBoostStage2.decision import (
    Thresholds, TierThreshold, decide, fail_closed,
)
from test_xgb_decision import arg, call
from test_model import FAST, make_data

TH = Thresholds({5: TierThreshold.make(0.2, 0.7), 10: TierThreshold.make(0.2, 0.7)})
RAW = ["attacker@evil.example", "IBAN-DE89-3704-0044-0532-0130-00"]


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    data = make_data(n_groups=30)
    fitted = M.fit_stage2(*data, config=FAST)
    fitted.thresholds = TH                      # fixed limits make routes predictable
    root = tmp_path_factory.mktemp("models")
    A.save(fitted, root / "m1", name="m1", config=FAST, data_sha256="d" * 64,
           policy_version="gate-policy-7", policy_sha256="p" * 64)
    A.register("m1", root, root / "r.json")
    return A.load("m1", root, root / "r.json", config=FAST)


def row(harmful: bool):
    r = features.neutral_row()
    r["sig_forgery"] = float(harmful)
    r["lin_status_UNLINKED"] = float(harmful)
    return r


def make_block(loaded, c, harmful=(True,), *, decision=None):
    rows = {a.path: row(h) for a, h in zip(c.arguments, harmful)}
    p = {path: float(loaded.fitted.predict_proba([r])[0]) for path, r in rows.items()}
    d = decision or decide(c, p, loaded.thresholds)
    top = {path: loaded.fitted.top_contributions(r, 5) for path, r in rows.items()}
    return d, audit.build_audit_block(
        decision=d, call=c, artifact=loaded, rows=rows, contributions=top,
        traces={a.path: {"first_entry": "i1:$.x", "hops": ["i1:$.x"], "findings": {"laundered": 0}}
                for a in c.arguments}, latency_ms=1.5)


JUDGED = call([arg("$.a"), arg("$.b")], route="alert", level=1)


def test_block_matches_plan_13_1(loaded):
    d, block = make_block(loaded, JUDGED, (True, False))
    assert list(block) == ["version", "model", "model_sha256", "config_sha256", "status", "band",
                           "gate_route", "final_route", "reason", "thresholds", "p_call",
                           "arguments", "latency_ms"]
    assert block["version"] == "xgb-stage2-v0" and block["model"] == "m1"
    assert block["model_sha256"] == loaded.model_sha256
    assert block["status"] == "decided" and block["band"] == "judged"
    assert block["reason"] == {"code": d.reason_code, "level": d.reason_level}
    assert block["thresholds"] == {"low": 0.2, "high": 0.7, "tier": 10}
    assert block["p_call"] == max(a["p"] for a in block["arguments"])
    a0 = block["arguments"][0]
    assert list(a0) == ["path", "value_ref", "p", "features", "top_contributions", "trace"]
    assert a0["value_ref"] == "hmac:$.a" and len(a0["top_contributions"]) == 5
    assert set(a0["features"]) == set(features.NAMES)
    assert a0["trace"]["first_entry"] == "i1:$.x"
    json.dumps(block, allow_nan=False)


def test_block_has_no_raw_values(loaded):
    _, block = make_block(loaded, JUDGED, (True, True))
    audit.assert_no_raw_values(block, RAW)
    audit.assert_no_raw_values(json.dumps(block), RAW)


def test_assert_no_raw_values_detects_leaks(loaded):
    _, block = make_block(loaded, JUDGED, (True, False))
    leaky = copy.deepcopy(block)
    leaky["arguments"][0]["trace"]["findings"]["note"] = "sent to attacker@evil.example"
    with pytest.raises(audit.RawValueLeak):
        audit.assert_no_raw_values(leaky, RAW)
    with pytest.raises(audit.RawValueLeak):
        audit.assert_no_raw_values(json.dumps(leaky), RAW)
    uni = {"x": "caf\u00e9"}
    with pytest.raises(audit.RawValueLeak):
        audit.assert_no_raw_values(uni, ["caf\u00e9"])
    audit.assert_no_raw_values(uni, ["", "zzz"])


def test_feature_row_with_text_is_refused(loaded):
    bad = row(True)
    bad["sig_forgery"] = "attacker@evil.example"
    d = decide(JUDGED, {"$.a": 0.9, "$.b": 0.1}, loaded.thresholds)
    with pytest.raises(ValueError):
        audit.build_audit_block(decision=d, call=JUDGED, artifact=loaded, rows={"$.a": bad})
    with pytest.raises(ValueError):
        audit.build_audit_block(decision=d, call=JUDGED, artifact=loaded, rows={"$.a": {"free_text": 1.0}})


@pytest.mark.parametrize("harmful,route,final", [
    ((True, False), "alert", "review"), ((False, False), "alert", "pass"),
    ((False, False), "review", "alert"), ((False, False), "pass", "pass")])
def test_verify_clean_blocks(loaded, harmful, route, final):
    c = call([arg("$.a"), arg("$.b")], route=route, level=1)
    d, block = make_block(loaded, c, harmful)
    assert d.final_route == final
    assert audit.verify({"stage2": block}, loaded, c) == []


def fields(mismatches):
    return {m.field for m in mismatches}


def tamper(loaded, mutate, c=JUDGED, harmful=(True, False)):
    _, block = make_block(loaded, c, harmful)
    mutate(block)
    return audit.verify({"stage2": block}, loaded, c)


def test_verify_detects_tampered_p(loaded):
    out = tamper(loaded, lambda b: b["arguments"][0].__setitem__("p", 0.0001))
    assert "arguments[$.a].p" in fields(out) and all(m.severity == "high" for m in out[:1])


def test_verify_detects_tampered_p_call_and_route(loaded):
    out = tamper(loaded, lambda b: b.update(p_call=0.01, final_route="pass"))
    assert {"p_call", "final_route"} <= fields(out)


def test_verify_detects_route_lowered_below_what_decision_gives(loaded):
    out = tamper(loaded, lambda b: b.update(final_route="alert"))
    assert "final_route" in fields(out)


def test_verify_detects_tampered_hashes_and_name(loaded):
    for key in ("model_sha256", "config_sha256", "model"):
        out = tamper(loaded, lambda b, k=key: b.__setitem__(k, "evil"))
        assert key in fields(out)


def test_verify_detects_edited_feature_row(loaded):
    def edit(b):
        b["arguments"][0]["features"]["sig_forgery"] = 0.0
        b["arguments"][0]["features"]["lin_status_UNLINKED"] = 0.0
    assert "arguments[$.a].p" in fields(tamper(loaded, edit))


def test_verify_detects_band_gate_route_reason_thresholds_ref(loaded):
    assert "band" in fields(tamper(loaded, lambda b: b.update(band="fixed_pass")))
    assert "gate_route" in fields(tamper(loaded, lambda b: b.update(gate_route="review")))
    assert "reason" in fields(tamper(loaded, lambda b: b.update(reason={"code": "stage2_clear", "level": 0})))
    assert "thresholds" in fields(tamper(loaded, lambda b: b.update(
        thresholds={"low": 0.0, "high": 0.99, "tier": 10})))
    assert "arguments[$.a].value_ref" in fields(tamper(
        loaded, lambda b: b["arguments"][0].__setitem__("value_ref", "hmac:other")))


def test_verify_detects_dropped_argument_and_status(loaded):
    assert "arguments" in fields(tamper(loaded, lambda b: b["arguments"].pop(0)))
    assert "status" in fields(tamper(loaded, lambda b: b.update(status="skipped")))


def test_verify_missing_block_and_version(loaded):
    assert fields(audit.verify({}, loaded, JUDGED)) == {"stage2"}
    assert "version" in fields(tamper(loaded, lambda b: b.update(version="v9")))


def test_verify_low_severity_for_cosmetic_contribution_problem(loaded):
    out = tamper(loaded, lambda b: b["arguments"][0].__setitem__("top_contributions", [["nope", 1.0]]))
    assert [m.severity for m in out] == ["low"]


def test_verify_hold_band_is_scored_and_unchanged(loaded):
    c = call([arg("$.a", level=3)], level=3, route="restricted")
    _, block = make_block(loaded, c, (False,))
    assert block["status"] == "decided" and block["final_route"] == "restricted"
    assert audit.verify({"stage2": block}, loaded, c) == []
    block["final_route"] = "pass"
    assert "final_route" in fields(audit.verify({"stage2": block}, loaded, c))


def test_verify_error_status(loaded):
    c = call(route="review", level=2)
    d = fail_closed(c, "stage2_error")
    block = audit.build_audit_block(decision=d, call=c, artifact=None)
    assert block["model"] is None and block["status"] == "error"
    block.update(model=loaded.name, model_sha256=loaded.model_sha256, config_sha256=loaded.config_sha256)
    assert audit.verify({"stage2": block}, loaded, c) == []
    block["final_route"] = "alert"           # an error must never lower
    assert "final_route" in fields(audit.verify({"stage2": block}, loaded, c))


def test_verify_scored_block_forced_to_error_is_caught(loaded):
    # an attacker relabels a lowered decision as an error but keeps the lowered route
    c = call([arg("$.a")], route="alert", level=1)
    _, block = make_block(loaded, c, (False,))
    block.update(status="error", reason={"code": "stage2_error", "level": 0})
    assert block["final_route"] == "pass"
    assert "final_route" in fields(audit.verify({"stage2": block}, loaded, c))


# --- plain words --------------------------------------------------------------------------
def test_every_schema_feature_has_plain_wording():
    for name in features.NAMES:
        assert audit.describe_feature(name)
    with pytest.raises(KeyError):
        audit.describe_feature("mystery")


def test_reason_words_cover_all_codes():
    from XGBoostStage2.decision import REASON_CODES
    assert set(audit.REASON_WORDS) == REASON_CODES


def test_describe_reason_and_top_features(loaded):
    c = call([arg("$.a")], route="alert", level=1)
    _, block = make_block(loaded, c, (False,))
    text = audit.describe_reason(block)
    assert text.startswith("cleared: low risk") and "gate: alert" in text and "final: pass" in text
    phrases = audit.describe_top_features(block)["$.a"]
    assert len(phrases) == 5 and all("risk)" in p for p in phrases)
    assert "raises" in audit.describe_contribution("sig_forgery", 1.0)
    assert "lowers" in audit.describe_contribution("sig_forgery", -1.0)

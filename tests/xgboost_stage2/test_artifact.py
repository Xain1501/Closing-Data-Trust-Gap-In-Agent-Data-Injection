"""Artifact tests: save, hash, register, load, and every refusal path."""
import json

import joblib
import numpy as np
import pytest

from XGBoostStage2 import Stage2Config, features
from XGBoostStage2 import artifact as A
from XGBoostStage2 import model as M
from test_model import FAST, make_data

COMMON = dict(name="m1", config=FAST, data_sha256="d" * 64,
              policy_version="gate-policy-7", policy_sha256="p" * 64, git_commit="abc123")


@pytest.fixture(scope="module")
def data():
    return make_data(n_groups=30)


@pytest.fixture(scope="module")
def fitted(data):
    return M.fit_stage2(*data, config=FAST)


@pytest.fixture
def env(tmp_path, fitted):
    """A saved, registered artifact: (root, registry_path)."""
    root, reg = tmp_path / "models", tmp_path / "hashes.json"
    A.save(fitted, root / "m1", **COMMON)
    A.register("m1", root, reg)
    return root, reg


def test_save_writes_manifest_per_plan12(tmp_path, fitted):
    m = A.save(fitted, tmp_path / "m1", **COMMON)
    assert (tmp_path / "m1" / "model.joblib").exists() and (tmp_path / "m1" / "manifest.json").exists()
    disk = json.loads((tmp_path / "m1" / "manifest.json").read_text())
    assert disk == m
    for key in ("name", "version", "created", "model_sha256", "config_sha256", "schema_sha256",
                "data_sha256", "policy_version", "policy_sha256", "signal_registry_sha256",
                "thresholds", "hyperparameters", "library_versions", "git_commit",
                "provisional", "metrics"):
        assert key in m
    assert m["model_sha256"] == A.sha256_bytes((tmp_path / "m1" / "model.joblib").read_bytes())
    assert m["schema_sha256"] == features.schema_sha256() and m["config_sha256"] == FAST.sha256()
    assert m["provisional"] is False and {"xgboost", "scikit-learn"} <= set(m["library_versions"])


def test_same_seed_same_artifact_hash(tmp_path, data):
    a = M.fit_stage2(*data, config=FAST)
    b = M.fit_stage2(*data, config=FAST)
    ma = A.save(a, tmp_path / "a", **COMMON)
    mb = A.save(b, tmp_path / "b", **COMMON)
    assert ma["model_sha256"] == mb["model_sha256"]


def test_roundtrip_predictions_identical(env, fitted, data):
    root, reg = env
    loaded = A.load("m1", root, reg, config=FAST)
    rows = data[0][:40]
    assert np.array_equal(loaded.fitted.predict_proba(rows), fitted.predict_proba(rows))
    assert loaded.thresholds.to_dict() == fitted.thresholds.to_dict()
    assert loaded.fitted.feature_names == fitted.feature_names
    assert loaded.model_sha256 == json.loads(reg.read_text())["m1"]
    assert loaded.config_sha256 == FAST.sha256()


def test_ablation_arm_roundtrip(tmp_path, data):
    arm = M.fit_arm("gate_only", *data, config=FAST)
    A.save(arm, tmp_path / "g", **{**COMMON, "name": "g"})
    A.register("g", tmp_path, tmp_path / "r.json")
    loaded = A.load("g", tmp_path, tmp_path / "r.json", config=FAST)
    assert loaded.fitted.feature_names == arm.feature_names
    assert np.array_equal(loaded.fitted.predict_proba(data[0][:10]), arm.predict_proba(data[0][:10]))


def test_unregistered_refused(tmp_path, fitted):
    A.save(fitted, tmp_path / "m1", **COMMON)
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", tmp_path, tmp_path / "none.json", config=FAST)
    assert e.value.code == "stage2_unavailable" and "not registered" in str(e.value)


def test_shipped_registry_holds_the_official_model_and_it_loads():
    """The registry ships one model, the one the pipeline runs, and it verifies and loads."""
    registry = A.read_registry(A.DEFAULT_REGISTRY)
    assert list(registry) == ["xgboost-stage2"]
    loaded = A.load("xgboost-stage2", A.DEFAULT_ROOT)
    assert loaded.model_sha256 == registry["xgboost-stage2"] and loaded.manifest["wl_model"]["name"] == "wl-svm"


def test_tampered_model_bytes_refused_before_unpickling(env, monkeypatch):
    root, reg = env
    path = root / "m1" / "model.joblib"
    path.write_bytes(path.read_bytes() + b"x")

    def boom(*a, **k):
        raise AssertionError("joblib.load must not run before the hash check")
    monkeypatch.setattr(A.joblib, "load", boom)
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", root, reg, config=FAST)
    assert e.value.code == "stage2_unavailable" and "hash" in str(e.value)


def test_missing_model_file_refused(env):
    root, reg = env
    (root / "m1" / "model.joblib").unlink()
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", root, reg, config=FAST)
    assert e.value.code == "stage2_unavailable"


def test_manifest_hash_disagreeing_with_registry_refused(env):
    root, reg = env
    mp = root / "m1" / "manifest.json"
    m = json.loads(mp.read_text())
    m["model_sha256"] = "0" * 64
    mp.write_text(json.dumps(m))
    with pytest.raises(A.ArtifactError, match="manifest does not match"):
        A.load("m1", root, reg, config=FAST)


def test_registry_hash_edit_refused(env):
    root, reg = env
    reg.write_text(json.dumps({"m1": "1" * 64}))
    with pytest.raises(A.ArtifactError, match="differs from the registry"):
        A.load("m1", root, reg, config=FAST)


def test_doctored_manifest_thresholds_refused(env):
    root, reg = env
    mp = root / "m1" / "manifest.json"
    m = json.loads(mp.read_text())
    m["thresholds"]["10"]["high"] = 0.999
    mp.write_text(json.dumps(m))
    with pytest.raises(A.ArtifactError, match="disagrees"):
        A.load("m1", root, reg, config=FAST)


def test_schema_mismatch_refused(env, monkeypatch):
    root, reg = env
    monkeypatch.setattr(A.features, "schema_sha256", lambda: "f" * 64)
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", root, reg, config=FAST)
    assert e.value.code == "stage2_policy_mismatch" and "schema" in str(e.value)


def test_config_mismatch_refused(env):
    root, reg = env
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", root, reg, config=Stage2Config(seed=1, **{}))
    assert e.value.code == "stage2_policy_mismatch" and "config" in str(e.value)


def test_signal_registry_mismatch_refused(env):
    root, reg = env
    mp = root / "m1" / "manifest.json"
    m = json.loads(mp.read_text())
    m["signal_registry_sha256"] = "0" * 64
    mp.write_text(json.dumps(m))
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", root, reg, config=FAST)
    assert e.value.code == "stage2_policy_mismatch"


def test_policy_version_mismatch_refused(tmp_path, fitted):
    A.save(fitted, tmp_path / "m1", **{**COMMON, "policy_version": "gate-policy-6"})
    A.register("m1", tmp_path, tmp_path / "r.json")
    with pytest.raises(A.ArtifactError) as e:
        A.load("m1", tmp_path, tmp_path / "r.json", config=FAST)
    assert e.value.code == "stage2_policy_mismatch"


def test_provisional_cannot_be_registered_or_loaded(tmp_path, fitted):
    A.save(fitted, tmp_path / "m1", **{**COMMON, "provisional": True})
    reg = tmp_path / "r.json"
    with pytest.raises(A.ArtifactError, match="provisional"):
        A.register("m1", tmp_path, reg)
    assert A.read_registry(reg) == {}
    # even if someone hand-writes the registry entry, the loader refuses
    sha = json.loads((tmp_path / "m1" / "manifest.json").read_text())["model_sha256"]
    A.write_registry({"m1": sha}, reg)
    with pytest.raises(A.ArtifactError, match="provisional"):
        A.load("m1", tmp_path, reg, config=FAST)
    assert A.load("m1", tmp_path, reg, config=FAST, allow_provisional=True).name == "m1"


def test_register_refuses_swapped_model_file(tmp_path, fitted):
    A.save(fitted, tmp_path / "m1", **COMMON)
    (tmp_path / "m1" / "model.joblib").write_bytes(b"not the model")
    with pytest.raises(A.ArtifactError, match="differs from its manifest"):
        A.register("m1", tmp_path, tmp_path / "r.json")


def test_register_is_idempotent_but_refuses_rebinding(env, tmp_path, fitted, data):
    root, reg = env
    assert A.register("m1", root, reg) == A.read_registry(reg)["m1"]
    other = M.fit_stage2(*make_data(n_groups=30, seed=9), config=FAST)
    A.save(other, root / "m1", **COMMON)
    with pytest.raises(A.ArtifactError, match="already registered"):
        A.register("m1", root, reg)


@pytest.mark.parametrize("name", ["../x", "a/b", "", ".hidden", "a..b", "a b"])
def test_bad_names_refused(name, tmp_path, fitted):
    with pytest.raises(A.ArtifactError):
        A.save(fitted, tmp_path / "x", **{**COMMON, "name": name})
    with pytest.raises(A.ArtifactError):
        A.load(name, tmp_path, tmp_path / "r.json")


def test_registry_helpers(tmp_path):
    reg = tmp_path / "sub" / "r.json"
    assert A.read_registry(reg) == {}
    A.write_registry({"b": "2", "a": "1"}, reg)
    assert list(json.loads(reg.read_text())) == ["a", "b"]
    reg.write_text("[1]")
    with pytest.raises(A.ArtifactError):
        A.read_registry(reg)
    reg.write_text("{broken")
    with pytest.raises(A.ArtifactError):
        A.read_registry(reg)


def test_wl_is_pinned_not_embedded(tmp_path, data):
    """The WL scorer belongs to the WL stage: Stage 2 stores only its name and hash."""
    from test_model import fake_wl_fit, fake_wl_oof
    f = M.fit_stage2(*data, config=FAST, graphs=[0.3] * len(data[0]),
                     wl_oof=fake_wl_oof, wl_fit=fake_wl_fit)
    with pytest.raises(A.ArtifactError, match="wl_model"):
        A.save(f, tmp_path / "w", **{**COMMON, "name": "w"})
    pin = {"name": "wl-svm", "sha256": "a" * 64}
    A.save(f, tmp_path / "w", **{**COMMON, "name": "w"}, wl_model=pin)
    A.register("w", tmp_path, tmp_path / "r.json")
    loaded = A.load("w", tmp_path, tmp_path / "r.json", config=FAST)
    assert loaded.fitted.wl is None and loaded.manifest["wl_model"] == pin
    manifest = tmp_path / "w" / "manifest.json"
    manifest.write_text(manifest.read_text().replace("a" * 64, "b" * 64))
    with pytest.raises(A.ArtifactError):          # a doctored pin disagrees with the hashed file
        A.load("w", tmp_path, tmp_path / "r.json", config=FAST)

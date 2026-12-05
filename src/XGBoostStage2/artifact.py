"""Save, verify and load a trained Stage 2 model; the hash registry.

Reads:  a FittedStage2 (save), and on load: the registry, ``manifest.json``, ``model.joblib``.
Used by: the training/register scripts, the runtime judge and the audit verifier.
Must never: call ``joblib.load`` before the file's sha256 matches the registry, register a
            provisional model, trust the manifest over the registry for the model hash, or
            accept a model whose schema, config or signal registry differs from the running
            code. Unpickling runs code, so the hash check is the whole security boundary.

Layout: ``<root>/<name>/model.joblib`` and ``manifest.json`` (PLAN 12). The registry
(``models/hashes.json``) maps name -> model sha256 and is edited only through ``register``.

Error codes map to PLAN 6.4: ``stage2_unavailable`` (not registered / bad hash / missing
file) and ``stage2_policy_mismatch`` (schema, config, signal registry or policy differ).
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import platform
import re
from typing import Any

import joblib
import numpy as np
import sklearn
import xgboost

from . import features, signals
from .config import DEFAULT, Stage2Config
from .decision import REASON_POLICY_MISMATCH, REASON_UNAVAILABLE, Thresholds
from .model import FittedStage2

MODEL_FILE = "model.joblib"
MANIFEST_FILE = "manifest.json"
DEFAULT_REGISTRY = Path(__file__).parent / "models" / "hashes.json"
# Where training saves and the pipeline loads models (factory: ``MODELS.parent / "xgboost_stage2"``).
DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "models" / "xgboost_stage2"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]*\Z")


class ArtifactError(RuntimeError):
    """The artifact cannot be used. ``code`` is the Stage 2 fail-closed reason."""

    def __init__(self, message: str, code: str = REASON_UNAVAILABLE) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LoadedArtifact:
    """A verified model plus the identity the audit block quotes."""

    name: str
    fitted: FittedStage2
    manifest: Mapping[str, Any]
    model_sha256: str
    config_sha256: str

    @property
    def thresholds(self) -> Thresholds:
        return self.fitted.thresholds


def sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def _check_name(name: str) -> str:
    # The name becomes a directory: no separators, no "..", no empty string.
    if not isinstance(name, str) or not _NAME.match(name) or ".." in name:
        raise ArtifactError(f"invalid model name: {name!r}")
    return name


def _dump(obj: Any) -> bytes:
    buf = io.BytesIO()
    joblib.dump(obj, buf, compress=0)
    return buf.getvalue()


def _library_versions() -> dict[str, str]:
    return {"python": platform.python_version(), "xgboost": xgboost.__version__,
            "scikit-learn": sklearn.__version__, "numpy": np.__version__,
            "joblib": joblib.__version__}


def _atomic_write(path: Path, data: bytes) -> None:
    # Write-then-rename so a crash never leaves a half-written file the loader could read.
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --- registry -----------------------------------------------------------------------------
def read_registry(path: Path | str = DEFAULT_REGISTRY) -> dict[str, str]:
    """name -> model sha256. A missing file is an empty registry; a malformed one is an error."""
    p = Path(path)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ArtifactError(f"registry unreadable: {exc}") from None
    if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ArtifactError("registry must be a JSON object of name -> sha256")
    return data


def write_registry(registry: Mapping[str, str], path: Path | str = DEFAULT_REGISTRY) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(p, (json.dumps(dict(sorted(registry.items())), indent=2) + "\n").encode())


# --- save ---------------------------------------------------------------------------------
def save(
    fitted: FittedStage2,
    directory: Path | str,
    *,
    name: str,
    config: Stage2Config = DEFAULT,
    data_sha256: str,
    policy_version: str,
    policy_sha256: str,
    git_commit: str = "unknown",
    provisional: bool = False,
    metrics: Mapping[str, Any] | None = None,
    created: str | None = None,
    wl_model: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Write ``model.joblib`` and ``manifest.json`` into ``directory``; returns the manifest.

    ``directory`` is the artifact directory itself (``<root>/<name>``). The model hash is
    taken over the exact bytes written. ``provisional`` must be True for any model trained on
    policy-6 adapter views; such a manifest can never be registered.
    """
    _check_name(name)
    # The WL-SVM is not stored here: it is the WL stage's own artifact (``wl_stage.artifact``,
    # saved by the trainer). ``wl_model`` pins its name and hash; the judge refuses to score
    # when the running WL detector holds a different model.
    if fitted.wl is not None and not wl_model:
        raise ArtifactError("a model trained with WL needs wl_model (save the WL stage model first)")
    wl_pin = dict(wl_model) if wl_model else None
    # Thresholds and column list ride inside the hashed file too (PLAN 12 lists three parts;
    # "meta" is an addition): the manifest is not hash-protected, so a doctored manifest
    # must not be able to change a threshold or the feature set the model scores.
    blob = _dump({"xgb": fitted.xgb, "calibrator": fitted.calibrator, "wl": None,
                  "meta": {"wl_model": wl_pin,
                           "thresholds": fitted.thresholds.to_dict(),
                           "feature_names": list(fitted.feature_names),
                           "estimator": fitted.estimator,
                           "params": json.loads(json.dumps(fitted.params, default=_json_default))}})
    manifest: dict[str, Any] = {
        "name": name,
        "version": config.version,
        "created": created or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_file": MODEL_FILE,
        "model_sha256": sha256_bytes(blob),
        "config_sha256": config.sha256(),
        "schema_sha256": features.schema_sha256(),
        "data_sha256": data_sha256,
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
        "signal_registry_sha256": signals.registry_sha256(),
        "thresholds": fitted.thresholds.to_dict(),
        "hyperparameters": fitted.params,
        "feature_names": list(fitted.feature_names),
        "estimator": fitted.estimator,
        "wl_model": wl_pin,
        "library_versions": _library_versions(),
        "git_commit": git_commit,
        "provisional": bool(provisional),
        "metrics": dict(metrics) if metrics is not None else {},
    }
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    _atomic_write(out / MODEL_FILE, blob)
    _atomic_write(out / MANIFEST_FILE,
                  (json.dumps(manifest, indent=2, sort_keys=True, default=_json_default) + "\n").encode())
    return manifest


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    raise TypeError(f"not JSON serialisable: {type(obj).__name__}")


# --- register -----------------------------------------------------------------------------
def _read_manifest(directory: Path) -> dict[str, Any]:
    try:
        return json.loads((directory / MANIFEST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ArtifactError(f"manifest unreadable: {exc}") from None


def register(name: str, root: Path | str, registry_path: Path | str = DEFAULT_REGISTRY) -> str:
    """Add ``name`` to the registry. Refused for provisional models or on any hash mismatch.

    This is the manual, reviewed step of PLAN 12. It recomputes the hash from the file, so
    a swapped model file cannot be registered under a manifest that vouches for another.
    """
    _check_name(name)
    directory = Path(root) / name
    manifest = _read_manifest(directory)
    if manifest.get("provisional", True):
        raise ArtifactError("a provisional model can never be registered")
    try:
        actual = sha256_bytes((directory / MODEL_FILE).read_bytes())
    except OSError as exc:
        raise ArtifactError(f"model file unreadable: {exc}") from None
    if actual != manifest.get("model_sha256"):
        raise ArtifactError("model file hash differs from its manifest")
    if manifest.get("name") != name:
        raise ArtifactError("manifest name differs from the directory name")
    registry = read_registry(registry_path)
    if name in registry and registry[name] != actual:
        raise ArtifactError(f"{name!r} is already registered with a different hash")
    registry[name] = actual
    write_registry(registry, registry_path)
    return actual


# --- load ---------------------------------------------------------------------------------
def load(
    name: str,
    root: Path | str,
    registry_path: Path | str = DEFAULT_REGISTRY,
    config: Stage2Config = DEFAULT,
    allow_provisional: bool = False,
) -> LoadedArtifact:
    """Verify, then load. Every refusal is an ArtifactError carrying the fail-closed code.

    Order: registered name -> manifest agrees with the registry -> file bytes hash to the
    registered value -> schema, config, signal-registry and policy pins -> only then
    ``joblib.load``, from the same bytes that were hashed (no second read to race against).
    """
    _check_name(name)
    registry = read_registry(registry_path)
    if name not in registry:
        raise ArtifactError(f"model {name!r} is not registered")
    expected = registry[name]
    directory = Path(root) / name
    manifest = _read_manifest(directory)
    try:
        blob = (directory / MODEL_FILE).read_bytes()
    except OSError as exc:
        raise ArtifactError(f"model file unreadable: {exc}") from None
    if sha256_bytes(blob) != expected:
        raise ArtifactError("model file hash differs from the registry")
    if manifest.get("model_sha256") != expected or manifest.get("name") != name:
        raise ArtifactError("manifest does not match the registry entry")
    if manifest.get("provisional", True) and not allow_provisional:
        raise ArtifactError("provisional model refused")

    mismatch = REASON_POLICY_MISMATCH
    if manifest.get("schema_sha256") != features.schema_sha256():
        raise ArtifactError("feature schema differs from the running code", mismatch)
    if manifest.get("config_sha256") != config.sha256():
        raise ArtifactError("config hash differs from the manifest", mismatch)
    if manifest.get("signal_registry_sha256") != signals.registry_sha256():
        raise ArtifactError("signal registry differs from the one the model was trained on",
                            mismatch)
    if manifest.get("policy_version") != config.expected_policy_version:
        raise ArtifactError("policy version differs from the one the model was trained on",
                            mismatch)

    try:
        parts = joblib.load(io.BytesIO(blob))
        meta = parts["meta"]
        if parts.get("wl") is not None:
            raise ValueError("embedded WL models are no longer accepted (use the WL stage)")
        wl_pin = meta.get("wl_model")
        fitted = FittedStage2(
            xgb=parts["xgb"], calibrator=parts["calibrator"], wl=None,
            thresholds=Thresholds.from_dict(meta["thresholds"]), params=dict(meta["params"]),
            report=dict(manifest.get("metrics", {})),
            feature_names=tuple(meta["feature_names"]), estimator=meta["estimator"])
    except Exception as exc:        # a corrupt-but-hash-matching file is still unavailable
        raise ArtifactError(f"model could not be restored: {exc}") from None
    if (manifest.get("thresholds") != fitted.thresholds.to_dict()
            or manifest.get("feature_names") != list(fitted.feature_names)
            or manifest.get("estimator") != fitted.estimator
            or manifest.get("wl_model") != wl_pin):
        raise ArtifactError("manifest disagrees with the hashed model file", mismatch)
    return LoadedArtifact(name=name, fitted=fitted, manifest=manifest,
                          model_sha256=expected, config_sha256=manifest["config_sha256"])

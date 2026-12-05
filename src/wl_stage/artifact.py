"""Save, register, verify and load a WL-SVM path model (its own registry, apart from Stage 2).

Layout: ``<root>/<name>/model.joblib`` + ``manifest.json``; registry ``wl_stage/models/
hashes.json`` (name -> sha256 of model.joblib), changed only by ``register``.
Must never: ``joblib.load`` bytes whose sha256 is not the registered one (unpickling runs
            code), register a provisional model, or load a model trained on other labels or
            another gate policy.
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
import re
from typing import Any

import joblib

from .labels import LABEL_VERSION
from .scorer import WLConfig, WLPathScorer

MODEL_FILE = "model.joblib"
MANIFEST_FILE = "manifest.json"
DEFAULT_REGISTRY = Path(__file__).parent / "models" / "hashes.json"
DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "models" / "wl_svm"
EXPECTED_POLICY = "gate-policy-7"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]*\Z")


class WLArtifactError(RuntimeError):
    """The WL model cannot be used. ``code``: ``wl_unavailable`` or ``wl_policy_mismatch``."""

    def __init__(self, message: str, code: str = "wl_unavailable") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LoadedWL:
    name: str
    scorer: WLPathScorer
    config: WLConfig
    manifest: Mapping[str, Any]
    model_sha256: str


def _check_name(name: str) -> None:
    if not isinstance(name, str) or not _NAME.match(name):
        raise WLArtifactError(f"bad model name {name!r}")


def sha256_bytes(blob: bytes) -> str:
    return sha256(blob).hexdigest()


def _atomic_write(path: Path, blob: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, path)


def read_registry(path: Path | str = DEFAULT_REGISTRY) -> dict[str, str]:
    p = Path(path)
    if not p.exists():
        return {}
    data = json.loads(p.read_text(encoding="utf-8") or "{}")
    if not isinstance(data, dict):
        raise WLArtifactError("registry is not a JSON object")
    return {str(k): str(v) for k, v in data.items()}


def save(scorer: WLPathScorer, directory: Path | str, *, name: str, data_sha256: str,
         policy_version: str = EXPECTED_POLICY, git_commit: str = "unknown",
         provisional: bool = False, trained_by: str = "wl_stage",
         metrics: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Write the fitted scorer and its manifest into ``directory`` (``<root>/<name>``)."""
    _check_name(name)
    if scorer.mode == "unfitted":
        raise WLArtifactError("an unfitted scorer cannot be saved")
    buffer = io.BytesIO()
    joblib.dump({"scorer": scorer, "config": scorer.config.to_dict()}, buffer)
    blob = buffer.getvalue()
    manifest = {
        "name": name,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_file": MODEL_FILE,
        "model_sha256": sha256_bytes(blob),
        "label_version": scorer.config.label_version,
        "config": scorer.config.to_dict(),
        "config_sha256": scorer.config.sha256(),
        "policy_version": policy_version,
        "mode": scorer.mode, "reason": scorer.reason, "base_rate": scorer.base_rate,
        "data_sha256": data_sha256, "git_commit": git_commit,
        "provisional": bool(provisional), "trained_by": trained_by,
        "metrics": dict(metrics or {}),
    }
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    _atomic_write(out / MODEL_FILE, blob)
    _atomic_write(out / MANIFEST_FILE, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    return manifest


def _manifest(directory: Path) -> dict[str, Any]:
    try:
        return json.loads((directory / MANIFEST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WLArtifactError(f"manifest unreadable: {exc}") from None


def register(name: str, root: Path | str = DEFAULT_ROOT,
             registry_path: Path | str = DEFAULT_REGISTRY) -> str:
    _check_name(name)
    directory = Path(root) / name
    manifest = _manifest(directory)
    if manifest.get("provisional", True):
        raise WLArtifactError("a provisional model can never be registered")
    actual = sha256_bytes((directory / MODEL_FILE).read_bytes())
    if actual != manifest.get("model_sha256") or manifest.get("name") != name:
        raise WLArtifactError("model file or name differs from its manifest")
    registry = read_registry(registry_path)
    if name in registry and registry[name] != actual:
        raise WLArtifactError(f"{name!r} is already registered with a different hash")
    registry[name] = actual
    Path(registry_path).parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(Path(registry_path),
                  (json.dumps(dict(sorted(registry.items())), indent=2) + "\n").encode())
    return actual


def load(name: str, root: Path | str = DEFAULT_ROOT,
         registry_path: Path | str = DEFAULT_REGISTRY,
         allow_provisional: bool = False) -> LoadedWL:
    """Registry -> manifest -> hash of the exact bytes -> label/policy pins -> unpickle."""
    _check_name(name)
    registry = read_registry(registry_path)
    if name not in registry:
        raise WLArtifactError(f"WL model {name!r} is not registered")
    expected = registry[name]
    directory = Path(root) / name
    manifest = _manifest(directory)
    try:
        blob = (directory / MODEL_FILE).read_bytes()
    except OSError as exc:
        raise WLArtifactError(f"model file unreadable: {exc}") from None
    if sha256_bytes(blob) != expected:
        raise WLArtifactError("model file hash differs from the registry")
    if manifest.get("model_sha256") != expected or manifest.get("name") != name:
        raise WLArtifactError("manifest does not match the registry entry")
    if manifest.get("provisional", True) and not allow_provisional:
        raise WLArtifactError("provisional model refused")
    if manifest.get("label_version") != LABEL_VERSION:
        raise WLArtifactError("WL labels differ from the running code", "wl_policy_mismatch")
    if manifest.get("policy_version") != EXPECTED_POLICY:
        raise WLArtifactError("gate policy differs from training", "wl_policy_mismatch")
    try:
        parts = joblib.load(io.BytesIO(blob))
        scorer: WLPathScorer = parts["scorer"]
        config = WLConfig.from_dict(parts["config"])
    except Exception as exc:     # noqa: BLE001 - a corrupt-but-matching file is unavailable
        raise WLArtifactError(f"model could not be restored: {exc}") from None
    if config.to_dict() != manifest.get("config"):
        raise WLArtifactError("manifest config disagrees with the hashed file", "wl_policy_mismatch")
    return LoadedWL(name=name, scorer=scorer, config=config, manifest=manifest,
                    model_sha256=expected)

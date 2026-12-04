"""A saved stage 2 model, and loading it only after its hashes are checked.

A model folder holds ``model.joblib`` (stage 1 for both graphs and the stage 2 model)
and ``model.json`` (the manifest):

    model_sha256    SHA-256 of model.joblib
    config, config_sha256   how it was trained, and the hash of that config
    data, data_sha256       SHA-256 of each training data file, and of the list
    versions        Python and library versions it was saved with
    approved        always false: this version runs only in shadow mode

``load_verified`` needs the caller to name the expected model hash (from a file the
team has reviewed, never from the folder itself). It checks the manifest and the model
file before loading, because loading a joblib file can run code. A model is refused if
anything differs, including the library versions.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
import re
from typing import Any

import joblib
import numpy as np
import sklearn
import xgboost

from stage2.features_v3 import NAMES as V3_NAMES
from stage2.models import INPUTS, Stage1, Stage2, fit_stage2, input_table, stage1_scores


def uses_v3(inputs: Sequence[str]) -> bool:
    return bool(set(inputs) & set(V3_NAMES))

FORMAT = 1
MODEL_FILE = "model.joblib"
MANIFEST = "model.json"
_HASH = re.compile(r"[0-9a-f]{64}")


class UnverifiedModel(Exception):
    """The model was not loaded because a check failed."""


@dataclass
class Bundle:
    node: Stage1 | None          # None for v4: it does not read the stage 1 WL scores
    session: Stage1 | None
    stage2: Any                  # Stage2, or stage2.v4.V4Model


def train(rows: Sequence[Mapping[str, Any]], *, model: str, inputs: str, seed: int,
          xgb_params: Mapping[str, Any] | None = None, max_held: float | None = None) -> Bundle:
    """The same method as the comparison (``compare_stage2.py``), on all rows."""
    table = input_table(rows, stage1_scores(rows, seed=seed))
    extra = {} if max_held is None else {"max_held": max_held}
    stage2 = fit_stage2(model, rows, table, INPUTS[inputs], seed=seed, xgb_params=xgb_params, **extra)
    stage2 = replace(stage2, oof=np.zeros(0))           # training scores are not needed to score
    return Bundle(Stage1().fit(rows, "node"), Stage1().fit(rows, "session"), stage2)


def file_sha256(path: Path) -> str:
    digest = sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _json_sha256(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _versions() -> dict[str, str]:
    return {"python": ".".join(platform.python_version_tuple()[:2]), "scikit-learn": sklearn.__version__,
            "xgboost": xgboost.__version__, "numpy": np.__version__, "joblib": joblib.__version__}


def _data_sha256(data: Mapping[str, str]) -> str:
    return sha256("".join(f"{name} {digest}\n" for name, digest in sorted(data.items())).encode()).hexdigest()


def save(bundle: Bundle, folder: Path, *, data_files: Sequence[Path], config: Mapping[str, Any]) -> Path:
    """Save the model and its manifest. Returns the manifest's path."""
    folder.mkdir(parents=True, exist_ok=False)
    joblib.dump(bundle, folder / MODEL_FILE, compress=3)
    data = {Path(path).name: file_sha256(Path(path)) for path in data_files}
    manifest = {
        "format": FORMAT, "model_file": MODEL_FILE, "model_sha256": file_sha256(folder / MODEL_FILE),
        "config": dict(config), "config_sha256": _json_sha256(dict(config)),
        "data": data, "data_sha256": _data_sha256(data),
        "name": bundle.stage2.name, "inputs": list(bundle.stage2.inputs), "theta": bundle.stage2.theta,
        "versions": _versions(), "approved": False,
    }
    path = folder / MANIFEST
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


@dataclass(frozen=True)
class Stage2Model:
    """A verified model, ready to score one call's row."""

    bundle: Bundle
    model_sha256: str
    theta: float
    manifest: Mapping[str, Any]

    @property
    def per_argument(self) -> bool:
        """True if the model reads features_v3 inputs: score one row per authority argument."""
        return uses_v3(self.bundle.stage2.inputs)

    @property
    def is_v4(self) -> bool:
        from stage2.v4 import V4Model
        return isinstance(self.bundle.stage2, V4Model)

    def theta_for(self, impact: Any) -> float:
        """The cut-off on r = P x impact for a call of this impact. v4 models have one cut-off
        on P per tier, written here on the r scale so the record and the auditor's r >= theta
        check stay as they are. Older models have one theta on r for every tier."""
        if self.is_v4 and isinstance(impact, int):
            cut = self.bundle.stage2.theta_for(impact)
            return math.inf if cut is None else cut * impact
        return self.theta

    def score_row(self, row: Mapping[str, Any]) -> tuple[float, dict[str, float]]:
        """P for one row, and the inputs it used. A missing input is an error, never 0."""
        if self.is_v4:
            model = self.bundle.stage2
            p = float(model.predict_rows([row])[0])
            return p, {name: float(row["features"][name]) for name in model.inputs}
        rows = [row]
        table = input_table(rows, {"n": self.bundle.node.score(rows), "g": self.bundle.session.score(rows)})
        p = float(self.bundle.stage2.predict(table)[0])
        inputs = [name for name in self.bundle.stage2.inputs if not name.startswith("wl:")]
        return p, {name: float(table[0][name]) for name in inputs}


def load_verified(manifest_path: Path, expected_sha256: Any) -> Stage2Model:
    if not isinstance(expected_sha256, str) or not _HASH.fullmatch(expected_sha256):
        raise UnverifiedModel("the expected model hash must be given as 64 lowercase hex characters")
    manifest_path = Path(manifest_path)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise UnverifiedModel(f"the manifest cannot be read: {type(error).__name__}") from None
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise UnverifiedModel("unknown manifest format")
    if manifest.get("approved") is not False:
        raise UnverifiedModel("only unapproved models are loaded: this version runs stage 2 in shadow mode")
    name = manifest.get("model_file")
    if name != MODEL_FILE:
        raise UnverifiedModel("unexpected model file name")
    if manifest.get("model_sha256") != expected_sha256:
        raise UnverifiedModel("the manifest names another model than the one expected")
    config, data = manifest.get("config"), manifest.get("data")
    if not isinstance(config, dict) or manifest.get("config_sha256") != _json_sha256(config):
        raise UnverifiedModel("the config does not match its hash")
    if not isinstance(data, dict) or manifest.get("data_sha256") != _data_sha256(data):
        raise UnverifiedModel("the data list does not match its hash")
    saved, here = manifest.get("versions"), _versions()
    if saved != here:
        # Name the mismatch so another environment knows what to install (requirements.txt
        # pins the versions the models were saved with).
        diff = (", ".join(f"{k} saved {saved.get(k)!r}, here {here.get(k)!r}"
                          for k in sorted(set(saved) | set(here)) if saved.get(k) != here.get(k))
                if isinstance(saved, dict) else "no versions recorded")
        raise UnverifiedModel(f"the model was saved with other library versions: {diff}")
    model_path = manifest_path.parent / MODEL_FILE
    if not model_path.is_file() or file_sha256(model_path) != expected_sha256:
        raise UnverifiedModel("the model file does not match the expected hash")
    bundle = joblib.load(model_path)                     # only after every check passed
    if not isinstance(bundle, Bundle) or list(bundle.stage2.inputs) != manifest.get("inputs"):
        raise UnverifiedModel("the model file does not hold the model the manifest describes")
    return Stage2Model(bundle, expected_sha256, float(bundle.stage2.theta), manifest)

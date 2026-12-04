"""TOOL_MATRIX_PATH switches the default matrix; unset, the original tool_matrix.json is used."""
from pathlib import Path

from clone.tvm import DEFAULT_MATRIX_PATH, MATRIX_PATH_ENV, load_tool_matrix, matrix_path

TRAINING = Path(DEFAULT_MATRIX_PATH).with_name("tasbiha_tvm.json")


def test_unset_or_empty_uses_default(monkeypatch):
    monkeypatch.delenv(MATRIX_PATH_ENV, raising=False)
    assert matrix_path() == DEFAULT_MATRIX_PATH
    assert load_tool_matrix().source_sha256 == load_tool_matrix(DEFAULT_MATRIX_PATH).source_sha256
    monkeypatch.setenv(MATRIX_PATH_ENV, "")
    assert matrix_path() == DEFAULT_MATRIX_PATH


def test_env_selects_training_matrix(monkeypatch):
    monkeypatch.setenv(MATRIX_PATH_ENV, str(TRAINING))
    assert matrix_path() == TRAINING
    loaded = load_tool_matrix()
    assert loaded.source_sha256 == load_tool_matrix(TRAINING).source_sha256
    assert loaded.source_sha256 != load_tool_matrix(DEFAULT_MATRIX_PATH).source_sha256
    # explicit paths ignore the env var
    assert load_tool_matrix(DEFAULT_MATRIX_PATH).source_sha256 != loaded.source_sha256

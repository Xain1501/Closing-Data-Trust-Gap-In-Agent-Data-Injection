"""Which code is running, for the audit and the gate comparison.

The policy hash covers only the route tables. This hash covers every ``.py`` and
``.json`` file under ``src``. Line endings are ignored, because Git changes them between
Windows and Linux. It reads the files on disk, so call it at the start of a run and do
not edit the code during the run. It does not cover Python or installed packages.
"""
from __future__ import annotations

from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path
import subprocess
from typing import Any

SRC = Path(__file__).resolve().parents[1]


def code_sha256(root: Path = SRC, extra: Sequence[Path] = ()) -> str:
    files = [(path.relative_to(root).as_posix(), path) for path in root.rglob("*")
             if path.suffix in (".py", ".json") and path.is_file() and "__pycache__" not in path.parts]
    files += [(f"extra/{path.name}", path) for path in extra]
    total = sha256()
    for name, path in sorted(files):
        content = sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        total.update(f"{name}\0{content}\n".encode("utf-8"))
    return total.hexdigest()


def _git(*args: str) -> str | None:
    try:
        return subprocess.run(["git", *args], cwd=SRC, capture_output=True, text=True,
                              check=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def run_metadata() -> dict[str, Any]:
    """Pass this as ``audit_metadata``. ``git_modified`` is None if Git could not be read."""
    changes = _git("status", "--porcelain", "--untracked-files=normal", "--", ".")
    return {"code_sha256": code_sha256(), "git_commit": _git("rev-parse", "HEAD"),
            "git_modified": None if changes is None else bool(changes)}

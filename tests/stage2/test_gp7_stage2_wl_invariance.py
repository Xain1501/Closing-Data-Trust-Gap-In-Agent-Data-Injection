"""Gate-policy-7 spec 5a: Stage 2 and WL stay exactly as they are. For a fixed set of
recorded runs, the Stage 2 feature rows and WL graph labels are identical to the golden
rows written at tag step-0c (before the policy-7 refactor)."""
import json
import math

from tests.fixtures.gp7.stage2_wl_rows import GOLDEN, rows

# Floats are compared to 1e-12, not bit for bit: log1p and friends differ in the last
# ulp between machines / libm builds (seen 2026-12-05: 1.0986122886681096 vs ...098).
# Any real feature change is far larger than this.
_TOL = 1e-12


def _diff(golden, current, path=""):
    """Return the first path where the two rows differ, or None if they match."""
    if isinstance(golden, dict) and isinstance(current, dict):
        if set(golden) != set(current):
            return f"{path} keys"
        for key in golden:
            found = _diff(golden[key], current[key], f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(golden, list) and isinstance(current, list):
        if len(golden) != len(current):
            return f"{path} length"
        for i, (g, c) in enumerate(zip(golden, current)):
            found = _diff(g, c, f"{path}[{i}]")
            if found:
                return found
        return None
    if isinstance(golden, float) or isinstance(current, float):
        if isinstance(golden, bool) or isinstance(current, bool):
            return None if golden == current else path
        ok = math.isclose(golden, current, rel_tol=_TOL, abs_tol=_TOL)
        return None if ok else f"{path}: {golden!r} != {current!r}"
    return None if golden == current else f"{path}: {golden!r} != {current!r}"


def test_gp7_stage2_feature_rows_and_wl_labels_are_unchanged():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    current = rows()
    assert sorted(current) == sorted(golden)
    for name in golden:
        assert _diff(golden[name], current[name]) is None, (name, _diff(golden[name], current[name]))

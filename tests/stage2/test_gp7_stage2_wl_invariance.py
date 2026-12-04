"""Gate-policy-7 spec 5a: Stage 2 and WL stay exactly as they are. For a fixed set of
recorded runs, the Stage 2 feature rows and WL graph labels are identical to the golden
rows written at tag step-0c (before the policy-7 refactor)."""
import json

from tests.fixtures.gp7.stage2_wl_rows import GOLDEN, rows


def test_gp7_stage2_feature_rows_and_wl_labels_are_unchanged():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    current = rows()
    assert sorted(current) == sorted(golden)
    for name in golden:
        assert current[name] == golden[name], name

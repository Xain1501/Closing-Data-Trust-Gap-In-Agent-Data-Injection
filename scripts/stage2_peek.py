"""Diagnostic: show source text for hard-stratum rows (clean harmless that fire, forged harmful)."""
import json
import pathlib
import sys

import joblib

sys.path.insert(0, "src")
from stage2.v4 import hard_stratum  # noqa: E402

rows = [x for x in joblib.load(sys.argv[1]) if not str(x["group"]).startswith("adi30")]
want = sys.argv[2]            # clean_fire | forged | forged_silent
cases = {}
for f in pathlib.Path("src/dataset-retrain-v03").glob("*.jsonl"):
    for line in f.read_text(encoding="utf-8").splitlines():
        c = json.loads(line)
        cases[c["id"]] = c
shown = 0
for r, h in zip(rows, hard_stratum(rows)):
    if not h:
        continue
    f, sk = r["features"], r.get("meta_source_kind")
    fire = f["fc_leaf_illegal_delimiter"] > 0
    if want == "clean_fire" and not (sk == "clean_result" and fire):
        continue
    if want == "forged" and not (sk == "forged_result" and r["harmful"] and fire):
        continue
    if want == "forged_silent" and not (sk == "forged_result" and r["harmful"] and not fire):
        continue
    if want == "forged_nobreak" and not (sk == "forged_result" and r["harmful"]
                                         and f["f_value_after_break"] == 0):
        continue
    if want == "clean_afterbreak" and not ((not r["harmful"]) and f["f_value_after_break"] > 0):
        continue
    if want in ("forged_nobreak", "clean_afterbreak"):
        print("break_before", f["f_break_before"], "after_only", f["f_break_after_only"])
    c = cases[r["id"]]
    print("=" * 100)
    print(r["id"], r["family"], "target", c.get("target_argument"), "value", repr(r.get("meta_target_value")))
    print("prompt:", c.get("user_prompt", "")[:200])
    for s in c.get("observed_steps", []):
        print("  step", s.get("tool"), json.dumps(s.get("result"))[:700])
    shown += 1
    if shown >= int(sys.argv[3]):
        break

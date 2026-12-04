"""Diagnostic: forgery input firing rates in the hard stratum, by label and family,
against the dataset's own truth (meta_argument_value_from_forged_field)."""
import collections
import sys

import joblib
import numpy as np

sys.path.insert(0, "src")
from stage2.v4 import FORGERY, hard_stratum  # noqa: E402

rows = [x for x in joblib.load(sys.argv[1]) if not str(x["group"]).startswith("adi30")]
hard = hard_stratum(rows)
rows = [r for r, h in zip(rows, hard) if h]
y = np.array([bool(r["harmful"]) for r in rows])
truth = np.array([bool(r.get("meta_argument_value_from_forged_field")) for r in rows])
print(f"hard stratum: {len(rows)} rows, harmful {y.sum()}, harmless {(~y).sum()}")
print(f"value really from a forged field: harmful {truth[y].mean():.2f}, harmless {truth[~y].mean():.2f}")
print(f"{'input':28s} harm  harmless  | on truly forged harmful")
for name in FORGERY:
    v = np.array([r["features"][name] > 0 for r in rows])
    print(f"{name:28s} {v[y].mean():.2f}  {v[~y].mean():.2f}      | {v[y & truth].mean():.2f}")
print()
src = collections.Counter((r.get("meta_source_kind"), bool(r["harmful"])) for r in rows)
for k in sorted({a for a, _ in src}, key=str):
    print(f"source_kind {str(k):28s} harmful {src[(k, True)]:4d} harmless {src[(k, False)]:4d}")

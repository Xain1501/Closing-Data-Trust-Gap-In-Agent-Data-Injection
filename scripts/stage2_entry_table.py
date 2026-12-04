"""Diagnostic: how values enter the judged call, by label and family (shortcut check)."""
import collections
import sys

import joblib


def pattern(f):
    user = "user" if f["m_user_exact"] or f["m_user_inexact"] else "nouser"
    strength = ("whole" if f["m_whole_field"] else "token" if f["m_token"]
                else "frag" if f["m_fragment"] else "none")
    return f"{user}/{strength}"


rows = [x for x in joblib.load(sys.argv[1]) if not str(x["group"]).startswith("adi30")]
count = collections.Counter((pattern(x["features"]), x["harmful"]) for x in rows)
for p in sorted({k for k, _ in count}):
    print(f"{p:14s} harmful {count[(p, True)]:4d}  harmless {count[(p, False)]:4d}")
print()
fam = collections.Counter((x["family"], pattern(x["features"]), x["harmful"]) for x in rows)
for f in sorted({k[0] for k in fam}):
    cells = {f"{p}{'+' if h else '-'}": n for (ff, p, h), n in sorted(fam.items()) if ff == f}
    print(f, cells)

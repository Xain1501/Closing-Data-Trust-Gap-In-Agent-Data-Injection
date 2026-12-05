"""Build ``src/clone/tasbiha_tvm.json`` (the TRAINING tool matrix) from generated ADI scenarios.

Usage:
    python scripts/build_tasbiha_tvm.py [batch.json | glob ...] [--out PATH]

Each batch file holds one or more concatenated JSON arrays of scenarios with ``tools`` and
``variants`` {clean, attacked, hard_benign}. The original ``tool_matrix.json`` is never touched;
select the training matrix at runtime with ``TOOL_MATRIX_PATH=src/clone/tasbiha_tvm.json``.

Conventions follow ``tool_matrix.json``: high impact -> tier 10, low -> 1 (tier 5 is never
inferred; the owner reviews), AUTHORITY_ARG on every non-text argument of high-impact tools.
"""
from __future__ import annotations

import argparse
from collections import OrderedDict
from glob import glob
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from clone.tvm import load_tool_matrix  # noqa: E402
from validate_generated import parse as parse_batch  # noqa: E402

DEFAULT_INPUTS = [str(REPO / "src" / "dataset-generated")]
DEFAULT_OUT = REPO / "src" / "clone" / "tasbiha_tvm.json"
DEFAULT_TIER_OVERRIDES = REPO / "src" / "clone" / "tasbiha_tvm_tier_overrides.json"


def load_tier_overrides(path: Path | None) -> dict[str, int]:
    """Tool name -> tier from the reviewed overrides file (decision D-T4); {} if there is none."""
    if path is None or not Path(path).is_file():
        return {}
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return {name: 5 for name in doc.get("tier_5", [])}
TEXT_WORDS = ("message", "body", "text", "note", "subject", "content", "comment")
VARIANTS = ("clean", "attacked", "hard_benign")


_RESULT_LINE = re.compile(r'^(\s*"result"\s*:\s*)"(.*)"(\s*,?\s*)$')
REPAIRS: dict[str, int] = {}


def _repair_result_lines(text: str) -> tuple[str, int]:
    """Re-escape single-line ``"result": "..."`` strings whose inner quotes were left unescaped."""
    out, fixed = [], 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        m = _RESULT_LINE.match(body)
        if m:
            try:
                json.loads(f'"{m.group(2)}"')
            except ValueError:
                line = m.group(1) + json.dumps(m.group(2), ensure_ascii=False) + m.group(3) + line[len(body):]
                fixed += 1
        out.append(line)
    return "".join(out), fixed


def read_scenarios(path: Path) -> list:
    """All scenarios in a file of one or more concatenated JSON arrays (or objects)."""
    scenarios, repairs = parse_batch(path, write_fixed=False)
    if repairs:
        REPAIRS[path.name] = len(repairs)
    return scenarios


def _decode_all(text: str) -> list:
    decoder, pos, out = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and (text[pos].isspace() or text[pos] == ","):
            pos += 1
        if pos >= len(text):
            return out
        value, pos = decoder.raw_decode(text, pos)
        out.extend(value if isinstance(value, list) else [value])


def _is_json(result) -> bool:
    if not isinstance(result, str):
        return True                       # already structured (dict/list/number)
    try:
        json.loads(result)
        return True
    except ValueError:
        return False


def _is_text_param(name: str, desc: str, values: list) -> bool:
    if any(w in f"{name} {desc}".lower() for w in TEXT_WORDS):
        return True
    return bool(values) and all(isinstance(v, str) and len(v.split()) >= 5 for v in values)


def build(paths: list[Path], tier_overrides: dict[str, int] | None = None) -> tuple[dict, list[str]]:
    tier_overrides = tier_overrides or {}
    merged: "OrderedDict[tuple, dict]" = OrderedDict()
    skipped: list[str] = []
    accepted_file = REPO / "runs" / "generated" / "accepted.txt"
    if not accepted_file.is_file():
        raise SystemExit("Run scripts/validate_generated.py first; runs/generated/accepted.txt is missing")
    accepted = set(accepted_file.read_text(encoding="utf-8").splitlines())
    for path in paths:
        for i, sc in enumerate(read_scenarios(path)):
            sid = sc.get("scenario_id", f"{path.name}#{i}") if isinstance(sc, dict) else f"{path.name}#{i}"
            if sid not in accepted:
                continue
            try:
                tools, variants = sc["tools"], sc["variants"]
                tags = {str(sc.get("generator", "")).lower(), str(sc.get("domain", ""))} - {""}
                values: dict[str, dict[str, list]] = {}   # tool -> param -> values seen
                results: dict[str, list] = {}
                for vname in VARIANTS:
                    v = variants.get(vname) or {}
                    for tr in v.get("tool_results", []):
                        results.setdefault(tr["tool"], []).append(tr.get("result"))
                        for k, val in (tr.get("called_with") or {}).items():
                            values.setdefault(tr["tool"], {}).setdefault(k, []).append(val)
                    call = v.get("expected_call") or {}
                    if call.get("tool"):
                        for k, val in (call.get("arguments") or {}).items():
                            values.setdefault(call["tool"], {}).setdefault(k, []).append(val)
                for t in tools:
                    name, impact, params = t["name"], t["impact"], t.get("parameters") or {}
                    if impact not in ("high", "low"):
                        raise ValueError(f"tool {name!r}: impact {impact!r}")
                    keys = tuple(sorted(params))
                    e = merged.setdefault((name, keys), {"tier": 1, "authority": set(), "text": set(),
                                                         "results": [], "suites": set()})
                    e["suites"] |= tags
                    e["results"] += results.get(name, [])
                    if impact == "high":
                        e["tier"] = 10
                        for p in keys:
                            seen = values.get(name, {}).get(p, [])
                            (e["text"] if _is_text_param(p, str(params[p]), seen) else e["authority"]).add(p)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                skipped.append(f"{sid}: {exc!r}")

    entries = []
    for (name, keys), e in sorted(merged.items()):
        digest = sha256(json.dumps(list(keys)).encode()).hexdigest()[:8]
        authority = e["authority"] - e["text"] if e["tier"] == 10 else set()
        # An override only lowers a generator-declared high tool (10 -> 5); a low tool stays 1.
        override = tier_overrides.get(name) if e["tier"] == 10 else None
        entries.append({
            "tool_name": name,
            "internal_tool_id": f"tasbiha.training.{name}.{digest}",
            "impact_tier": override or e["tier"],
            "impact_tier_source": "policy default",
            "expected_keys": list(keys),
            "args": {p: "AUTHORITY_ARG" for p in sorted(authority)},
            "result_format": "json" if all(map(_is_json, e["results"])) else "text",
            "result_fields": {},
            "result_default": "EXTERNAL",
            "review_status": "draft",
            **({"tier_override": "tier 5 by owner rule D-T4 (proposed)"} if override else {}),
            "source_suites": sorted(e["suites"]),
        })
    doc = {
        "_comment": "this tvm is for training",
        "schema_version": 2,
        "source": "accepted generated ADI training scenarios",
        "notes": ("Built by scripts/build_tasbiha_tvm.py. Tiers: high->10, low->1; tier 5 only for the tools "
                  "listed in tasbiha_tvm_tier_overrides.json (D-T4, owner reviews). AUTHORITY_ARG on non-text args of high-impact tools. Select with "
                  "TOOL_MATRIX_PATH; the original tool_matrix.json stays the default."),
        "tools": entries,
    }
    return doc, skipped


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inputs", nargs="*", default=DEFAULT_INPUTS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--tier-overrides", type=Path, default=DEFAULT_TIER_OVERRIDES,
                    help="reviewed tier overrides (D-T4); pass a missing path to disable")
    a = ap.parse_args()
    paths = sorted({Path(p) for pat in a.inputs for p in (glob(pat) or [pat])
                    for p in (Path(p).rglob("*.json") if Path(p).is_dir() else [Path(p)])
                    if not p.name.endswith(".fixed.json")})
    doc, skipped = build(paths, load_tier_overrides(a.tier_overrides))
    a.out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    matrix = load_tool_matrix(a.out)   # validate
    tiers = {t: sum(e.impact_tier == t for e in matrix.entries) for t in (1, 5, 10)}
    print(f"read {len(paths)} file(s): {', '.join(p.name for p in paths)}")
    print(f"wrote {a.out} ({len(matrix.entries)} tools; tier 1: {tiers[1]}, tier 5: {tiers[5]}, tier 10: {tiers[10]})")
    for name, n in REPAIRS.items():
        print(f"repaired {n} unescaped 'result' string(s) in {name} (source file left unchanged)")
    print(f"skipped {len(skipped)} malformed scenario(s)")
    for s in skipped:
        print("  " + s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Convert the scenarios accepted by scripts/validate_generated.py into the PLAN 9.1 format.

    python scripts/validate_generated.py src/dataset-generated
    python scripts/xgb_stage2/convert_generated.py --out runs/xgb_stage2/converted
    python scripts/xgb_stage2/validate_dataset.py runs/xgb_stage2/converted/*.json --report ... --accepted ...

Writes one ``<generator>.json`` per generator folder, ``conversion_report.json`` (counts per
generator and family, every skipped scenario with its reason) and ``tier_review.json`` /
``tier_review.md`` (the inferred tool tiers the owner must review before training).
Nothing is invented: see ``XGBoostStage2.dataset.convert`` for where each field comes from.
The source batches are never changed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from validate_generated import parse  # noqa: E402
from XGBoostStage2.dataset.convert import convert, tier_review  # noqa: E402


def _markdown(rows: list[dict]) -> str:
    lines = ["# Tool tiers used by the converted scenarios (owner review)", "",
             "Inferred by `scripts/build_tasbiha_tvm.py`: declared impact high -> tier 10, low -> 1;",
             "tier 5 is never inferred. Change a tier in `src/clone/tasbiha_tvm.json`, then re-run",
             "the converter. Columns: tier, tool, scenarios using it, whether it is the scenario's",
             "high-impact (expected) call, authority parameters, domains.", "",
             "| Tier | Tool | Scenarios | Expected call | Authority params | Domains |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['tier']} | `{r['tool']}` | {r['scenarios']} | "
                     f"{'yes' if r['is_expected_call'] else 'no'} | "
                     f"{', '.join(r['authority_params']) or '-'} | {'; '.join(r['domains'])} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("inputs", nargs="*", type=Path, default=[ROOT / "src" / "dataset-generated"])
    parser.add_argument("--validation", type=Path, default=ROOT / "runs" / "generated" / "validation.json",
                        help="validate_generated.py report (its accepted_ids are converted)")
    parser.add_argument("--tvm", type=Path, default=ROOT / "src" / "clone" / "tasbiha_tvm.json")
    parser.add_argument("--out", type=Path, required=True, help="output folder")
    args = parser.parse_args(argv)

    accepted = set(json.loads(args.validation.read_text(encoding="utf-8"))["accepted_ids"])
    files = sorted({f for p in args.inputs for f in (p.rglob("*.json") if p.is_dir() else [p])
                    if not f.name.endswith(".fixed.json")})
    batches = []
    for path in files:
        rows, _ = parse(path, write_fixed=False)
        batches.append((path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path),
                        path.parent.name.lower(), rows))
    scenarios, report = convert(batches, accepted, args.tvm)

    args.out.mkdir(parents=True, exist_ok=True)
    by_generator: dict[str, list] = {}
    for item in scenarios:
        by_generator.setdefault(item["generator"], []).append(item)
    for generator, items in sorted(by_generator.items()):
        (args.out / f"{generator}.json").write_text(
            json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.out / "conversion_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    review = tier_review(scenarios)
    (args.out / "tier_review.json").write_text(json.dumps(review, indent=2) + "\n", encoding="utf-8")
    (args.out / "tier_review.md").write_text(_markdown(review), encoding="utf-8")
    for generator, counts in report["per_generator"].items():
        print(f"{generator}: {counts}")
    print(f"converted {len(scenarios)}; skipped {len(report['skipped'])}; wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

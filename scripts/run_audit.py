"""Check a saved audit trail. Exit code: 0 passed, 1 failed, 2 could not run.

    python scripts/run_audit.py --audit audit.jsonl --ledger ledger.jsonl \
        --anchor anchor.json --expected-run RUN_ID --json report.json

Keep the anchor and the expected run list somewhere this machine cannot rewrite.
"""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from clone.ledger import InterceptionLedger  # noqa: E402
from pipeline.audit_verify import load_anchor, verify_audit  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--anchor", type=Path, help="hashes that were saved elsewhere")
    parser.add_argument("--expected-run", action="append", help="expected run id (repeatable)")
    parser.add_argument("--allow-growth", action="store_true", help="allow events added after the anchor")
    parser.add_argument("--approved-model", action="append", default=[],
                        help="SHA-256 of a promoted FlowLR model the team approved (repeatable)")
    parser.add_argument("--expected-code",
                        help="code_sha256 the team approved (see pipeline.code_version)")
    parser.add_argument("--rescore", metavar="MODEL",
                        help="stage 2 model name (e.g. v03-xgb-v3graphs-b10): score a sample of its "
                             "audit records again and compare P")
    parser.add_argument("--rescore-sample", type=int, default=50, help="calls to re-score (0: all)")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--json", type=Path, help="write the full report here")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        ledger = InterceptionLedger.import_ledger(args.ledger)
        anchor = load_anchor(args.anchor) if args.anchor else None
        rescore_model = None
        if args.rescore:
            from stage2.shadow import gate_factory
            make, _ = gate_factory(args.rescore)
            rescore_model = make().model
    except (OSError, ValueError, TypeError) as error:
        logger.error("could not run the audit: %s", error)
        return 2
    report = verify_audit(args.audit, ledger, anchor=anchor, expected_runs=args.expected_run,
                          allow_growth=args.allow_growth, seed=args.seed,
                          approved_models=args.approved_model, expected_code=args.expected_code,
                          rescore_model=rescore_model, rescore_sample=args.rescore_sample or None)
    if args.json:
        args.json.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("AUDIT PASSED" if report.passed else "AUDIT FAILED")
    for name, number in sorted(report.stats.items()):
        print(f"  {name}: {number}")
    for item in report.findings:
        print(f"  [{item.severity}] {item.code}: {item.detail} (run={item.run_id}, id={item.interception_id})")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

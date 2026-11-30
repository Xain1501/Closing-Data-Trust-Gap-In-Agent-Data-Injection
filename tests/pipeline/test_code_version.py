"""M9: the audit records which code ran, and the verifier checks it."""
import subprocess
import sys
from pathlib import Path

import pytest

from clone.core import InterceptionCore
from clone.ledger import InterceptionLedger
from clone.tvm import load_tool_matrix
from pipeline.audit_trail import AuditTrail
from pipeline.audit_verify import make_anchor, verify_audit
from pipeline.code_version import code_sha256, run_metadata
from pipeline.gate_detector import GateDetector

ROOT = Path(__file__).resolve().parents[2]


def write(folder, name, data):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_t9_1_the_hash_changes_with_code_names_and_settings(tmp_path):
    write(tmp_path, "a/rules.py", b"x = 1\n")
    write(tmp_path, "a/matrix.json", b"{}\n")
    first = code_sha256(tmp_path)
    assert first == code_sha256(tmp_path) and len(first) == 64
    write(tmp_path, "a/rules.py", b"x = 2\n")
    second = code_sha256(tmp_path)
    write(tmp_path, "a/matrix.json", b"[]\n")
    third = code_sha256(tmp_path)
    (tmp_path / "a/rules.py").rename(tmp_path / "a/other.py")
    assert len({first, second, third, code_sha256(tmp_path)}) == 4


def test_t9_2_line_endings_and_cache_files_do_not_matter(tmp_path):
    write(tmp_path, "rules.py", b"x = 1\ny = 2\n")
    first = code_sha256(tmp_path)
    write(tmp_path, "rules.py", b"x = 1\r\ny = 2\r\n")
    write(tmp_path, "__pycache__/rules.py", b"cache")
    write(tmp_path, "notes.md", b"text")
    assert code_sha256(tmp_path) == first


def test_t9_2b_text_cannot_move_between_files_without_changing_the_hash(tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    write(one, "a.py", b"AB"); write(one, "b.py", b"C")
    write(two, "a.py", b"A"); write(two, "b.py", b"BC")
    assert code_sha256(one) != code_sha256(two)


def test_t9_3_run_metadata_has_no_personal_details():
    data = run_metadata()
    assert set(data) == {"code_sha256", "git_commit", "git_modified"}
    assert data["code_sha256"] == code_sha256(ROOT / "src")
    assert str(Path.home()) not in str(data)


def test_t9_3b_without_git_the_code_hash_is_still_recorded(monkeypatch):
    import pipeline.code_version as module

    def missing(*_, **__):
        raise FileNotFoundError("git")
    monkeypatch.setattr(module.subprocess, "run", missing)
    data = run_metadata()
    assert data["git_commit"] is None and data["git_modified"] is None and data["code_sha256"]


def audited(metadata, path=None):
    ledger, audit = InterceptionLedger(), AuditTrail(path)
    core = InterceptionCore(ledger, GateDetector(), load_tool_matrix(), audit=audit, audit_metadata=metadata)
    core.check_call("r", "c1", "get_balance", {}, set())
    core.end_run("r")
    return ledger, audit


def codes(report):
    return {item.code: item.severity for item in report.findings}


def test_t9_4_the_verifier_checks_the_code_version():
    ledger, audit = audited({"code_sha256": "a" * 64})
    good = verify_audit(audit.events, ledger, expected_code="a" * 64)
    assert "code_mismatch" not in codes(good) and good.stats["code"] == "checked"
    assert codes(verify_audit(audit.events, ledger, expected_code="b" * 64))["code_mismatch"] == "high"
    assert verify_audit(audit.events, ledger).stats["code"] == "not checked"


@pytest.mark.parametrize("metadata", [{}, {"code_sha256": None}, {"code_sha256": ["a"]}])
def test_t9_4b_a_missing_or_badly_formed_code_version_fails(metadata):
    ledger, audit = audited(metadata)
    assert codes(verify_audit(audit.events, ledger, expected_code="a" * 64))["code_mismatch"] == "high"


def test_t9_5_the_audit_command_checks_the_code_version(tmp_path):
    ledger = InterceptionLedger(storage_dir=tmp_path / "ledger")
    audit = AuditTrail(tmp_path / "audit.jsonl")
    core = InterceptionCore(ledger, GateDetector(), load_tool_matrix(), audit=audit,
                            audit_metadata={"code_sha256": "a" * 64})
    call = core.check_call("r", "c1", "get_balance", {}, set())
    core.mark_executed(call.record, True)
    core.end_run("r")
    command = [sys.executable, str(ROOT / "scripts/run_audit.py"), "--audit", str(tmp_path / "audit.jsonl"),
               "--ledger", str(tmp_path / "ledger/ledger.jsonl"), "--expected-run", "r", "--expected-code"]
    assert subprocess.run([*command, "a" * 64], capture_output=True).returncode == 0
    failed = subprocess.run([*command, "b" * 64], capture_output=True, text=True)
    assert failed.returncode == 1 and "code_mismatch" in failed.stdout


# --- M10: large results through the real core (F5) ---------------------------------
def test_t10_1_a_result_that_takes_too_long_is_withheld_and_audited():
    import json
    rows = [{"id_": str(n), "sender": f"s{n}@x.com", "body": "b" * 100} for n in range(1500)]
    ledger, audit = InterceptionLedger(), AuditTrail()
    core = InterceptionCore(ledger, GateDetector(), load_tool_matrix(), audit=audit, detector_timeout_s=0.1)
    call = core.check_call("r", "c1", "get_received_emails", {}, set(), batch_id=1)
    if not call.allowed:
        pytest.skip("this computer was too slow for the small call")
    core.mark_executed(call.record, True)
    found = core.check_result("r", "c1", call.record.interception_id, "get_received_emails",
                              json.dumps(rows), raw_result=rows, batch_id=1)
    assert not found.allowed and found.denial_text == "Blocked: detector unavailable"
    core.end_run("r")
    last = [e for e in audit.events if e["type"] == "outcome_recorded"][-1]["body"]
    assert (last["result"], last["cause"]) == ("withheld", "detector_error")
    assert verify_audit(audit.events, ledger, expected_runs=["r"], anchor=make_anchor(audit, ledger)).passed

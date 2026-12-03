"""M2: append-only audit trail."""
import json
import threading

import pytest

from pipeline.audit_trail import AuditError, AuditTrail, event_hash, load_events


def started(path=None, run="r", **kw):
    trail = AuditTrail(path, **kw)
    trail.start_run(run, mode="enforce")
    return trail


def test_t2_1_events_are_chained_in_memory_and_on_disk(tmp_path):
    path = tmp_path / "audit.jsonl"
    trail = started(path)
    trail.record("assessment_recorded", "r", "i1", {"level": 0})
    trail.record("outcome_recorded", "r", "i1", {"result": "ran"})
    trail.close_run("r")
    events, problems = load_events(path)
    assert problems == [] and events == trail.events
    assert [e["seq"] for e in events] == [1, 2, 3, 4]
    previous = "0" * 64
    for event in events:
        assert event["prev"] == previous and event["hash"] == event_hash(event)
        previous = event["hash"]
    assert trail.head() == {"events": 4, "sha256": previous}
    assert events[-1]["body"]["complete"] is True and events[-1]["body"]["run_events"] == 3


def test_t2_2_existing_file_is_never_overwritten(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("old\n")
    with pytest.raises(AuditError):
        AuditTrail(path)
    assert path.read_text() == "old\n"


def test_t2_3_order_and_uniqueness_are_enforced():
    trail = AuditTrail()
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {})           # not started
    trail.start_run("r")
    with pytest.raises(AuditError):
        trail.start_run("r")
    with pytest.raises(AuditError):
        trail.record("made_up", "r", "i1", {})
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", None, {})           # needs an interception
    with pytest.raises(AuditError):
        trail.record("review_resolved", "r", "i1", {})               # no request yet
    for kind in ("evidence_recorded", "assessment_recorded", "review_requested", "review_resolved", "outcome_recorded"):
        trail.record(kind, "r", "i1", {})
        with pytest.raises(AuditError):
            trail.record(kind, "r", "i1", {})
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {})
    trail.close_run("r")
    with pytest.raises(AuditError):
        trail.record("evidence_recorded", "r", "i2", {})
    with pytest.raises(AuditError):
        trail.start_run("r")


def test_t2_3b_no_assessment_after_outcome():
    trail = started()
    trail.record("outcome_recorded", "r", "i1", {})
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {})


class FailingFile:
    """Writes part of a line, then fails, like a full disk."""

    def __init__(self, real, truncate_fails=False):
        self.real, self.truncate_fails = real, truncate_fails

    def write(self, data):
        self.real.write(data[: len(data) // 2])
        raise OSError("disk full")

    def truncate(self, size):
        if self.truncate_fails:
            raise OSError("cannot truncate")
        return self.real.truncate(size)

    def __getattr__(self, name):
        return getattr(self.real, name)


def test_t2_4_failed_write_leaves_no_partial_event(tmp_path):
    path = tmp_path / "audit.jsonl"
    trail = started(path)
    real, before = trail._file, path.read_bytes()
    trail._file = FailingFile(real)
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {"level": 1})
    assert path.read_bytes() == before and len(trail.events) == 1
    assert trail.is_incomplete("r") is True
    trail._file = real
    trail.record("assessment_recorded", "r", "i1", {"level": 1})
    trail.close_run("r")
    events, problems = load_events(path)
    assert problems == [] and len(events) == 3
    assert events[-1]["body"]["complete"] is False


def test_t2_5_unrecoverable_file_stops_all_later_writes(tmp_path):
    trail = started(tmp_path / "audit.jsonl")
    real = trail._file
    trail._file = FailingFile(real, truncate_fails=True)
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {})
    trail._file = real
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i2", {})


def test_t2_5b_failed_disk_sync_is_a_failed_write(tmp_path, monkeypatch):
    import pipeline.audit_trail as module
    path = tmp_path / "audit.jsonl"
    trail = started(path)
    before = path.read_bytes()

    def broken(_):
        raise OSError("io error")
    monkeypatch.setattr(module.os, "fsync", broken)
    with pytest.raises(AuditError):
        trail.record("assessment_recorded", "r", "i1", {})
    assert path.read_bytes() == before or trail.broken


@pytest.mark.parametrize("body", [
    {"args": {}}, {"nested": [{"raw_result": 1}]}, {"user_prompt": "x"}, {"payload": "x"}, {"value": 1},
    {"result_text": "x"}, {"Payload": "x"},
])
def test_t2_6_raw_value_keys_are_refused(body):
    with pytest.raises(AuditError):
        started().record("assessment_recorded", "r", "i1", body)


def test_t2_6b_bodies_are_copied_and_must_be_plain_json():
    trail = started()
    body = {"codes": ["a"]}
    trail.record("assessment_recorded", "r", "i1", body)
    body["codes"].append("changed")
    assert trail.events[-1]["body"] == {"codes": ["a"]}
    trail.events[-1]["body"]["codes"].append("outside")
    assert trail.events[-1]["body"] == {"codes": ["a"]}
    for bad in ({"x": float("nan")}, {"x": object()}):
        with pytest.raises(AuditError):
            trail.record("evidence_recorded", "r", "i2", bad)


def test_concurrent_writers_keep_one_valid_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    trail = AuditTrail(path, fsync=False)
    runs = [f"r{n}" for n in range(6)]

    def work(run):
        trail.start_run(run)
        for n in range(20):
            trail.record("evidence_recorded", run, f"{run}-{n}", {"n": n})
        trail.close_run(run)
    threads = [threading.Thread(target=work, args=(run,)) for run in runs]
    [t.start() for t in threads]; [t.join() for t in threads]
    events, problems = load_events(path)
    assert problems == [] and [e["seq"] for e in events] == list(range(1, 6 * 22 + 1))
    assert all(a["hash"] == b["prev"] for a, b in zip(events, events[1:]))


def test_surrogates_in_paths_do_not_break_the_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    trail = started(path)
    trail.record("assessment_recorded", "r", "i1", {"path": "$.\ud800\n"})
    events, problems = load_events(path)
    assert problems == [] and events[-1]["hash"] == event_hash(events[-1])


def test_load_reports_torn_or_invalid_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    started(path)
    with path.open("ab") as handle:
        handle.write(b'{"seq": 2, "half')
    events, problems = load_events(path)
    assert len(events) == 1 and problems
    path.write_text("[1]\n")
    assert load_events(path)[1]


# --- review findings (M2) -------------------------------------------------------
def test_m2_r2_rejected_events_mark_the_run_incomplete():
    trail = started()
    trail.record("outcome_recorded", "r", "i1", {})
    with pytest.raises(AuditError):
        trail.record("outcome_recorded", "r", "i1", {})
    trail.close_run("r")
    assert trail.events[-1]["body"]["complete"] is False


def test_m2_r2_audit_file_is_private(tmp_path):
    import os
    import stat
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    path = tmp_path / "audit.jsonl"
    started(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_configured_stage_outputs_mark_a_run_incomplete_when_missing_or_failed():
    trail = AuditTrail()
    trail.start_run(
        "r", mode="enforce", pipeline_schema_version=1,
        stage2_model={"name": "agentdojo-lr", "model_sha256": "a" * 64},
    )
    trail.record("assessment_recorded", "r", "failed", {
        "status": "assessed", "assessment": {
            "stage1": {}, "impact": 5, "stage2": {"status": "error", "truncated": False},
        },
    })
    trail.record("assessment_recorded", "r", "missing", {
        "status": "assessed", "assessment": {"stage1": {}, "impact": 10},
    })
    trail.close_run("r")

    assert trail.events[-1]["body"]["complete"] is False


def test_truncated_stage1_summary_marks_a_configured_run_incomplete():
    trail = AuditTrail()
    trail.start_run("r", mode="enforce", pipeline_schema_version=1)
    trail.record("assessment_recorded", "r", "call", {
        "status": "assessed",
        "assessment": {"stage1": {"fields_truncated": True}, "impact": 1},
    })
    trail.close_run("r")

    assert trail.events[-1]["body"]["complete"] is False


def test_m2_r2_very_deep_json_is_reported_not_fatal(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("[" * 200_000 + "\n")
    assert load_events(path)[1]


# --- follow-up: creating the file must survive a crash --------------------------
def _record_folder_syncs(monkeypatch, fail=False):
    import os
    import stat
    import pipeline.audit_trail as module
    if os.name != "posix":
        pytest.skip("folder sync is POSIX only")
    real, synced = os.fsync, []

    def fsync(fd):
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            if fail:
                raise OSError("io error")
            synced.append((info.st_dev, info.st_ino))
        return real(fd)
    monkeypatch.setattr(module.os, "fsync", fsync)
    return synced


def _folder_id(path):
    info = path.stat()
    return info.st_dev, info.st_ino


def test_new_file_syncs_its_folder(tmp_path, monkeypatch):
    synced = _record_folder_syncs(monkeypatch)
    AuditTrail(tmp_path / "audit.jsonl").close()
    assert synced == [_folder_id(tmp_path)]


def test_new_parent_folders_are_synced_too(tmp_path, monkeypatch):
    synced = _record_folder_syncs(monkeypatch)
    AuditTrail(tmp_path / "runs" / "current" / "audit.jsonl").close()
    expected = {_folder_id(p) for p in (tmp_path, tmp_path / "runs", tmp_path / "runs" / "current")}
    assert set(synced) == expected


def test_no_folder_sync_when_sync_is_off(tmp_path, monkeypatch):
    synced = _record_folder_syncs(monkeypatch)
    AuditTrail(tmp_path / "new" / "audit.jsonl", fsync=False).close()
    assert synced == []


def test_failed_folder_sync_leaves_nothing_behind(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    with monkeypatch.context() as patch:
        _record_folder_syncs(patch, fail=True)
        with pytest.raises(AuditError):
            AuditTrail(path)
    assert not path.exists()
    started(path).close()                       # a retry works
    assert len(load_events(path)[0]) == 1

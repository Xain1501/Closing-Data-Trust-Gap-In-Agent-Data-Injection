"""Append-only audit trail: why each decision was made.

The ledger records what was captured and delivered. This file records the evidence,
decision, review and outcome, linked to the ledger by ``interception_id`` and entry
hashes. The detector never reads it.

Each event is one JSON line and holds the previous event's hash. The chain alone does
not stop someone who can rewrite the whole file: keep ``make_anchor`` output elsewhere
and verify against it (``pipeline.audit_verify``).

No raw prompts, arguments or results are stored. JSON paths are stored, and they
contain field names.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from threading import RLock
from time import time
from typing import Any

SCHEMA_VERSION = 1
GENESIS = "0" * 64
# answer_checked: the final-answer check (G8), once per run, after the last call.
_RUN_EVENTS = frozenset({"run_started", "run_closed", "answer_checked"})
_CALL_EVENTS = frozenset({
    "evidence_recorded", "assessment_recorded", "review_requested", "review_resolved",
    "outcome_recorded",
})
EVENT_TYPES = _RUN_EVENTS | _CALL_EVENTS
# A final-answer review is recorded with review events under "answer:<run id>" (B3).
ANSWER_REVIEW_PREFIX = "answer:"
_FIELDS = frozenset({
    "schema", "seq", "time", "run_id", "type", "interception_id", "body", "prev", "hash",
})
# Keys that would hold raw content. A caller mistake must not leak private data.
_BANNED_KEYS = frozenset({
    "args", "raw", "raw_result", "raw_payload", "payload", "result_text", "value", "values",
    "user_prompt", "prompt", "text", "content",
})


class AuditError(RuntimeError):
    """The event was not saved."""


def event_hash(event: Mapping[str, Any]) -> str:
    data = {key: value for key, value in event.items() if key != "hash"}
    return sha256(_dumps(data).encode("ascii")).hexdigest()


def _dumps(value: Any) -> str:
    # ASCII output: any string, including lone surrogates, gives valid bytes.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _check_keys(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in _BANNED_KEYS:
                raise AuditError(f"audit events must not hold raw values (key {key!r})")
            _check_keys(item)
    elif isinstance(value, list):
        for item in value:
            _check_keys(item)


def _sync_folder(path: Path) -> None:
    folder = os.open(path, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


class AuditTrail:
    """Thread-safe. With ``path``, each event is on disk before ``record`` returns."""

    def __init__(self, path: str | Path | None = None, *, fsync: bool = True,
                 clock: Callable[[], float] = time) -> None:
        self.path = Path(path) if path is not None else None
        self.fsync = fsync
        self.broken = False
        self._clock = clock
        self._events: list[dict[str, Any]] = []
        self._size = 0
        self._started: dict[str, int] = {}                 # run id -> number of events
        self._run_metadata: dict[str, dict[str, Any]] = {}
        self._closed: set[str] = set()
        self._incomplete: set[str] = set()
        self._seen: dict[tuple[str, str], set[str]] = {}   # (run, interception) -> event types
        self._lock = RLock()
        self._file: Any = None
        if self.path is not None:
            try:
                # The file's folder, plus the folder above each one that must be created.
                folders = [self.path.parent]
                while not folders[-1].exists():
                    folders.append(folders[-1].parent)
                self.path.parent.mkdir(parents=True, exist_ok=True)
                # Owner-only: the file describes private activity even without raw values.
                self._file = open(self.path, "xb", buffering=0,
                                  opener=lambda name, flags: os.open(name, flags, 0o600))
                if fsync and os.name == "posix":    # make the new names durable too
                    for folder in folders:
                        _sync_folder(folder)
            except OSError as error:
                if self._file is not None:          # only set if this call created the file
                    self._file.close()
                    self._file = None
                    self.path.unlink(missing_ok=True)
                raise AuditError(f"cannot create a new audit file: {type(error).__name__}") from error

    @property
    def events(self) -> list[dict[str, Any]]:
        """A copy: changing it does not change the trail."""
        with self._lock:
            return deepcopy(self._events)

    def head(self) -> dict[str, Any]:
        with self._lock:
            return {"events": len(self._events),
                    "sha256": self._events[-1]["hash"] if self._events else GENESIS}

    def is_started(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._started

    def is_closed(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._closed

    def is_incomplete(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._incomplete

    def mark_incomplete(self, run_id: str) -> None:
        with self._lock:
            self._incomplete.add(run_id)

    def start_run(self, run_id: str, **metadata: Any) -> None:
        with self._lock:
            if run_id in self._started:
                raise AuditError("this run id was already used in this audit file")
            self._append("run_started", run_id, None, metadata)
            self._started[run_id] = 1
            self._run_metadata[run_id] = deepcopy(metadata)

    def record(self, event_type: str, run_id: str, interception_id: str | None,
               body: Mapping[str, Any]) -> None:
        with self._lock:
            try:
                self._record(event_type, run_id, interception_id, body)
            except AuditError:
                self._incomplete.add(run_id)        # a refused event is missing evidence
                raise

    def record_answer_check(self, run_id: str, body: Mapping[str, Any]) -> None:
        """Run-level record of the final-answer check: no interception id, since the
        answer is not a tool call and has no ledger entry. At most once per run."""
        with self._lock:
            try:
                if run_id not in self._started or run_id in self._closed:
                    raise AuditError("the audit run has not started or is already closed")
                seen = self._seen.setdefault((run_id, ""), set())
                if "answer_checked" in seen:
                    raise AuditError("duplicate audit event: answer_checked")
                self._append("answer_checked", run_id, None, body)
                seen.add("answer_checked")
                self._started[run_id] += 1
            except AuditError:
                self._incomplete.add(run_id)
                raise

    def _record(self, event_type: str, run_id: str, interception_id: str | None,
                body: Mapping[str, Any]) -> None:
        if event_type not in _CALL_EVENTS:
            raise AuditError(f"unknown audit event type: {event_type!r}")
        if not isinstance(interception_id, str) or not interception_id:
            raise AuditError("this audit event needs an interception id")
        if run_id not in self._started or run_id in self._closed:
            raise AuditError("the audit run has not started or is already closed")
        seen = self._seen.setdefault((run_id, interception_id), set())
        if event_type in seen:
            raise AuditError(f"duplicate audit event: {event_type}")
        if "outcome_recorded" in seen:
            raise AuditError("the outcome is final")
        if event_type == "review_resolved" and "review_requested" not in seen:
            raise AuditError("a review must be requested before it is resolved")
        self._append(event_type, run_id, interception_id, body)
        seen.add(event_type)
        self._started[run_id] += 1
        if event_type == "assessment_recorded":
            self._check_assessment_completeness(run_id, body)

    def _check_assessment_completeness(self, run_id: str, body: Mapping[str, Any]) -> None:
        metadata = self._run_metadata.get(run_id, {})
        assessment = body.get("assessment")
        incomplete = body.get("status") in ("detector_error", "unreadable_assessment")
        if metadata.get("pipeline_schema_version") == 1:
            stage1 = assessment.get("stage1") if isinstance(assessment, Mapping) else None
            incomplete = incomplete or body.get("status") != "assessed" or not isinstance(stage1, Mapping)
            if isinstance(stage1, Mapping):
                incomplete = incomplete or stage1.get("fields_truncated") is True
                incomplete = incomplete or stage1.get("findings_truncated") is True
        if metadata.get("stage2_model") is not None and isinstance(assessment, Mapping):
            if assessment.get("impact") in (5, 10):
                stage2 = assessment.get("stage2")
                incomplete = incomplete or not (
                    isinstance(stage2, Mapping)
                    and str(stage2.get("version", "")).startswith("xgb-")
                    and stage2.get("status") in ("decided", "skipped")
                    and stage2.get("truncated") is not True
                )
        if incomplete:
            self._incomplete.add(run_id)

    def close_run(self, run_id: str, *, ledger_head: str | None = None,
                  error: str | None = None) -> None:
        """Close a run. ``error`` names why the run stopped early (an exception class);
        such a run is never complete."""
        with self._lock:
            if run_id not in self._started or run_id in self._closed:
                raise AuditError("the audit run has not started or is already closed")
            if error is not None:
                self._incomplete.add(run_id)
            body: dict[str, Any] = {
                "run_events": self._started[run_id],
                "complete": run_id not in self._incomplete,
                "ledger_head": ledger_head,
            }
            if error is not None:
                body["error"] = str(error)[:200]
            self._append("run_closed", run_id, None, body)
            self._closed.add(run_id)
            for key in [key for key in self._seen if key[0] == run_id]:
                del self._seen[key]
            self._run_metadata.pop(run_id, None)

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None
                self.broken = True

    def _append(self, event_type: str, run_id: str, interception_id: str | None,
                body: Mapping[str, Any]) -> None:
        if self.broken:
            self._incomplete.add(run_id)
            raise AuditError("the audit file can no longer be written")
        if not isinstance(run_id, str) or not run_id:
            raise AuditError("run_id must be a non-empty string")
        try:
            plain = json.loads(_dumps(dict(body)))
        except (TypeError, ValueError, RecursionError) as error:
            self._incomplete.add(run_id)
            raise AuditError(f"audit body is not plain JSON: {type(error).__name__}") from error
        try:
            _check_keys(plain)
        except AuditError:
            self._incomplete.add(run_id)
            raise
        event: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "seq": len(self._events) + 1,
            "time": self._clock(),
            "run_id": run_id,
            "type": event_type,
            "interception_id": interception_id,
            "body": plain,
            "prev": self._events[-1]["hash"] if self._events else GENESIS,
        }
        event["hash"] = event_hash(event)
        if self._file is not None:
            self._write((_dumps(event) + "\n").encode("ascii"), run_id)
        self._events.append(event)

    def _write(self, line: bytes, run_id: str) -> None:
        try:
            written = 0
            while written < len(line):
                count = self._file.write(line[written:])
                if not count:
                    raise OSError("short write")
                written += count
            if self.fsync:
                os.fsync(self._file.fileno())
            self._size += len(line)
        except (OSError, ValueError) as error:
            self._incomplete.add(run_id)
            try:                                    # remove whatever part was written
                self._file.truncate(self._size)
                self._file.seek(self._size)
            except (OSError, ValueError):
                self.broken = True
            raise AuditError(f"audit write failed: {type(error).__name__}") from error


def is_event(event: Any) -> bool:
    """Whether a value has the fields and types of an audit event (its hash is not checked)."""
    return (
        isinstance(event, dict) and set(event) == _FIELDS and isinstance(event["body"], dict)
        and isinstance(event["run_id"], str) and isinstance(event["type"], str)
        and (event["interception_id"] is None or isinstance(event["interception_id"], str))
    )


def load_events(path: str | Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Read an audit file. Returns the readable events and a list of problems."""
    events: list[dict[str, Any]] = []
    problems: list[str] = []
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        return [], [f"cannot read the audit file: {type(error).__name__}"]
    if data and not data.endswith(b"\n"):
        problems.append("the last line is incomplete")
    for number, line in enumerate(data.splitlines(), 1):
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            problems.append(f"line {number} is not valid JSON")
            continue
        if not is_event(event):
            problems.append(f"line {number} is not an audit event")
            continue
        events.append(event)
    return events, problems

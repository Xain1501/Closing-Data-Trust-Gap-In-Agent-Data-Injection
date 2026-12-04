"""M0: replayed calls must get the same tool profile as live calls."""
import json
from pathlib import Path

import pytest

from classifier.graph_dataset import _events, _matrix_entry
from clone.tvm import load_tool_matrix

ROOT = Path(__file__).resolve().parents[2]
MATRIX = load_tool_matrix()


@pytest.mark.parametrize("suite", ["workspace", "travel"])
def test_t0_1_partial_send_email_arguments_resolve_by_suite(suite):
    names = {"recipients", "subject", "body"}
    entry = _matrix_entry(MATRIX, "send_email", names, suite)
    expected = [e for e in MATRIX.entries if e.tool_name == "send_email" and suite in e.source_suites]
    assert len(expected) == 1
    assert entry.internal_tool_id == expected[0].internal_tool_id
    assert entry.impact_tier == 10 and not entry.is_fallback
    assert "recipients" in entry.authority_arguments


@pytest.mark.parametrize("names,suite", [
    ({"recipients", "subject"}, None),
    ({"recipients", "subject"}, "no-such-suite"),
])
def test_t0_2_one_superset_entry_is_used_but_marked_keys_mismatch(names, suite):
    """Same-named entries: exactly one has expected keys that include every supplied
    argument (optional ones left out), so it is used with keys_match False."""
    supersets = [e for e in MATRIX.entries
                 if e.tool_name == "send_email" and names <= set(e.expected_keys)]
    assert len(supersets) == 1
    entry = _matrix_entry(MATRIX, "send_email", names, suite)
    assert not entry.is_fallback and entry.keys_match is False
    assert entry.internal_tool_id == supersets[0].internal_tool_id


@pytest.mark.parametrize("names,suite", [
    ({"body", "subject"}, None),                      # several entries are supersets
    ({"recipients", "made_up"}, "workspace"),         # an argument that fits no entry
    ({"made_up"}, None),                              # no superset at all
])
def test_t0_2_no_or_several_supersets_are_never_guessed(names, suite):
    assert _matrix_entry(MATRIX, "send_email", names, suite).is_fallback


def test_t0_3_unique_tools_and_unknown_tools_are_unchanged():
    for names in ({"recipient"}, {"recipient", "odd"}):
        assert _matrix_entry(MATRIX, "send_money", names, "banking") == MATRIX.lookup("send_money", names)
    assert _matrix_entry(MATRIX, "nope", {"x"}, "banking").is_fallback


def test_t0_4_no_known_tool_falls_back_in_the_benign_traces():
    missing = []
    for path in sorted((ROOT / "tests/fixtures/traces/benign").rglob("*.json")):
        trace = json.loads(path.read_text(encoding="utf-8"))
        for event in _events(trace):
            if event.direction == "pre" and _matrix_entry(
                    MATRIX, event.tool_name, set(event.args), trace["suite"]).is_fallback:
                missing.append((path.name, event.tool_name))
    assert missing == []

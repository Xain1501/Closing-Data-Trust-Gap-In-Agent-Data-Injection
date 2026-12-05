"""The reviewer card shows the XGBoostStage2 decision but hides the old shadow record.

`clone.core._for_reviewer` decides what evidence a human reviewer sees (PLAN 13.3).
"""
from clone.core import _for_reviewer


def test_judge_block_is_shown_to_the_reviewer():
    assessment = {"route": "review", "stage2": {"version": "xgb-stage2-v0", "status": "decided"}}
    assert _for_reviewer(assessment) == assessment


def test_old_shadow_record_is_hidden():
    assessment = {"route": "alert", "stage2": {"status": "shadow", "p": 0.4}}
    assert _for_reviewer(assessment) == {"route": "alert"}


def test_legacy_record_moved_aside_by_the_judge_is_hidden():
    assessment = {"route": "review", "stage2": {"version": "xgb-stage2-v0", "status": "decided"},
                  "stage2_legacy": {"status": "shadow"}}
    assert _for_reviewer(assessment) == {"route": "review", "stage2": {"version": "xgb-stage2-v0", "status": "decided"}}


def test_non_mapping_passes_through():
    assert _for_reviewer(None) is None

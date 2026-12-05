"""The reviewer card shows the XGBoostStage2 decision but hides the old shadow record.

`clone.core._for_reviewer` decides what evidence a human reviewer sees (PLAN 13.3).
"""
from clone.core import _for_reviewer


def test_judge_block_is_shown_to_the_reviewer():
    assessment = {"route": "review", "stage2": {"version": "xgb-stage2-v0", "status": "decided"}}
    assert _for_reviewer(assessment) == assessment


def test_a_stage2_record_that_is_not_xgb_is_hidden():
    assessment = {"route": "alert", "stage2": {"status": "shadow", "p": 0.4}}
    assert _for_reviewer(assessment) == {"route": "alert"}


def test_non_mapping_passes_through():
    assert _for_reviewer(None) is None

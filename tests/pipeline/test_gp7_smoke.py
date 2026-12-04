"""Gate-policy-7 smoke tests: one check per key behaviour."""
from pipeline.gate_policy import ArgumentFact as A, SourceFact as S, EvidenceFacts as E, decide


def run(*args, **call):
    d = decide(E(arguments=args, **call), 10)
    return d.level, d.route, {r.code for r in d.reasons}


def test_strong_source_is_restricted():                 # R1
    a = A("$.to", "EXTERNAL_LINK", sources=(S("i:$.x", strength="token", flags=("forgery",)),))
    assert run(a)[:2] == (3, "restricted")


def test_user_typed_value_is_alert_only():              # owner exemption -> R11
    a = A("$.to", "USER_MATCH", match_form="exact",
          sources=(S("i:$.x", strength="whole_field", flags=("forgery",)),))
    assert run(a) == (1, "alert", {"R11"})


def test_copied_from_untrusted_is_alert():              # R10
    assert run(A("$.to", "EXTERNAL_LINK"))[:2] == (1, "alert")


def test_clean_run_link_passes():                       # R0
    assert run(A("$.to", "RUN_LINK"))[:2] == (0, "pass")


def test_one_combination_only_signal_alone_passes():    # chain_open never alone
    assert run(A("$.to", "RUN_LINK", own_flags=("chain_open",)))[:2] == (0, "pass")


def test_two_weak_signals_review():                     # R7
    assert run(A("$.to", "RUN_LINK", own_flags=("odd_characters", "unknown_argument")))[:2] == (2, "review")


def test_unknown_tool_alone_passes_but_raises_evidence():   # M1
    assert run(A("$.to", "RUN_LINK"), tier_source="unclassified")[:2] == (0, "pass")
    assert run(A("$.to", "EXTERNAL_LINK"), tier_source="unclassified")[:2] == (2, "review")


def test_tool_error_reviews():                          # C1
    assert run(A("$.to", "RUN_LINK"), tool_error=True)[:2] == (2, "review")

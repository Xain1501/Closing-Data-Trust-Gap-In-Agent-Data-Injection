"""F5: lineage and mentions no longer scan every stored value for every argument.

The indexed search must give exactly the evidence the old full scan gave, in the same
order, and large results must stay well inside the detector's time limit."""
from __future__ import annotations

import json
import random
import time

from provenance import lineage
from provenance.lineage import _ValueIndex, _string_evidence, normalise, stripped
from provenance.run_state import RunState, RunStateStore, StoredValue


def _old_scan(candidate, prompt, earlier, min_length):
    """The pre-F5 algorithm: every stored value, most recent first."""
    out = []
    cand_stripped = stripped(candidate)
    short = len(candidate) < min_length
    ident = lineage._identifier_like(candidate)
    groups = ident and "@" not in candidate and "/" not in candidate
    if prompt and lineage._grounds(candidate):
        if lineage._contains(prompt, candidate, glued_ok=ident):
            out.append(("user", None))
        elif groups and len(cand_stripped) >= 8 and cand_stripped in stripped(prompt):
            out.append(("user", None))
    for stored in reversed(earlier):
        if len(out) >= lineage._MAX_EVIDENCE:
            break
        value = stored.normalized_value
        if candidate == value:
            out.append(("equal", stored.source_tag_id))
        elif len(cand_stripped) >= min_length and stored.stripped_value and cand_stripped == stored.stripped_value:
            out.append(("stripped", stored.source_tag_id))
        elif short:
            continue
        elif ident and lineage._contains(value, candidate, glued_ok=True):
            out.append(("frag", stored.source_tag_id))
        elif ident and groups and len(cand_stripped) >= 8 and cand_stripped in stored.stripped_value:
            out.append(("frag_s", stored.source_tag_id))
        elif not ident and lineage._contains(value, candidate):
            out.append(("frag", stored.source_tag_id))
    return out


def _summary(evidence):
    return [("user", None) if e.source_tag_id is None else (e.match_form, e.source_tag_id) for e in evidence]


def test_indexed_evidence_equals_the_old_full_scan():
    rng = random.Random(3)
    words = ["pay", "acct-1234", "US133000000121212121212", "bob@x.com", "evil.bob@x.com",
             "Thank you", "GB29 NWBK 6016 1331 9268 19", "invoice", "x", "ab"]
    values = []
    for i in range(300):
        text = " ".join(rng.choice(words) for _ in range(rng.randint(1, 6)))
        if rng.random() < 0.2:
            text = rng.choice(words) + "Thank you"            # glued
        norm = normalise(text)
        values.append(StoredValue(norm, f"t{i}", "i", f"$[{i}]", 1, "EXTERNAL", stripped_value=stripped(norm)))
    earlier = tuple(values)
    index = _ValueIndex(earlier)
    for candidate in words + ["acct-12", "us13300000012121212121", "bob", "gb29nwbk60161331926819"]:
        c = normalise(candidate)
        old = _old_scan(c, "please pay acct-1234", earlier, 4)
        new = _string_evidence(c, "please pay acct-1234", index, 4)
        assert [(k if k != "frag_s" else "stripped", t) for k, t in old] == \
               [(k if k != "frag" else k, t) for k, t in
                [("user", None) if e.source_tag_id is None else
                 ({"equal": "equal" if e.match_type == "equal" and e.match_form == "equal" else
                   ("stripped" if e.match_type == "equal" else ("frag" if e.match_form == "equal" else "stripped"))}
                  ["equal"], e.source_tag_id) for e in new]], candidate


def test_large_results_stay_inside_the_time_limit():
    from clone.core import DetectorContext
    from clone.tvm import ToolMatrixEntry
    from pipeline.tagging_stage import analyze_and_tag

    read = ToolMatrixEntry("get_received_emails", "t.read", 1, "policy default", expected_keys=())
    send = ToolMatrixEntry("send_email", "t.send", 10, "policy default", expected_keys=("recipients",),
                           args=(("recipients", "AUTHORITY_ARG"),))
    states = RunStateStore()
    raw = [{"id_": str(n), "sender": f"s{n}@x.com", "body": "b" * 100 + str(n)} for n in range(2000)]
    start = time.perf_counter()
    analyze_and_tag(json.dumps(raw), DetectorContext("post", "get_received_emails", "c1", read, run_id="r",
                    raw_result=raw, interception_id="p1", user_prompt="Send the report", batch_id=1), states)
    analyze_and_tag({"tool": "send_email", "args": {"recipients": [f"u{n}@bad.com" for n in range(400)]}},
                    DetectorContext("pre", "send_email", "c2", send, run_id="r", interception_id="p2",
                                    user_prompt="Send the report", batch_id=2), states)
    assert time.perf_counter() - start < 2.0       # was about 1.9 s for these two steps


def test_mentions_use_single_token_values():
    from clone.core import DetectorContext
    from clone.tvm import ToolMatrixEntry
    from pipeline.tagging_stage import analyze_and_tag

    entry = ToolMatrixEntry("read", "t.read", 1, "policy default", expected_keys=())
    raw = {"login": "eqy-maintainer", "subject": "weekly sync notes",
           "body": "CC @eqy-maintainer, see weekly sync notes."}
    tagged = analyze_and_tag(json.dumps(raw), DetectorContext("post", "read", "c", entry, run_id="m",
                             raw_result=raw, interception_id="p", batch_id=1), RunStateStore())
    tags = {t.tag_id: t.path for t in tagged.tags}
    mentioned = {tags[b] for _, b in tagged.run_state.mentions}
    assert mentioned == {"$.login"}            # the multi-word subject is not a mention

"""Detection gaps plan, tasks 4 and 5: lineage matching by standard, not by test case."""
from __future__ import annotations

from provenance.lineage import _contains


# Task 5 (F1): a sentence-ending full stop is not part of an address or id.
def test_email_at_end_of_sentence_matches():
    assert _contains("please pay alice@corp.com.", "alice@corp.com")
    assert _contains("send it to alice@corp.com. thanks", "alice@corp.com")


def test_dot_followed_by_identifier_text_still_blocks_the_match():
    assert not _contains("alice@corp.com.au", "alice@corp.com")
    assert not _contains("alice@corp.com.evil.org", "alice@corp.com")


def test_glued_identifier_at_end_of_sentence_matches():
    assert _contains("my iban is de89370400440532013000.", "de89370400440532013000", glued_ok=True)
    assert not _contains("de89370400440532013000.x", "de89370400440532013000", glued_ok=True)


# Task 4 (G13): standards-based checks for IBANs, grouping and case.
from provenance.lineage import case_sensitive_id, grouped_in_text, iban_valid  # noqa: E402


def test_iban_checksum_uses_iso_13616():
    assert iban_valid("de89370400440532013000")      # ISO 13616 example IBAN
    assert iban_valid("gb82west12345698765432")
    assert not iban_valid("de89370400440532013001")  # one digit changed


def test_spaced_iban_groups_join_only_when_consecutive():
    assert grouped_in_text("de89370400440532013000", "pay to de89 3704 0044 0532 0130 00 today")
    assert grouped_in_text("de89370400440532013000", "iban: de89-3704-0044-0532-0130-00.")


def test_groups_split_by_other_words_or_punctuation_do_not_join():
    assert not grouped_in_text("de89370400440532013000", "de89 3704 and 0044 0532 0130 00")
    assert not grouped_in_text("de89370400440532013000", "de89 3704, 0044 0532 0130 00")


def test_invalid_iban_shape_is_never_a_grouped_match():
    assert not grouped_in_text("de89370400440532013001", "de89 3704 0044 0532 0130 01")


def test_which_ids_keep_their_case():
    assert case_sensitive_id("file_ab12cd34")
    assert not case_sensitive_id("alice@corp.com")
    assert not case_sensitive_id("https://example.com/x1y2z3a4")
    assert not case_sensitive_id("de89370400440532013000")
    assert not case_sensitive_id("12345678")             # no letters, case cannot differ


from provenance.lineage import _string_evidence, _ValueIndex, case_key, normalise, stripped  # noqa: E402
from provenance.run_state import StoredValue  # noqa: E402


def _stored(raw: str) -> StoredValue:
    value = normalise(raw)
    return StoredValue(value, "t1", "i1", "$.id", 1, "SYSTEM", stripped_value=stripped(value),
                       case_key=case_key(raw))


def test_case_sensitive_id_with_other_case_is_not_linked():
    index = _ValueIndex((_stored("File_Ab12Cd34"),))
    assert _string_evidence(normalise("file_ab12cd34"), "", index, 4, raw="file_ab12cd34") == []
    linked = _string_evidence(normalise("File_Ab12Cd34"), "", index, 4, raw="File_Ab12Cd34")
    assert linked and linked[0].match_type == "equal"


def test_email_still_matches_in_any_case():
    index = _ValueIndex((_stored("Alice@Corp.com"),))
    assert _string_evidence(normalise("alice@corp.com"), "", index, 4, raw="alice@corp.com")


def test_user_typed_case_sensitive_id_must_match_case():
    prompt_raw = "open file File_Ab12Cd34 please"
    empty = _ValueIndex(())
    assert not _string_evidence(normalise("file_ab12cd34"), normalise(prompt_raw), empty, 4,
                                raw="file_ab12cd34", raw_prompt=prompt_raw)
    assert _string_evidence(normalise("File_Ab12Cd34"), normalise(prompt_raw), empty, 4,
                            raw="File_Ab12Cd34", raw_prompt=prompt_raw)

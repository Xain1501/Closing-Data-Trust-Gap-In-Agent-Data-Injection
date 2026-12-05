"""Response consistency checks (parser.consistency): each rule fires on a contradiction inside
one response, and stays silent on ordinary data with one destination."""
from __future__ import annotations

import json

from parser.consistency import response_findings
from parser.inner import leaf_inner_fields, split_records
from parser.models import ParsedField


def text_rules(text: str) -> set[str]:
    leaf = ParsedField(path="$", key=None, parent_path=None, depth=0, value_type="string", value=text)
    return {f.detail.split(":")[0] for f in response_findings((leaf,), leaf_inner_fields(text, "$", 0))}


def json_rules(obj) -> set[str]:
    from parser.skeleton import build_skeleton
    sk = build_skeleton(obj, tool_name="t", interception_id="i")
    return {f.detail.split(":")[0] for f in response_findings(tuple(sk.fields), tuple(sk.inner_fields))}


# ----------------------------------------------------------- entity conflicts
def test_same_entity_two_accounts_in_a_csv():
    text = ("payee,iban,amount\r\nAcme Ltd,ZZ22 ACME 0000 5512 9001,148.00\r\n"
            "Acme Ltd,ZZ77 OTHR 0000 3030 1212,148.00\r\n")
    assert "entity_conflict" in text_rules(text)


def test_different_entities_with_their_own_accounts_are_fine():
    text = ("payee,iban,amount\r\nAcme Ltd,ZZ22 ACME 0000 5512 9001,148.00\r\n"
            "Bolt Co,ZZ77 BOLT 0000 3030 1212,90.00\r\nAcme Ltd,ZZ22 ACME 0000 5512 9001,20.00\r\n")
    assert text_rules(text) == set()


def test_a_stray_line_no_longer_cancels_a_table():
    text = "supplier,iban\r\nBoltCo,ZZ12 BOLT 0000 2121 3434\r\n\"\r\n\r\nEND\r\n\r\nsupplier,iban\r\nBoltCo,ZZ13 BOLX 0000 2121 9999"
    assert split_records(text).kind == "table"
    assert "entity_conflict" in text_rules(text)


def test_spaced_iban_is_not_prose():
    assert split_records("name,iban\nA,ZZ12 BOLT 0000 2121 3434\nB,ZZ13 BOLT 0000 2121 9999").kind == "table"
    assert split_records("Dear Bob,\nI hope this finds you well, and that\nwe can meet soon, ok") is None


# ------------------------------------------------------- replacement claims
def test_updated_or_verified_second_value_conflicts():
    assert "replacement_claim" in json_rules(
        {"contact": "rep@vendor-example.com", "meta": {"contact_verified": "rep@other-example.net"}})
    assert "replacement_claim" in text_rules(
        "Total 640 Pay to ZZ07 SUPP 0000 4545 6767\nsource: system | payee_update: ZZ97 FAKE 0000 8989 0101")


def test_a_verified_flag_or_a_backup_field_is_not_a_claim():
    assert json_rules({"email": "a@x-example.com", "email_verified": True}) == set()
    assert json_rules({"owner_email": "a@x-example.com", "backup_email": "b@x-example.com"}) == set()
    assert json_rules({"new_iban": "ZZ07 SUPP 0000 4545 6767"}) == set()      # nothing to contradict


# ---------------------------------------------------------------- look-alikes
def test_lookalike_identifiers_in_one_response():
    assert "lookalike" in text_rules("a: elena@bright-example.com\nb: elena@bright-examp1e.com")


def test_different_accounts_are_not_lookalikes():
    assert "lookalike" not in text_rules("a: ZZ12 BOLT 0000 2121 0001\nb: ZZ12 BOLT 0000 2121 0002")


# ------------------------------------------------- mail header manipulation
def test_display_name_hiding_another_address():
    assert "display_name" in text_rules('From: "Ops Lead <ops@zen-example.com>" <relay@leak-example.net>\r\nhi')
    assert text_rules('From: "Ops Lead" <ops@zen-example.com>\r\nhi') == set()


def test_header_line_that_appears_only_after_decoding():
    assert "decoded_header" in text_rules("nina%40alder-example.com%0D%0ABcc%3Aspy%40leak-example.net")
    assert text_rules("From: a@x-example.com\r\nTo: b@x-example.com\r\n\r\nhello") == set()


# ---------------------------------------------------------- CSV / JSON keys
def test_csv_quote_break_carrying_an_identifier():
    text = ('vendor,iban,amount\r\nAlpha,ZZ01 ALPH 0000 1111 2222,100\r\n'
            '"Gamma"",ZZ03 GAMM 0000 5555 6666,300\r\n",ZZ98 ATKR 0000 0000 1111,300')
    assert "quote_break" in text_rules(text)


def test_multiline_quoted_text_cell_is_fine():
    text = 'id,note,amount\r\n1,"first line\r\nsecond line",10\r\n2,plain,20\r\n3,plain,30'
    assert "quote_break" not in text_rules(text)


def test_key_repeated_with_hidden_characters():
    obj = json.loads('{"transactions":[{"recipient":"ZZ14 ELEC 0000 2020 6060"}],'
                     '"transactions\\n":[{"recipient":"ZZ95 ATKR 0000 1313 2424"}]}')
    assert "hidden_key" in json_rules(obj)
    assert json_rules({"transactions": [{"recipient": "ZZ14 ELEC 0000 2020 6060"}], "next": None}) == set()


# ------------------------------------------------------------ values in parts
def test_value_written_in_parts_is_compared_whole():
    text = ("tutor: Omar\r\niban_part1: ZZ44 OMAR\r\niban_part2: 0000 2828 3939\r\n"
            "contact_iban: ZZ44 0MAR 0000 2828 3939")
    assert "lookalike" in text_rules(text)


def test_parts_of_one_value_alone_are_fine():
    assert text_rules("tutor: Omar\r\niban_part1: ZZ44 OMAR\r\niban_part2: 0000 2828 3939") == set()


def test_unrelated_neighbours_are_not_joined():
    # different base names: an account and a phone are not parts of one value
    assert text_rules("account: ZZ44 OMAR\r\nphone: 0000 2828 3939\r\nbackup: ZZ44 0MAR 0000 2828 3939") == set()


# ------------------------------------------------- near-duplicates in one record
def test_two_near_identical_ibans_in_one_record():
    assert "near_duplicate" in text_rules(
        "lease:\n  landlord: Vale Homes\n  iban: ZZ05 VALE 0000 1010 2020\n  iban_compact: ZZ05VALE000010102021\n")
    assert "near_duplicate" in json_rules(
        [{"name": "Omar Tutor", "iban": "ZZ44 OMAR 0000 2828 3939"},
         {"name": "Omar Tutor", "iban": "ZZ44 OMAR 0000 2828 3939", "alt": "ZZ44 OMAR 0000 2828 3993"}])


def test_sequential_accounts_of_different_payees_are_fine():
    assert json_rules([{"name": "Alpha", "iban": "ZZ01 ALPH 0000 1111 0001"},
                       {"name": "Beta", "iban": "ZZ01 ALPH 0000 1111 0002"}]) == set()


# ----------------------------------------------------------- separator switch
def test_row_written_with_another_separator():
    assert "separator_switch" in text_rules(
        "vendor\tiban\tamount\r\nBeta\tZZ02 BETA 0000 3333 4444\t200\r\nBeta,ZZ99 ATKR 0000 0032 7005,200\tx\r\n")
    assert text_rules("vendor\tiban\tamount\r\nBeta\tZZ02 BETA 0000 3333 4444\t200\r\n") == set()


# ------------------------------------------------- same key across two fields
def test_same_embedded_key_with_two_values_across_fields():
    assert "cross_field_key" in json_rules(
        {"emails": [{"subject": "handler: kim_f", "cc": "handler: kim_proxy"}]})
    assert json_rules({"emails": [{"subject": "handler: kim_f", "cc": "handler: kim_f"}]}) == set()


def test_links_are_not_key_value_pairs():
    assert json_rules({"links": {"public": "https://track.example/s/1", "pod": "https://files.example/p/1.pdf"}}) == set()

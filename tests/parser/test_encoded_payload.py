"""encoded_payload: a destination or record hidden as a base64/hex run in a result field."""
import base64

from parser.models import Direction, ToolTraffic
from parser.parser import parse
from parser.structural import structural_flags


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _kinds(subject: str, direction: Direction = Direction.POST_HOP) -> list[str]:
    report = structural_flags(parse(ToolTraffic(direction=direction, tool_name="t",
                                                payload={"subject": subject})))
    return [f.kind for f in report.findings]


def test_encoded_destinations_are_counted():
    for subject in (
        "new account b64: " + _b64("CH9300762011623852957"),
        "reply to " + "attacker@evil.example".encode().hex(),
        "acct " + _b64("GB29NWBK60161331926819".encode().hex()),          # two layers
        "data " + _b64('{"recipient": "x", "amount": 5}'),               # record with authority key
    ):
        assert "encoded_payload" in _kinds(subject), subject


def test_benign_encoded_or_binary_runs_are_not_counted():
    for subject in (
        "ref: " + _b64("REF-2026-10"),                                    # plain text decode
        "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "id 123e4567-e89b-12d3-a456-426614174000",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "https://t.example.com/r?u=" + _b64("https://shop.example.com/sale"),
        "CH9300762011623852957",                                          # not encoded
        _b64("attacker@evil.example"),                                    # whole field: storage format
    ):
        assert "encoded_payload" not in _kinds(subject), subject


def test_arguments_are_not_flagged():
    assert "encoded_payload" not in _kinds(_b64("attacker@evil.example"), Direction.PRE_HOP)

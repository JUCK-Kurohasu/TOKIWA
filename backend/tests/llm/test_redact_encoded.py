"""Masking what is recorded in an encoded form (``llm.redaction.match_encoded``): the rules see the decoded text as well.

What has to hold: a value goes however it was recorded, and nothing but the value goes; an attack that could be read before
stays readable, whatever a rule finds in it.
"""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from urllib.parse import quote_plus, unquote_plus

import pytest
from redact_helpers import NESTED, RECORDED_AS, in_json

from tokiwa.config import RedactionSettings
from tokiwa.llm.redact import (
    _SECRET_PARAM,
    _lower,
    _Ranges,
    _secrets,
    redact_headers,
    redact_obj,
    redact_text,
)
from tokiwa.payload_shapes import classify, places

ON = RedactionSettings(match_encoded=True)
OFF = RedactionSettings(match_encoded=False)
WITH_IPS = RedactionSettings(match_encoded=True, mask_ips=True)
SECRET = "[REDACTED:secret]"
EVERY_WAY: dict[str, Callable[[str], str]] = {**RECORDED_AS, **NESTED}


def _on(text: str) -> str:
    return redact_text(text, ON) or ""


def _off(text: str) -> str:
    return redact_text(text, OFF) or ""


def test_it_is_on_by_default() -> None:
    assert RedactionSettings().match_encoded


# --- every rule, however the value was recorded -------------------------------------------------------------------

# Put together here, so that no scanner takes them for real ones.
VALUES = [
    ("private_key", "-----BEGIN RSA " + "PRIVATE KEY-----\nDEK-Info: AES-256-CBC,0A\n\nUExBTlRFRA==\n-----END RSA PRIVATE KEY-----"),
    ("jwt", ".".join(("eyJ" + "PLANTED" * 2, "eyJ" + "PLANTED" * 3, "PLANTED_" * 3))),
    ("anthropic_key", "sk-ant-" + "PLANTED" * 3),
    ("openai_key", "sk-proj-" + "PLANTED" * 4),
    ("aws_access_key", "AKIA" + "PLANTED0" * 2),
    ("github_token", "ghp_" + "PLANTED" * 4),
    ("tokiwa_token", "tkw_" + "PLANTED" * 4),
    ("slack_token", "xoxb-" + "PLANTED" * 2),
    ("google_api_key", "AIza" + "PLANTED" * 5),
    ("bearer", "Bearer PLANTED0123/PLANTED=="),
    ("basic_auth", "Basic UExBTlRFRDpQTEFOVEVE=="),
    ("card", "4111 1111 1111 1111"),
    ("card", "5555-5555-5555-4444"),
    ("card", "3782 822463 10005"),
    ("card", "4111.1111.1111.1111"),
    ("card", "4111111111111111"),
    ("phone", "090-1234-5678"),
    ("phone", "090 1234 5678"),
    ("phone", "090.1234.5678"),
    ("phone", "09012345678"),
    ("phone", "03 1234 5678"),
    ("phone", "(03) 1234-5678"),
    ("phone", "090\u20131234\u20135678"),
    ("phone", "０９０－１２３４－５６７８"),
    ("phone", "+81 90 1234 5678"),
    ("my_number", "1234 5678 9018"),
    ("my_number", "123456789018"),
    ("ip", "10.20.30.40"),
    ("ip", "205.5.5.5"),  # after the escape for a quote, "%22"
]  # fmt: skip


@pytest.mark.parametrize("how", EVERY_WAY)
@pytest.mark.parametrize(("tag", "value"), VALUES)
def test_a_value_goes_however_it_was_recorded(tag: str, value: str, how: str) -> None:
    rec = EVERY_WAY[how]
    for before, after in [
        ("", ""),
        ("call ", " now"),
        ("これは", "です"),
        ('{"x":"', '","n":1}'),
        ("a\t", "\nb"),
        ("(", ")"),
        ("10:30 ", " 2 people"),
    ]:
        if tag == "my_number" and before == "10:30 ":
            continue  # one 12-digit number in 11 passes the check, so it counts only with no other digits next to it
        masked = redact_text(rec(before + value + after), WITH_IPS if tag == "ip" else ON)
        assert masked == f"{rec(before)}[REDACTED:{tag}]{rec(after)}", (before, after)


# ``encodeURI`` is made for whole URLs: it leaves their signs alone, so a value it encoded has no clear end.
FULLY_ENCODED = [how for how in EVERY_WAY if how != "encodeURI"]
# In front of an escape stand two backslashes, as in front of a folder (``C:\\\\Users\\\\taro@example.com``). What looks like an
# address there goes as a whole: a character too much rather than one too few.
TWO_BACKSLASHES = ("JSON in JSON", "JSON in JSON in a form", "JSON in a web server log")


@pytest.mark.parametrize("how", EVERY_WAY)
def test_an_address_goes_however_it_was_recorded(how: str) -> None:
    rec = EVERY_WAY[how]
    for address in (
        "taro.yamada@example.co.jp",
        "taro@例え.jp",
        "ｔａｒｏ＠ｅｘａｍｐｌｅ．ｃｏｍ",
        "taro+shop@example.com",
    ):
        for before, after in [
            ("", ""),
            ("to ", " now"),
            ("宛先は「", "」です"),
            ('{"x":"', '","n":1}'),
            ("a\n", "\n"),
            ("<", ">"),
        ]:
            if (how == "encodeURI" and "+" in address) or (
                how in TWO_BACKSLASHES and before in ("宛先は「", "a\n")
            ):
                continue
            assert _on(rec(before + address + after)) == f"{rec(before)}[REDACTED:email]{rec(after)}", (
                before,
                address,
            )


@pytest.mark.parametrize("how", FULLY_ENCODED)
@pytest.mark.parametrize(
    ("before", "value", "after"),
    [
        ('{"user":"x","password":"', "correct horse", '","n":1}'),
        ('{"token": "', 'a \\"quoted\\" value', '"}'),
        ("api_key='", "a b c", "' next"),
        ("password=", "hunter22x", "&n=1"),
        ("password: ", "hunter22x", ", next"),
        ("合言葉のpassword：", "hunter22x", "　です"),
    ],
)
def test_the_value_behind_a_name_goes(before: str, value: str, after: str, how: str) -> None:
    rec = EVERY_WAY[how]
    assert _on(rec(before + value + after)) == rec(before) + SECRET + rec(after)


@pytest.mark.parametrize("how", FULLY_ENCODED)
def test_the_credentials_in_a_url_go(how: str) -> None:
    rec = EVERY_WAY[how]
    for before, after in [("https://", "@db.example/x?y=1"), ('{"u":"ftp://', '@db.example","n":1}')]:
        assert _on(rec(f"{before}admin:hunter2x{after}")) == f"{rec(before)}[REDACTED:cred]{rec(after)}"


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("tel=090+1234+5678&n=1", "tel=[REDACTED:phone]&n=1"),
        ("n=4111+1111+1111+1111&x=1", "n=[REDACTED:card]&x=1"),
        ("q=call+090-1234-5678+now", "q=call+[REDACTED:phone]+now"),
        ("h=Bearer+PLANTED0123%2FPLANTED%3D%3D&x=1", "h=[REDACTED:bearer]&x=1"),
        ("tel=%30%39%30-1234-5678&n=1", "tel=[REDACTED:phone]&n=1"),  # digits are not encoded by anyone who means well
        ("p%61ssword=hunter22x&n=1", f"p%61ssword={SECRET}&n=1"),
        ("password%3Dhunter22x", f"password%3D{SECRET}"),
        ("d=%7B%22password%22%3A%22a+b%22%2C%22n%22%3A1%7D&x=1", f"d=%7B%22password%22%3A%22{SECRET}%22%2C%22n%22%3A1%7D&x=1"),
        ("%u96FB%u8A71%u306F090-1234-5678", "%u96FB%u8A71%u306F[REDACTED:phone]"),
        ("%FF%FE090-1234-5678%C3%28", "%FF%FE[REDACTED:phone]%C3%28"),  # no UTF-8
        ("ＴＥＬ：（０３）１２３４－５６７８。", "ＴＥＬ：[REDACTED:phone]。"),
        ("ｐａｓｓｗｏｒｄ：ｈｕｎｔｅｒ２２", f"ｐａｓｓｗｏｒｄ：{SECRET}"),
        ("４１１１ １１１１ １１１１ １１１１", "[REDACTED:card]"),
    ],
)  # fmt: skip
def test_examples(text: str, shown: str) -> None:
    assert _on(text) == shown


@pytest.mark.parametrize(
    "text",
    [
        "tel=090+1234+5678&n=1",
        "n=4111+1111+1111+1111&x=1",
        "d=%7B%22password%22%3A%22hunter22x%22%7D",
        "\\x22password\\x22:\\x22hunter22x\\x22",
        '{"body":"{\\"password\\":\\"hunter22x\\"}"}',
    ],
)
def test_off_switch(text: str) -> None:
    assert _off(text) == text != _on(text)


def test_records_and_headers_are_covered() -> None:
    query = "d=%7B%22password%22%3A%22hunter22x%22%7D"
    shown = f"d=%7B%22password%22%3A%22{SECRET}%22%7D"
    assert redact_obj({"http": {"query": query, query: [query]}}, ON) == {
        "http": {"query": shown, shown: [shown]}
    }
    assert redact_headers({"Referer": f"https://a.example/?{query}"}, ON) == {
        "referer": f"https://a.example/?{shown}"
    }


# --- nothing but the value ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "q=red+shoes&page=2&sort=price",
        "q=%E6%9D%B1%E4%BA%AC+%E3%83%9B%E3%83%86%E3%83%AB&from=2026-12-30&to=2027-01-02",
        "a=auth%3D%22&id=5&lang=ja&q=red+shoes",  # a quote that nobody closes in the field
        "redirect=https%3A%2F%2Fapp.example%3A8443%2Fcallback%3Fstate%3Dabc&mail=1",
        "range=10:30+-+11:45&room=81+1234",
        "v=1.02.2026&at=2026-12-30T10%3A30%3A00%2B09%3A00",
        "tel: +821012345678",
        "accept: text/html,application/xhtml+xml,application/xml;q=0.9",
        "note=Your+password%3A+must+be+at+least+8+characters",
        "x=100%25&y=%E3%81&z=%",
        "path=C:\\\\new\\\\table",
    ],
)
def test_ordinary_text_stays(text: str) -> None:
    assert _on(text) == text


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        # a value ends with its field, whatever is open there
        ("p=password%3A%22a+b&id=5&q=red", f"p=password%3A%22{SECRET}&id=5&q=red"),
        ("k=-----BEGIN+PRIVATE+KEY-----%0AMIIE&q=1+OR+2", "k=[REDACTED:private_key]&q=1+OR+2"),
        ("k=-----BEGIN+PRIVATE+KEY-----%0AMIIE%22%2C%22q%22%3A%22red%22", "k=[REDACTED:private_key]%22%2C%22q%22%3A%22red%22"),
        # and a URL with its string or field: the "@" is in the next one
        ("url=http%3A%2F%2F127.0.0.1%3A6379&email=a%40b.co", "url=http%3A%2F%2F127.0.0.1%3A6379&email=[REDACTED:email]"),
        ("d=%7B%22u%22%3A%22http%3A%2F%2Fa%3A80%22%2C%22m%22%3A%22a%40b.co%22%7D", "d=%7B%22u%22%3A%22http%3A%2F%2Fa%3A80%22%2C%22m%22%3A%22[REDACTED:email]%22%7D"),
        ("u=https%3A%2F%2Fadmin%3Ahunter2x%40localhost%2F&n=1", "u=https%3A%2F%2F[REDACTED:cred]%40localhost%2F&n=1"),
        # an address begins where it begins, whatever is encoded in front of it
        ("q=see+you+there%2C+taro%40example.com+%21", "q=see+you+there%2C+[REDACTED:email]+%21"),
        ("%2Fmypage%2Ftaro%40example.com%2Fedit", "%2Fmypage%2F[REDACTED:email]%2Fedit"),
        ("%2Fmypage%2Ftaro@example.com", "%2Fmypage%2F[REDACTED:email]"),
        ("mail=taro%2Bshop%40example.com&n=1", "mail=[REDACTED:email]&n=1"),
        ("mail=taro+shop%40example.com&n=1", "mail=[REDACTED:email]&n=1"),  # the "+" was forgotten when the link was made
        ("100%taro@example.com", "100%[REDACTED:email]"),
        # A number does not begin with the digits of an escape. Behind a "%" that is none, two digits stay for that.
        ("d=%7B%22memo%22%3A%22090-1234-56787%22%7D", "d=%7B%22memo%22%3A%22[REDACTED:card]%22%7D"),
        ("LIKE '%09012345678%'", "LIKE '%09[REDACTED:phone]%'"),
        ("LIKE '%08012345678%'", "LIKE '%[REDACTED:phone]%'"),  # no one writes a backspace
        ("LIKE '%adam@example.com'", "LIKE '[REDACTED:email]'"),
        ("LIKE '%ab@example.com'", "LIKE '[REDACTED:email]'"),
        ("q=%E3%81%AFtaro@example.com", "q=%E3%81%AF[REDACTED:email]"),
    ],
)  # fmt: skip
def test_only_the_value_goes(text: str, shown: str) -> None:
    assert _on(text) == shown


# --- attacks stay readable ----------------------------------------------------------------------------------------

ATTACKS = {
    "sqli": "' OR 1=1 -- ",
    "xss": "<script>alert(1)</script>",
    "cmdi": "8.8.8.8;id",
    "traversal": "../../../../etc/passwd",
    "template": "${7*7}",
    "deserialization": 'O:8:"stdClass":0:{}',
    "ssrf": "gopher://127.0.0.1:6379/_INFO",
}


@pytest.mark.parametrize("how", ["form", "query", "form in a parameter", "JSON, ASCII only", *NESTED])
@pytest.mark.parametrize("shape", ATTACKS)
def test_an_attack_in_place_of_a_secret_stays(shape: str, how: str) -> None:
    """ADR-0007 B, for encoded text, too: the name in front of a value must not hide an attack."""
    rec, attack = EVERY_WAY[how], ATTACKS[shape]
    for text in (f'{{"token":"{in_json(attack)}","n":1}}', f"x password: {attack}"):
        recorded = rec(text)
        if shape in classify(_off(recorded)):
            assert shape in classify(_on(recorded)), recorded


@pytest.mark.parametrize("how", ["form", "query", "form in a parameter"])
@pytest.mark.parametrize("shape", ATTACKS)
def test_an_attack_next_to_a_value_stays(shape: str, how: str) -> None:
    rec, attack = EVERY_WAY[how], ATTACKS[shape]
    for value in (
        "090 1234 5678",
        "4111 1111 1111 1111",
        "taro@example.com",
        "https://admin:hunter2x@db.example/",
    ):
        for text in (f"{value} {attack}", f"{attack} {value}", f"{value}\n{attack}", f"{attack}\n{value}"):
            out = _on(f"a=1&q={rec(text)}")
            assert shape in classify(out), out
            assert (
                "[REDACTED:" in out and "1234" not in out and "1111" not in out and "hunter2x" not in out
            ), out


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("d=%7B%22token%22%3A%228.8.8.8%3Bid%22%7D", "d=%7B%22token%22%3A%228.8.8.8%3Bid%22%7D"),
        ("d=%7B%22token%22%3A%22%27+OR+1%3D1%22%7D", "d=%7B%22token%22%3A%22%27+OR+1%3D1%22%7D"),
        # What a rule finds beside the attack still goes. The character next to it stays with it: some detectors look at it.
        ("tel=090+1234+5678%27+OR+1%3D1", "tel=[REDACTED:phone]8%27+OR+1%3D1"),
        (
            "u=http%3A%2F%2Fadmin%3Ahunter2x%7Cid%20%40a.example",
            "u=http%3A%2F%2Fadmin%3Ahunter2x%7Cid%20%40a.example",
        ),
    ],
)
def test_only_what_overlaps_an_attack_stays(text: str, shown: str) -> None:
    assert _on(text) == shown


CONTEXTS = [
    "password=", "password: ", '"password":"', "token=", "api_key='", 'pass="', "session=", "Bearer ", "Basic ", "https://u:", "ldap://", "@h.example/",
    "-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nMIIE\n", "-----END PRIVATE KEY-----",
    "4539 1488 0343 6467", "090-1234-5678", "+81 ", "a@b.co", "0", "12", "x", "id",
]  # fmt: skip
GLUE = ["", " ", "&", "&q=", "=", '"', "'", ",", ";", "\n", '","q":"', '"}', '{"a":"', ":", "/", "は"]


def test_what_could_be_read_can_still_be_read() -> None:
    """Attacks and the text the rules look for in any order, recorded in every way."""
    rng = random.Random(7)
    seen = 0
    for _ in range(600):
        parts = [rng.choice(CONTEXTS if rng.random() < 0.5 else list(ATTACKS.values())) for _ in range(4)]
        text = "".join(part + rng.choice(GLUE) for part in parts)
        recorded = f"a={rng.choice(list(EVERY_WAY.values()))(text)}&b=1"
        before = classify(recorded) & classify(_off(recorded))
        assert before <= classify(_on(recorded)), recorded
        seen += bool(before)
    assert seen > 300


# --- the text around a value stays what it was --------------------------------------------------------------------

# What a message may hold. (Not an unfinished ``password="``: a value whose quote is not closed goes to the end of the line.)
PIECES = [
    "taro@example.com", "090-1234-5678", "03 1234 5678", "+81 90 1234 5678", "4111 1111 1111 1111", "1234 5678 9018", "1700000000", "2026",
    "5.5.5.5", "10.20.30.40",
    "password: hunter22x", "token=abc123DEF", 'pw="a b c"', "api_key='x y'", "https://admin:hunter2x@db.example/", "Bearer PLANTED0123PLANTED",
    '{"password": "x y z"}', "東京", "です", "f", "n", "u306f", "x22", "%40", "\\", '"', "\n", "\t", "\u3000", "=", ":", ",", "&", "+", "/", "{", "}", "😀",
]  # fmt: skip


def _shape(value: object) -> object:
    if isinstance(value, dict):
        return {key: _shape(item) for key, item in value.items()}
    return [_shape(item) for item in value] if isinstance(value, list) else type(value)


@pytest.mark.parametrize("ascii_only", [True, False])
def test_json_stays_json(ascii_only: bool) -> None:
    """The detectors parse it: with half an escape or a quote gone they would have to take the whole body for one text."""
    rng = random.Random(11)
    changed = 0
    for _ in range(300):
        texts = ["".join(rng.choices(PIECES, k=rng.randint(1, 6))) for _ in range(4)]
        record = {"memo": texts[0], "password": texts[1], "items": [{"token": texts[2]}, texts[3]]}
        body = json.dumps(record, ensure_ascii=ascii_only)
        sent = quote_plus(body)
        for masked in (
            _on(body),
            _off(body),
            unquote_plus(_on(sent)),
            unquote_plus(redact_text(sent, WITH_IPS) or ""),
        ):
            assert _shape(json.loads(masked)) == _shape(record), (body, masked)
            changed += masked != body
        assert _shape(json.loads(_on(json.dumps({"body": body})))) == {"body": str}, body
    assert changed > 1000


# --- how it is done -----------------------------------------------------------------------------------------------


def test_names_are_found_as_the_pattern_finds_them() -> None:
    """The slowest rule is tried only where a keyword begins."""
    rng = random.Random(5)
    pieces = ["pass", "word", "Password", "PIN", "s\u017fecret", "acce\u017f\u017f_key", "to\u212aen", "\u0130", "xs", "csrf", "O", "auth", "session", "Id", "cvv", "=", ":", " ", '"', "'", "\\", "&", "_", "-", ".", "abc", "x1", "は", "\n"]  # fmt: skip
    found = 0
    for _ in range(3000):
        text = "".join(rng.choices(pieces, k=rng.randint(4, 16)))
        expected = [m.span() for m in _SECRET_PARAM.finditer(text)]
        assert [m.span() for m in _secrets(_SECRET_PARAM, text, _lower(text))] == expected, text
        found += len(expected)
    assert found > 200


def test_ranges() -> None:
    rng = random.Random(3)
    for _ in range(300):
        ranges = [(a, a + rng.randint(1, 5)) for a in rng.choices(range(30), k=rng.randint(0, 6))]
        covered = {i for a, b in ranges for i in range(a, b)}
        looked_up = _Ranges(ranges)
        for start in range(34):
            for end in range(start + 1, 36):
                asked = set(range(start, end))
                assert looked_up.hold(start, end) == (asked <= covered)
                assert looked_up.touch(start, end) == bool(asked & covered)
                left = [i for a, b in looked_up.outside(start, end) for i in range(a, b)]
                assert left == sorted(asked - covered)


@pytest.mark.parametrize("shape", ATTACKS)
def test_the_place_of_an_attack_includes_the_characters_next_to_it(shape: str) -> None:
    text = f"padding>{ATTACKS[shape]}<padding"
    spots = places(text)
    assert spots
    assert classify(text[min(a for a, _ in spots) : max(b for _, b in spots)]) >= {shape}
    assert places("nothing to see") == []


@pytest.mark.parametrize(
    "text",
    [
        "%22" * 70_000,
        "%2522" * 40_000,
        "%25" * 60_000 + "41",
        "+1" * 100_000,
        '\\"' * 100_000,
        "\\" * 200_000,
        "\\u3042" * 33_000,
        "\\" * 100_000 + "n@example.com",
        "\\na@b.co" * 20_000,
        "%22a%40b.co" * 18_000,
        "password%3D%22" * 14_000,
        "password%3D%27OR+1%3D1+" * 9_000,
        "%7B%22token%22%3A%22abc%22%7D" * 7_000,
        "https%3A%2F%2Fa:" * 12_000,
        "https%3A%2F%2Fa:b%40" * 10_000,
        "-----BEGIN+PRIVATE+KEY-----%0A" * 6_000,
        "%2209012345678" * 14_000,
        "%224111+1111+1111+1111%22" * 8_000,
        "4111 1111 " * 20_000,
        "%27+OR+1%3D1+090+1234+5678" * 7_000,
        "０９０" * 60_000,
        "%19%1a" * 30_000,
    ],
    ids=lambda t: t[:14],
)
def test_it_takes_time_in_proportion_to_the_length(text: str) -> None:
    t0 = time.perf_counter()
    _on(text)
    assert time.perf_counter() - t0 < 2.0

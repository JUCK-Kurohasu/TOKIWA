"""Redaction coverage (#36, ADR-0011 S1): truncated keys, quoted values, more names, e-mail variants, JP numbers."""

from __future__ import annotations

import time

import pytest
from redact_helpers import RECORDED_AS

from tokiwa.config import RedactionSettings
from tokiwa.llm.redact import my_number_ok, redact_obj, redact_text
from tokiwa.payload_shapes import classify

CFG = RedactionSettings()
# What the rules find in the text as it stands does not depend on the decoded text being looked at, too.
BOTH = [
    pytest.param(RedactionSettings(match_encoded=True), id="decoded too"),
    pytest.param(RedactionSettings(match_encoded=False), id="as it stands"),
]
SECRET = "[REDACTED:secret]"


def _r(text: str, cfg: RedactionSettings = CFG) -> str:
    return redact_text(text, cfg) or ""


# --- private keys -------------------------------------------------------------------------------------------------


def test_private_key_without_end_is_masked_to_the_end() -> None:
    cut = "x -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\nabcdef"
    out = _r(cut)
    assert out == "x [REDACTED:private_key]"
    assert "MIIE" not in out


def test_private_key_with_end_still_stops_at_end() -> None:
    text = "a -----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY----- tail"
    assert _r(text) == "a [REDACTED:private_key] tail"


# --- quoted secret_param ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"password": "correct horse battery staple", "u": 1}', f'{{"password": "{SECRET}", "u": 1}}'),
        ("password='a b c' next", f"password='{SECRET}' next"),
        ('passphrase = "two words"', f'passphrase = "{SECRET}"'),
        ('{"token": "a \\"quoted\\" value"}', f'{{"token": "{SECRET}"}}'),
        # cut inside the quotes (truncation): masked to the end, not "first word only"
        ('{"password": "correct horse bat', f'{{"password": "{SECRET}'),
        ("password='abc def\nnext line", f"password='{SECRET}\nnext line"),
    ],
)
def test_quoted_values_are_masked_whole(text: str, expected: str) -> None:
    assert _r(text) == expected


def test_short_or_empty_quoted_values_are_left() -> None:
    assert _r('{"password": ""}') == '{"password": ""}'
    assert _r("pass='ab'") == "pass='ab'"


@pytest.mark.parametrize(
    "text",
    [
        "passphrase=hunter22x",
        "otp=123456",
        "totp: 123456",
        "cvv=123",
        "cvc2=1234",
        "pin=4821",
        '"pin": "4821"',
        "?a=1&pin=4821",
        "credentials=abc123xyz",
        "credential: abc123xyz",
        "PHPSESSID=0123456789abcdef",
        "jsessionid=ABCDEF1234",
        "Set: connect.sid=s%3Aabcdefgh",
        "ASP.NET_SessionId=abcdefghij",
        "sessid=abcdefgh",
    ],
)
def test_new_names_are_masked(text: str) -> None:
    out = _r(text)
    assert SECRET in out, out


@pytest.mark.parametrize(
    "text",
    [
        "code=abcdef123456",  # generic names stay out (ADR-0011)
        "sig=abcdef123456",
        "signature=abcdef123456",
        "spin=4821",
        "ping=4821",
        "map_pin=4821",
        "userPin=4821",
        "apipin=4821",
        "xotp=123456",
    ],
)
def test_generic_or_compound_names_are_not_masked(text: str) -> None:
    assert SECRET not in _r(text)


def test_sigv4_credential_parameter_stays_visible() -> None:
    q = "X-Amz-Credential=AKIAABCDEFGHIJKLMNOPQRST%2F20261022%2Fap-northeast-1"
    assert _r(q) == q


@pytest.mark.parametrize(
    "payload", ["' OR 1=1 --", "' or 'a'='a", "<script>alert(1)</script>", "x'; DROP TABLE users;--"]
)
def test_attack_shaped_quoted_values_stay_visible(payload: str) -> None:
    """ADR-0007 B: the whole quoted span is classified, a payload inside quotes still reaches the detectors."""
    assert classify(payload)
    text = f'{{"password": "{payload}"}}'
    assert _r(text) == text


def test_attack_shaped_unquoted_value_still_visible() -> None:
    assert _r("token:<script>alert(1)</script>") == "token:<script>alert(1)</script>"


# --- e-mail -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "taro.yamada@example.co.jp",
        "email=taro.yamada%40example.co.jp&x=1",
        "taro%2540example.com",
        "ＴＡＲＯ＠ｅｘａｍｐｌｅ．ｃｏｍ",
        "taro＠example．co．jp",
        "taro﹫example.com",
        "taro@例え.jp",
        "連絡先taro@example.com",
        "09012345678@ezweb.ne.jp",
    ],
)
def test_email_variants_are_masked(text: str) -> None:
    out = _r(text)
    assert "[REDACTED:email]" in out, out
    assert "taro" not in out.lower().replace("連絡先", "") and "example" not in out


def test_email_offsets_are_preserved_in_surrounding_text() -> None:
    assert _r("to=a.b%40c.com&next=1") == "to=[REDACTED:email]&next=1"
    assert _r("連絡先taro@example.com です") == "連絡先[REDACTED:email] です"


def test_email_off_switch() -> None:
    off = RedactionSettings(mask_emails=False)
    assert "a@b.com" in _r("a@b.com", off)


# --- Japanese phone numbers and My Number -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "090-1234-5678",
        "09012345678",
        "080 1234 5678",
        "070-1234-5678",
        "050-1234-5678",
        "03-1234-5678",
        "0312345678",
        "06-6123-4567",
        "011-123-4567",
        "0123-45-6789",
        "(03)1234-5678",
        "(03) 1234-5678",
        "+81 90-1234-5678",
        "+819012345678",
        "+81-3-1234-5678",
        "+81 (0)90 1234 5678",
        "+ 81 90 1234 5678",
        "phone=090-1234-5678&x=1",
        '{"tel":"0312345678"}',
    ],
)
def test_japanese_phone_numbers_are_masked(text: str) -> None:
    out = _r(text)
    assert "[REDACTED:phone]" in out, out
    assert "1234" not in out and "123-" not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "/users/0312345678",  # an object id in a path
        "0000012345",  # zero-padded id
        "0120-123-456",  # toll-free: a business number
        "04-05-2024",  # a date
        "2026-12-12",
        "1700000000",
        "1700000000000",
        "dbg_0312345678abcdefgh",
        "id=03123456789",  # 11 digits that is not 050/070/080/090
        "x-0312345678",
    ],
)
def test_phone_shaped_non_numbers_are_left(text: str) -> None:
    assert "[REDACTED" not in _r(text), text


def test_phone_off_switch() -> None:
    off = RedactionSettings(mask_phones=False)
    assert "090-1234-5678" in _r("090-1234-5678", off)
    assert _r("tel=%2B819012345678", off) == "tel=%2B819012345678"


@pytest.mark.parametrize("how", RECORDED_AS)
@pytest.mark.parametrize(
    "number",
    [
        "+819012345678",
        "+81 90 1234 5678",
        "+81-90-1234-5678",
        "+81 90-1234-5678",
        "+81-3-1234-5678",
        "+81 11 123 4567",
        "+81 123-45-6789",
        "+81 60-2345-6789",
        "+81 90-1234-567-8",  # ten digits, wherever the separators stand
        "+81 (0)90 1234 5678",
        "+81(0)3-1234-5678",
        "+8109012345678",  # the country code from a list, the number typed with its 0
        "+81-090-1234-5678",
        "+81(3)1234-5678",
        "+81 (3) 1234-5678",
        "+81.3.1234.5678",
        "+81\u00a090\u20111234\u20115678",  # no-break space and hyphens
        "+81−90−1234−5678",
        "+81－3－1234－5678",
        "+81ー90ー1234ー5678",  # the dash key of a Japanese keyboard
    ],
)
@pytest.mark.parametrize("cfg", BOTH)
def test_plus_81_numbers_are_masked_however_they_are_recorded(
    number: str, how: str, cfg: RedactionSettings
) -> None:
    assert _r(f"id=7&tel={RECORDED_AS[how](number)}&next=1", cfg) == "id=7&tel=[REDACTED:phone]&next=1"


@pytest.mark.parametrize("how", RECORDED_AS)
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("call ", " now"),
        ("TEL:", ""),
        ("(", ")"),
        ('{"tel":"', '"}'),
        ("電話は", "です"),
        ("Hanako\n", "\nTokyo"),
        ("", " 2 people"),  # a digit behind the number is no part of it
        ("", " 10:00"),
        ("", " 101 / 102"),
        ("", "-101"),
        ("", " ext. 101"),
        ("", "x101"),
    ],
)
@pytest.mark.parametrize("cfg", BOTH)
def test_text_around_a_plus_81_number_stays(
    before: str, after: str, how: str, cfg: RedactionSettings
) -> None:
    rec = RECORDED_AS[how]
    for number in ("+819012345678", "+81 90-1234-5678", "+81-3-1234-5678"):
        assert _r(rec(before + number + after), cfg) == f"{rec(before)}[REDACTED:phone]{rec(after)}", number


def test_a_space_may_follow_the_plus_sign() -> None:
    for number in ("+ 81 90-1234-5678", "%2B+81+90-1234-5678", "%2B%2081%2090-1234-5678"):
        assert _r(f"tel={number}&next=1") == "tel=[REDACTED:phone]&next=1", number


def test_plus_81_number_is_masked_in_what_the_model_gets() -> None:
    evidence = {"query": "tel=%2B819012345678", "headers": [{"value": "/f?tel=%2B81%2090-1234-5678"}]}
    masked = {"query": "tel=[REDACTED:phone]", "headers": [{"value": "/f?tel=[REDACTED:phone]"}]}
    assert redact_obj({"http": evidence}, CFG) == {"http": masked}


@pytest.mark.parametrize("how", RECORDED_AS)
def test_each_of_several_plus_81_numbers_is_masked(how: str) -> None:
    rec = RECORDED_AS[how]
    out = _r(rec("+81 90-1234-5678 +81 3-1234-5678,+819012345678/+81-6-6123-4567"))
    assert out == rec("@ @,@/@").replace(rec("@"), "[REDACTED:phone]")


@pytest.mark.parametrize(
    "text",
    [
        "+8112345678",  # 8 digits
        "+8190123456789",  # 11 digits
        "%2B8190123456789",
        "+14155550123",  # other countries are not covered
        "%2B14155550123",
        "+821012345678",
        "@@ -81,10 +81,12 @@",
        "q=room+81+1234+56789",  # "room 81 1234 56789" in a form: this plus is a space
        "q=box12+81234567890",  # not the escape \x12
        "q=menu00e9+81234567890",
        "1+81234567890",
        "+81.5 +12.3 -45.6 +78.9",
        "+81",
        "%2B81%2B",
    ],
)
@pytest.mark.parametrize("cfg", BOTH)
def test_plus_81_lookalikes_are_left(text: str, cfg: RedactionSettings) -> None:
    assert _r(text, cfg) == text


@pytest.mark.parametrize("cfg", BOTH)
@pytest.mark.parametrize(
    ("text", "shown"),
    [
        # digits next to a number, separated from it like its own groups
        ("05:16:06 090 1234 5678", "05:16:06 [REDACTED:phone]"),
        ("10:30 4111 1111 1111 1111 2 people", "10:30 [REDACTED:card] 2 people"),
        ("2026-12-30 4111-1111-1111-1111", "2026-12-30 [REDACTED:card]"),
        ("2026-12-30 3782 822463 10005 12", "2026-12-30 [REDACTED:card] 12"),
        ("4111 1111 1111 1111 090-1234-5678", "[REDACTED:card] [REDACTED:phone]"),
        ("090-1234-5678 4111 1111 1111 1111", "[REDACTED:phone] [REDACTED:card]"),
        # one run of digits in ten passes the check of a card number; what it holds of a phone number goes with it
        ("id 1000000003 090-1234-5678 x", "id [REDACTED:card] x"),
        # text without blanks
        ("電話は090-1234-5678です", "電話は[REDACTED:phone]です"),
        ("番号4111 1111 1111 1111を登録", "番号[REDACTED:card]を登録"),
        ("個人番号は1234 5678 9018です", "個人番号は[REDACTED:my_number]です"),
        ("鍵は" + "AKIA" + "PLANTED0" * 2 + "です", "鍵は[REDACTED:aws_access_key]です"),
        ("接続先はhttps://admin:hunter2x@db.example/です", "接続先はhttps://[REDACTED:cred]@db.example/です"),
        # more ways to write a number
        ("060-1234-5678", "[REDACTED:phone]"),
        ("06-0123-4567", "[REDACTED:phone]"),
        ("090.1234.5678", "[REDACTED:phone]"),
        ("03.1234.5678.", "[REDACTED:phone]."),
        ("4111\u20111111\u20111111\u20111111", "[REDACTED:card]"),
        ("06012345678", "[REDACTED:phone]"),
    ],
)  # fmt: skip
def test_numbers_among_other_text(text: str, shown: str, cfg: RedactionSettings) -> None:
    assert _r(text, cfg) == shown


@pytest.mark.parametrize("cfg", BOTH)
@pytest.mark.parametrize(
    "text",
    [
        "01.02.2026",
        "08.11.2026 10:30",
        "v1.02.2026",
        "02.10.1234.5678",
        "10.0.0.1",
        "2019 2020 2021 2022 2023 2024",
    ],
)
def test_dates_versions_and_addresses_are_no_numbers(text: str, cfg: RedactionSettings) -> None:
    assert _r(text, cfg) == text


@pytest.mark.parametrize("cfg", BOTH)
@pytest.mark.parametrize(
    ("text", "shown"),
    [
        # a URL ends with its string or field; the "@" belongs to the address in the next one
        ('{"url":"http://localhost:80","to":"a@b.co"}', '{"url":"http://localhost:80","to":"[REDACTED:email]"}'),
        ("url=http://localhost:80&to=a@b.co", "url=http://localhost:80&to=[REDACTED:email]"),
        ("https://admin:a\"b&c@db.example/", "https://[REDACTED:cred]@db.example/"),
        # an escape in front of a value, and the one of the quote behind it, stay whole
        ('{"t":"To:\\ntaro@example.com\\n"}', '{"t":"To:\\n[REDACTED:email]\\n"}'),
        ('{"t":"\\u5b9b\\u5148taro@example.com"}', '{"t":"\\u5b9b\\u5148[REDACTED:email]"}'),
        ("GET /\\x22taro@example.com\\x22", "GET /\\x22[REDACTED:email]\\x22"),
        ("C:\\\\Users\\\\taro@example.com", "C:\\\\Users\\\\[REDACTED:email]"),
        ('{"c":"curl -d \\"password=hunter22x\\" x"}', f'{{"c":"curl -d \\"password={SECRET}\\" x"}}'),
        ('{"password":"ends with \\\\"}', f'{{"password":"{SECRET}"}}'),
    ],
)  # fmt: skip
def test_the_text_around_a_value_stays_whole(text: str, shown: str, cfg: RedactionSettings) -> None:
    assert _r(text, cfg) == shown


def test_my_number_check_digit() -> None:
    # TODO(verify): the vector is the one of the audit (#36), consistent with the formula as implemented.
    assert my_number_ok("123456789018")
    assert not my_number_ok("123456789012")
    assert not my_number_ok("12345678901")
    assert not my_number_ok("12345678901a")


@pytest.mark.parametrize("text", ["123456789018", "1234 5678 9018", "1234-5678-9018", "id: 123456789018."])
def test_my_number_is_masked_when_the_check_digit_matches(text: str) -> None:
    assert "[REDACTED:my_number]" in _r(text)


@pytest.mark.parametrize(
    "text", ["123456789012", "1234567890180", "12345678901800", "a123456789018", "/x/123456789018"]
)
def test_my_number_lookalikes_are_left(text: str) -> None:
    assert "[REDACTED:my_number]" not in _r(text)


def test_my_number_off_switch() -> None:
    assert "123456789018" in _r("123456789018", RedactionSettings(mask_my_number=False))


def test_card_is_masked_before_my_number() -> None:
    """A spaced 16-digit card must not leave its last four digits because the first twelve pass the My Number check."""
    out = _r("4111 1111 1111 1111")
    assert out == "[REDACTED:card]"
    assert _r("4111.1111.1111.1111") == "[REDACTED:card]"
    assert "1.1.1.1" in _r("1.1.1.1")


# --- dict keys ----------------------------------------------------------------------------------------------------


def test_dict_keys_are_masked_without_losing_entries() -> None:
    out = redact_obj({"taro@example.com": 1, "jiro@example.com": 2, "user": {"password=hunter22x": "v"}})
    assert out["[REDACTED:email]"] == 1
    assert out["[REDACTED:email]#2"] == 2
    assert out["user"] == {f"password={SECRET}": "v"}


def test_dict_keys_of_our_own_records_are_untouched() -> None:
    rec = {"token": "svc_live_abcdefghijklmnop", "session_id": "s1", "asset_id": "a1", "tokens": 3}
    assert redact_obj(rec) == rec


# --- bounded work -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN PRIVATE KEY-----" + "A" * 1_000_000,
        "-----BEGIN PRIVATE KEY-----" * 30_000,
        'password="' + " " * 100_000,
        "password='" * 20_000 + "x",
        'password="' + "\\" * 100_000,
        "a." * 100_000,
        "x@" + "a." * 100_000,
        "0-" * 100_000,
        "0 1 " * 50_000,
        "%40" * 50_000,
        "0" * 200_000,
        "1234 " * 50_000,
        "pin=" * 50_000,
        "+81 " * 50_000,
        "%2B81" * 40_000,
        "%2B81" + "1+" * 100_000,
        "+81" + "(" * 200_000,
        "%25" * 60_000,
        "\\u002B81" * 20_000,
    ],
    ids=lambda t: t[:14],
)
def test_redaction_is_linear_on_adversarial_input(text: str) -> None:
    t0 = time.perf_counter()
    _r(text)
    assert time.perf_counter() - t0 < 2.0

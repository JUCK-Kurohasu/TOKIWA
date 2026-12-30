"""secret_param masking: the parameter-name boundary (#184).

Left edge of the name: a name that only *ends* in a secret-like word without a separator (``xtoken=``) is not a
credential parameter, and a sentence ("Your password: must ...") is not a leak. Compound names with a separator
(``access_token=``) and everything doubtful stay masked: a clear-text secret costs more than a lost word.
"""

from __future__ import annotations

import pytest

from tokiwa.config import Settings
from tokiwa.llm.redact import redact_text

MASK = "[REDACTED:secret]"
VALUE = "Zk9fabcdef12"


@pytest.mark.parametrize(
    "text",
    [
        f"access_token={VALUE}",
        f"refresh_token={VALUE}",
        f"id_token={VALUE}",
        f"client_secret={VALUE}",
        f"db_password={VALUE}",
        f"X-Amz-Security-Token={VALUE}",
        f"token={VALUE}",
        f"?a=1&password={VALUE}",
        f"api-key: {VALUE}",
        f"AWS_SECRET_ACCESS_KEY={VALUE}",
        f"csrftoken={VALUE}",  # known glued prefix
        f"accessToken={VALUE}",  # camelCase
        f"oauth={VALUE}",
        f"sessionid={VALUE}",
        f'{{"password": "{VALUE}"}}',  # JSON
        f'{{"client_secret":"{VALUE}"}}',
        f"password: {VALUE}",  # YAML / header-like at line start
        f"db:\n  password: {VALUE}",
        f"your password: {VALUE}",  # prose-looking but the value is not a function word
        f"for user bob password: {VALUE}",
        f"user=bob password: {VALUE}",
        f"x password={VALUE}",
        "Your password: 'must'",  # quoted value: not the plain sentence form
    ],
)
def test_secret_params_stay_masked(settings: Settings, text: str) -> None:
    out = redact_text(text, settings.llm.redaction) or ""
    assert MASK in out, out
    assert VALUE not in out, out


@pytest.mark.parametrize(
    "text",
    [
        f"xtoken={VALUE}",  # the name starts mid-word: not a credential parameter
        "bypass=12345678",
        "compass:north-east",
        "Your password: must be at least 8 characters",  # prose
        "Invalid password: required",
    ],
)
def test_names_that_only_end_in_a_secret_word_and_prose_are_not_masked(settings: Settings, text: str) -> None:
    assert redact_text(text, settings.llm.redaction) == text


@pytest.mark.parametrize(("blanks", "shown"), [(1, True), (20, True), (500, False)])
def test_prose_guard_reads_a_bounded_piece_in_front_of_the_name(
    settings: Settings, blanks: int, shown: bool
) -> None:
    out = redact_text("Your" + " " * blanks + "password: must be long", settings.llm.redaction) or ""
    assert ("must" in out) is shown  # doubtful forms are masked

"""What becomes of a value on its way into an event, for the tests of the masking.

Every function here works piece by piece (what it makes of ``a + b`` is what it makes of ``a`` followed by what it makes of
``b``), so a test can say to the character what has to go and what has to stay.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from urllib.parse import quote, quote_plus


def in_json(text: str) -> str:
    return json.dumps(text)[1:-1]


def _dotnet_json(text: str) -> str:
    """Some JSON writers escape the plus sign, too."""
    return in_json(text).replace("+", r"\u002B")


def _log_escaped(text: str) -> str:
    """nginx (``escape=default``) and Apache write quotes, control characters and non-ASCII bytes as ``\\xHH``."""
    return re.sub(r"[^ !#-\[\]-~]", lambda m: "".join(f"\\x{b:02X}" for b in m.group(0).encode()), text)


# In a form and a query the plus sign is never a "+", unless the client used ``encodeURI``, which leaves it alone.
RECORDED_AS: dict[str, Callable[[str], str]] = {
    "as typed": lambda t: t,
    "form": quote_plus,
    "query": lambda t: quote(t, safe="!*'()"),
    "encodeURI": lambda t: quote(t, safe=";,/?:@&=+$!*'()#"),
    "lower-case hex": lambda t: re.sub(r"%..", lambda m: m.group(0).lower(), quote_plus(t)),
    "form in a parameter": lambda t: quote_plus(quote_plus(t)),
    "query in a parameter": lambda t: quote(quote(t)),
    "JSON, ASCII only": in_json,
    "JSON, plus escaped": _dotnet_json,
    "web server log": _log_escaped,
}
# One in the other. (A form in JSON and in a log looks like the form alone.)
NESTED: dict[str, Callable[[str], str]] = {
    "JSON in a form": lambda t: quote_plus(in_json(t)),
    "JSON in a form, UTF-8": lambda t: quote_plus(json.dumps(t, ensure_ascii=False)[1:-1]),
    "JSON in JSON": lambda t: in_json(in_json(t)),
    "JSON in JSON in a form": lambda t: quote_plus(in_json(in_json(t))),
    "JSON in a web server log": lambda t: _log_escaped(in_json(t)),
}

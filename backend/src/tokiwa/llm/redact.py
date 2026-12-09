"""Masking of secrets / PII before storage or LLM submission (NFR: 秘匿).

Applied by: the Gate (before shipping events), ingest normalizers, and every prompt builder via
``tokiwa.llm.prompting``. Patterns err on the side of masking. Masked values keep a short type tag so the LLM
still knows *what* was there (e.g. ``[REDACTED:jwt]``), which matters for triage of credential attacks.
"""

from __future__ import annotations

import re
from typing import Any

from tokiwa import payload_shapes
from tokiwa.config import RedactionSettings, get_settings

# secret_param (#184): the left edge of the parameter name is pinned, so a name that merely *ends* in a secret-like
# word (``xtoken=``, ``bypass=``, ``compass:``) is not masked, while the usual compound names still are. A name
# starts (any of):
#   - at a non-alphanumeric boundary: line start, ``?`` ``&`` ``;`` space ``{`` ``,`` quotes AND the separators
#     ``_`` ``-`` ``.`` ``/`` ``[``, so ``access_token=``, ``db_password=``, ``X-Amz-Security-Token=`` and
#     ``client_secret=`` keep matching on their ``token`` / ``password`` / ``secret`` part;
#   - at a camelCase hump (``accessToken``, ``dbPassword``): lower-case or digit, then an upper-case keyword letter;
#   - right after a well-known glued prefix (``csrftoken``, ``authtoken``, ``accesstoken``, ``apitoken`` ...).
# What does NOT start a name: an arbitrary glued prefix (``xtoken``). TODO(verify): the glued-prefix list is a
# judgement call, not measured on real traffic; a missing prefix means a clear-text value, so add rather than drop.
_GLUED_PREFIXES = (
    "csrf",
    "xsrf",
    "auth",
    "access",
    "refresh",
    "bearer",
    "session",
    "api",
    "client",
    "jwt",
    "db",
)
_SECRET_PARAM = re.compile(
    r"(?i)((?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z]))|"
    + "|".join(f"(?<={p})" for p in _GLUED_PREFIXES)
    + r")(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?key|o?auth|session(?:id)?)"
    r"[\"']?\s*[=:]\s*[\"']?)([^&\s\"',;}{]{3,})"
)

# Prose guard (#184): "Your password: must be at least 8 characters" is a sentence, not a credential. A match is let
# through only when ALL of these hold, so every doubtful form stays masked (a leaked secret costs more than a
# lost word): the separator is ``:`` followed by whitespace (``password=must`` stays masked), the word before the
# name is purely alphabetic and separated by whitespace (so ``user=bob password: x``, line starts, JSON, YAML
# and header-style lines are all still masked), and the value is a plain lower-case English function word from the
# list below. ``for user bob password: hunter`` is masked: "hunter" is not on the list.
_PROSE_WORD_BEFORE = re.compile(r"[A-Za-z]{2,}[ \t]+$")
_PROSE_VALUES = frozenset(
    [
        "must",
        "should",
        "shall",
        "cannot",
        "cant",
        "will",
        "would",
        "could",
        "can",
        "may",
        "not",
        "required",
        "missing",
        "invalid",
        "incorrect",
        "wrong",
        "expired",
        "empty",
        "blank",
        "too",
        "does",
        "did",
        "has",
        "have",
        "had",
        "was",
        "were",
        "been",
        "being",
        "are",
        "the",
        "this",
        "that",
        "your",
        "their",
        "please",
    ]
)
_PROSE_KEY_TAIL = re.compile(r"[A-Za-z]:[ \t]+$")  # name, colon, spaces; no quote on either side

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    # TOKIWA's own API tokens (auth.security.generate_api_token: "tkw_" + 43 URL-safe characters, which may end in
    # "-", so no trailing \b). Issue #214: log lines, event bodies and Copilot input carried them in clear. The
    # 10-character display prefix the UI shows (tkw_ + 6) is too short to match and stays readable.
    ("tokiwa_token", re.compile(r"(?<![A-Za-z0-9])tkw_[A-Za-z0-9_-]{20,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{12,}")),
    ("secret_param", _SECRET_PARAM),
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")),
]

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_prose(m: re.Match[str]) -> bool:
    """True for ``<word> password: <function word>`` inside a sentence (see the prose guard above)."""
    if m.group(2) not in _PROSE_VALUES or _PROSE_KEY_TAIL.search(m.group(1)) is None:
        return False
    return _PROSE_WORD_BEFORE.search(m.string[: m.start(1)]) is not None


def _mask_secret_param(m: re.Match[str]) -> str:
    """Mask the value after ``token=`` / ``password:`` ... unless the value is an attack payload (ADR-0007 B, #20).

    The key name alone decided before, so ``token:<payload>`` hid any payload from every detector. A value that the
    shared classifier (:mod:`tokiwa.payload_shapes`) recognises as SQLi / XSS / command injection / ... is not a
    secret anyone uses, so it stays visible and the detectors see it. Header values masked by name (Cookie,
    Authorization, X-Api-Key) never go through here. Residual risk: a real secret that happens to look like an
    attack (``x' or 'a``) is stored in clear.
    """
    if _is_prose(m):
        return m.group(0)
    if payload_shapes.classify(m.group(0)):  # whole match: the key group may hold the payload's opening quote
        return m.group(0)
    return f"{m.group(1)}[REDACTED:secret]"


def redact_text(text: str | None, settings: RedactionSettings | None = None) -> str | None:
    if text is None:
        return None
    cfg = settings or get_settings().llm.redaction
    if not cfg.enabled:
        return text[: cfg.max_field_chars] if cfg.max_field_chars else text
    out = text
    for tag, pat in _PATTERNS:
        if tag == "secret_param":
            out = pat.sub(_mask_secret_param, out)
        elif tag == "url_credentials":
            out = pat.sub(lambda m: f"{m.group(1)}[REDACTED:cred]@", out)
        else:
            out = pat.sub(f"[REDACTED:{tag}]", out)

    def _card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[REDACTED:card]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    out = _CARD.sub(_card, out)
    if cfg.mask_emails:
        out = _EMAIL.sub("[REDACTED:email]", out)
    if cfg.mask_ips:
        out = _IPV4.sub("[REDACTED:ip]", out)
    if cfg.max_field_chars and len(out) > cfg.max_field_chars:
        out = out[: cfg.max_field_chars] + f"...[truncated {len(out) - cfg.max_field_chars} chars]"
    return out


def redact_headers(headers: dict[str, str], settings: RedactionSettings | None = None) -> dict[str, str]:
    cfg = settings or get_settings().llm.redaction
    sensitive = {h.lower() for h in cfg.sensitive_headers}
    result: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if cfg.enabled and lk in sensitive:
            result[lk] = f"[REDACTED:{lk}]"
        else:
            result[lk] = redact_text(v, cfg) or ""
    return result


def redact_obj(obj: Any, settings: RedactionSettings | None = None, _depth: int = 0) -> Any:
    """Recursively redact strings inside dict/list structures (e.g. ``Event.model_dump()``)."""
    cfg = settings or get_settings().llm.redaction
    if _depth > 12:
        return "[REDACTED:depth]"
    if isinstance(obj, str):
        return redact_text(obj, cfg)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if k == "headers" and isinstance(v, dict):
                out[k] = redact_headers({str(a): str(b) for a, b in v.items()}, cfg)
            else:
                out[k] = redact_obj(v, cfg, _depth + 1)
        return out
    if isinstance(obj, list | tuple):
        return [redact_obj(v, cfg, _depth + 1) for v in obj]
    return obj

"""web.dangerous_upload - multipart file names that a web server may execute as code (audit #50 e).

Uploading ``shell.php`` / ``a.jpg.phtml`` / ``.htaccess`` to an upload form is how a file-upload bug becomes remote
code execution. The existing detectors do not see it: ``web.lfi_rfi`` reads the *content* (``<?php``) and
``web.path_traversal`` the NUL-byte-before-extension spelling only; a script with harmless content, or ``a.phtml``, passes
both (probed 2026-12-04).

The file name is taken from the multipart ``Content-Disposition`` of every part: the parsed ``filename="..."`` the shared
view already exposes, plus ``filename*=UTF-8''...`` (RFC 5987, percent-encoded) and unquoted ``filename=a.php``, which
the view's parser does not read. A name is cut at its last ``/`` or ``\\`` first, then:

* ``upload.script_extension`` (high, 0.75) - the last extension is in ``upload_dangerous_extensions`` (default: php family
  incl. ``phtml`` / ``phar`` / ``pht``, ``jsp`` family, ``asp`` / ``aspx`` / ``ashx`` / ``asmx`` / ``ascx`` / ``asa``,
  ``cfm``, ``shtml``). Legitimate for developer tools (a web file manager used to deploy ``Default.aspx``): remove the
  extension from the list, or disable the detector for that application.
* ``upload.double_extension`` (high, 0.85) - a script extension anywhere before the last one (``a.php.jpg`` runs under an
  Apache ``AddHandler`` setup). ``a.jpg.php`` is a plain ``upload.script_extension``.
* ``upload.evasive_spelling`` (high, 0.85) - the name only becomes a script extension after what servers ignore: a NUL
  byte, a trailing dot or space (Windows), ``::$DATA`` / ``:stream`` (NTFS), or ``;`` (IIS 6: ``a.asp;.jpg``).
* ``upload.server_config_file`` (high, 0.8) - ``.htaccess``, ``.user.ini``, ``.htpasswd``, ``web.config``, ``php.ini``:
  files that change how the server treats the upload directory.
* ``upload.nul_byte`` (high, 0.8) - a NUL byte anywhere in a file name (no client sends one).

Not covered: the content type / magic bytes (a ``.php`` named ``image/png`` is flagged by name regardless), a file name
sent in a JSON field or a query parameter (``{"filename":"a.php"}``; only multipart is read), archives that contain
scripts, and names cut by the capture limit. ``.pl`` / ``.py`` / ``.cgi`` / ``.cer`` are left out of the default list
(too common as legitimate uploads).
"""

from __future__ import annotations

from functools import lru_cache
from urllib.parse import unquote

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal
from tokiwa.detect.web_common import (
    FILENAME,
    Hit,
    HttpView,
    WebSignatureDetector,
    clean_label,
    decode,
    get_view,
    rx,
    sig,
    to_lower,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_H = Severity.HIGH
_LOC = frozenset({FILENAME})
_CD = rx(r"(?im)^content-disposition:[^\r\n]{0,700}", "upload.content_disposition")
_FN = rx(
    r"filename(\*?)[ \t]{0,3}=[ \t]{0,3}(?:\"([^\"\r\n]{0,500})\"|([^;\r\n\"]{0,500}))",
    "upload.filename_param",
)
_SERVER_CONFIG = frozenset({".htaccess", ".user.ini", ".htpasswd", "web.config", "php.ini", ".php.ini"})
MAX_NAMES = 16


_S_SCRIPT = sig(
    "upload.script_extension",
    r"\.(?:php|phtml|phar|jsp|aspx?)$",
    _H,
    confidence=0.75,
    view="lower",
    locations=_LOC,
    description="uploaded file name has a server-side script extension",
)
_S_DOUBLE = sig(
    "upload.double_extension",
    r"\.(?:php|phtml|phar|jsp|aspx?)\.",
    _H,
    confidence=0.85,
    view="lower",
    locations=_LOC,
    description="script extension followed by another extension (double extension)",
)
_S_EVASIVE = sig(
    "upload.evasive_spelling",
    r"\.(?:php|phtml|phar|jsp|aspx?)[\x00;:. ]",
    _H,
    confidence=0.85,
    view="lower",
    locations=_LOC,
    description="script extension hidden behind NUL, ';', ':', trailing dot or space",
)
_S_CONFIG = sig(
    "upload.server_config_file",
    r"^(?:\.htaccess|\.user\.ini|web\.config)$",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="web server configuration file name",
)
_S_NUL = sig(
    "upload.nul_byte",
    r"\x00",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="NUL byte in an uploaded file name",
)


@lru_cache(maxsize=8)
def _extensions(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(e.strip().lower().lstrip(".") for e in raw if e.strip())


def filenames(view: HttpView, max_chars: int) -> list[str]:
    """File names of the multipart parts: the view's parsed ones plus ``filename*=`` and unquoted forms."""
    names: dict[str, None] = {}
    for t in view.targets:
        if t.location == FILENAME and t.raw:
            names[t.decoded] = None
    http = view.source.http
    body = http.request_body if http else None
    if body and (view.content_type.startswith("multipart/") or body.startswith("--")):
        for cd in _CD.finditer(body[:max_chars]):
            for m in _FN.finditer(cd.group(0)):
                value = m.group(2) if m.group(2) is not None else (m.group(3) or "")
                if m.group(1):  # RFC 5987: charset'language'percent-encoded
                    value = unquote(value.rsplit("'", 1)[-1], errors="replace")
                if value:
                    names[decode(value)] = None
            if len(names) >= MAX_NAMES:
                break
    return list(names)[:MAX_NAMES]


def _last_ext(name: str) -> str:
    base = name.rsplit(".", 1)
    return base[1] if len(base) == 2 else ""


def classify_name(raw_name: str, scripts: frozenset[str]) -> list[tuple[str, str]]:
    """``[(signature id, spelling)]`` for one uploaded file name; empty for a harmless one."""
    out: list[tuple[str, str]] = []
    name = to_lower(raw_name)[:600]
    if "\x00" in name:
        out.append(("upload.nul_byte", name))
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if base in _SERVER_CONFIG:
        out.append(("upload.server_config_file", base))
    parts = base.split(".")
    exts = [p for p in parts[1:] if p]
    last = _last_ext(base)
    literal_script_last = last in scripts
    # What servers see after dropping what they ignore.
    stripped = base.split("\x00", 1)[0].split(";", 1)[0].split(":", 1)[0].rstrip(". ")
    stripped_last = _last_ext(stripped)
    if stripped != base and stripped_last in scripts and not literal_script_last:
        out.append(("upload.evasive_spelling", base))
    elif literal_script_last:
        before = [e for e in exts[:-1] if e in scripts]
        out.append(("upload.double_extension" if before else "upload.script_extension", base))
    elif any(e in scripts for e in exts[:-1]):
        out.append(("upload.double_extension", base))
    return out


_SIGS = {s.id: s for s in (_S_SCRIPT, _S_DOUBLE, _S_EVASIVE, _S_CONFIG, _S_NUL)}


@register_detector
class DangerousUploadDetector(WebSignatureDetector):
    id = "web.dangerous_upload"
    name = "Dangerous file upload"
    description = (
        "A multipart upload carries a file name a web server may execute (.php, .phtml, .phar, .jsp, .aspx ...), a "
        "double extension (a.php.jpg), a name that becomes one after NUL / ';' / trailing dot, or a server "
        "configuration file (.htaccess, web.config)."
    )
    family = "upload"
    mitre = ("T1505.003", "T1190")
    default_severity = _H
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if (
            view is None
            or view.method not in ("POST", "PUT", "PATCH")
            or not event.http
            or not event.http.request_body
        ):
            return []
        cfg = web_settings(ctx.settings)
        scripts = _extensions(tuple(cfg.upload_dangerous_extensions))
        hits: list[Hit] = []
        for name in filenames(view, cfg.max_inspect_chars):
            for sig_id, spelling in classify_name(name, scripts):
                hits.append(Hit(_SIGS[sig_id], FILENAME, None, clean_label(spelling, 150)))
        if not hits:
            return []
        note_signal(ctx, event, cfg.api_signal_window_seconds)
        top = max(hits, key=lambda h: h.sig.confidence)
        return self.build_alert(
            event,
            view,
            hits[:8],
            title=f"{self.name}: {top.sig.description} ({top.fragment[:80]})",
            extra_details={"file_names": sorted({h.fragment for h in hits})[:8]},
        )

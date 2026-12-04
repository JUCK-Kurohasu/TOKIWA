"""web.dangerous_upload (audit #50 e)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.schemas.events import Event

MP = {"content-type": "multipart/form-data; boundary=BB"}


def upload(disposition: str, content: str = "GIF89a") -> dict[str, Any]:
    body = (
        f'--BB\r\nContent-Disposition: form-data; name="f"; {disposition}\r\n'
        f"Content-Type: image/png\r\n\r\n{content}\r\n--BB--\r\n"
    )
    return {"path": "/upload", "method": "POST", "headers": MP, "body": body}


ATTACKS: list[tuple[str, str, str]] = [
    # (name, disposition, expected signature)
    ("php", 'filename="shell.php"', "upload.script_extension"),
    ("phtml", 'filename="a.phtml"', "upload.script_extension"),
    ("phar", 'filename="a.phar"', "upload.script_extension"),
    ("jsp", 'filename="a.jsp"', "upload.script_extension"),
    ("aspx", 'filename="a.aspx"', "upload.script_extension"),
    ("upper_case", 'filename="SHELL.PhP"', "upload.script_extension"),
    ("image_then_script", 'filename="a.jpg.phtml"', "upload.script_extension"),
    ("script_then_image", 'filename="a.php.jpg"', "upload.double_extension"),
    ("script_script", 'filename="a.php.phtml"', "upload.double_extension"),
    ("unquoted", "filename=a.php", "upload.script_extension"),
    ("rfc5987", "filename*=UTF-8''a.ph%70", "upload.script_extension"),
    ("rfc5987_encoded_dot", "filename*=UTF-8''a%2Ephp", "upload.script_extension"),
    ("percent_nul", 'filename="a.php%00.jpg"', "upload.evasive_spelling"),
    ("trailing_dot", 'filename="a.php."', "upload.evasive_spelling"),
    ("trailing_space", 'filename="a.php "', "upload.evasive_spelling"),
    ("ntfs_stream", 'filename="a.php::$DATA"', "upload.evasive_spelling"),
    ("iis_semicolon", 'filename="a.asp;.jpg"', "upload.evasive_spelling"),
    ("path_prefix", 'filename="C:\\\\fakepath\\\\a.jsp"', "upload.script_extension"),
    ("htaccess", 'filename=".htaccess"', "upload.server_config_file"),
    ("web_config", 'filename="web.config"', "upload.server_config_file"),
    ("user_ini", 'filename=".user.ini"', "upload.server_config_file"),
    ("nul_anywhere", 'filename="a%00b.png"', "upload.nul_byte"),
]


@pytest.mark.parametrize("name,disposition,signature", ATTACKS, ids=[c[0] for c in ATTACKS])
async def test_dangerous_upload_detected(
    name: str,
    disposition: str,
    signature: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    out = await run(det("web.dangerous_upload"), settings, make_http_event, **upload(disposition))
    assert len(out) == 1, name
    assert signature in out[0].details["signatures"], out[0].details["signatures"]
    assert out[0].severity == "high"
    assert out[0].fingerprint.startswith("web.dangerous_upload|203.0.113.10|")


BENIGN = [
    'filename="photo.jpg"',
    'filename="report.pdf"',
    'filename="archive.tar.gz"',
    'filename="my.file.name.v2.docx"',
    'filename="jquery.min.js"',
    'filename="php.png"',
    'filename="phpinfo.txt"',
    'filename="a.php-backup.txt"',
    'filename="aspx_notes.md"',
    'filename="server.cer"',
    'filename="script.py"',
    "filename*=UTF-8''%E5%86%99%E7%9C%9F.jpg",
    'filename=""',
]


@pytest.mark.parametrize("disposition", BENIGN)
async def test_benign_file_names(
    disposition: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.dangerous_upload"), settings, make_http_event, **upload(disposition)) == []


async def test_not_multipart_and_get_are_ignored(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.dangerous_upload")
    assert (
        await run(d, settings, make_http_event, path="/x", method="POST", body='{"filename":"a.php"}') == []
    )
    assert await run(d, settings, make_http_event, path="/x", query="filename=a.php") == []


async def test_second_part_and_extension_list_are_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    req = upload('filename="ok.png"')
    req["body"] = req["body"].replace(
        "--BB--", '--BB\r\nContent-Disposition: form-data; name="g"; filename="x.phtml"\r\n\r\nz\r\n--BB--'
    )
    d = det("web.dangerous_upload")
    [a] = await run(d, settings, make_http_event, **req)
    assert a.details["file_names"] == ["x.phtml"]
    settings.detection.web.upload_dangerous_extensions = ["php"]
    assert await run(d, settings, make_http_event, **req) == []

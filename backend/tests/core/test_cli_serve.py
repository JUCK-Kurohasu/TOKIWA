from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from typer.testing import CliRunner

import tokiwa
from tokiwa import cli


@pytest.fixture
def uvicorn_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append({"app": app, **kw}))
    return calls


def test_serve_reload_watches_only_the_package_source(uvicorn_calls: list[dict[str, Any]]) -> None:
    # Watching the working directory (backend/) made watchfiles log every SQLite write under data/.
    result = CliRunner().invoke(cli.app, ["serve", "--reload"])
    assert result.exit_code == 0, result.output
    (call,) = uvicorn_calls
    assert call["reload"] is True
    assert call["reload_dirs"] == [str(Path(tokiwa.__file__).resolve().parent)]


def test_serve_without_reload_sets_no_watch_dirs(uvicorn_calls: list[dict[str, Any]]) -> None:
    result = CliRunner().invoke(cli.app, ["serve"])
    assert result.exit_code == 0, result.output
    (call,) = uvicorn_calls
    assert call["reload"] is False
    assert call.get("reload_dirs") is None


@pytest.fixture
def http_client_logger() -> Iterator[None]:
    """The level that httpx's logger has in a fresh process; whatever the test sets is undone."""
    logger = logging.getLogger("httpx")
    level = logger.level
    logger.setLevel(logging.NOTSET)
    yield
    logger.setLevel(level)


@pytest.mark.usefixtures("settings", "http_client_logger")
@pytest.mark.parametrize(
    "command", [["serve"], ["gate", "run"], ["gate", "run", "--log-level", "debug"]], ids=" ".join
)
def test_request_addresses_stay_out_of_the_log(
    command: list[str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An address may hold a secret. Request lines are for ``--access-log``."""

    def serve(app: Any, **kwargs: Any) -> None:
        caplog.set_level(logging.DEBUG)
        with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200))) as client:
            client.post("https://hooks.example/services/PLANTED?q=PLANTED")
        logging.getLogger("httpx").warning("a warning")

    monkeypatch.setattr(uvicorn, "run", serve)
    result = CliRunner().invoke(cli.app, command)
    assert result.exit_code == 0, result.output
    assert "a warning" in caplog.text
    assert "PLANTED" not in caplog.text

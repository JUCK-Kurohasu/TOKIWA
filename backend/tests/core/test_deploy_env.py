"""The server container's environment allowlist in deploy/compose.yaml (audit #110) and `tokiwa config check-env`."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from tokiwa.config import RedactionSettings, Settings
from tokiwa.deploy_env import (
    COMPOSE_FILE,
    EXCLUDED,
    IMAGE_DEFAULTS,
    _leaf_names,
    check_env,
    compose_names,
    parse_dotenv,
    server_env_names,
)

REPO = Path(__file__).resolve().parents[3]


def test_compose_allowlist_matches_the_settings() -> None:
    names = compose_names(COMPOSE_FILE.read_text(encoding="utf-8"))
    expected = list(IMAGE_DEFAULTS) + server_env_names()
    assert names == expected, "regenerate the block with `uv run tokiwa config server-env`"


def test_every_setting_reaches_the_server_except_other_components_secrets() -> None:
    allowed = set(server_env_names()) | set(IMAGE_DEFAULTS)
    leaves = {name for name, _ in _leaf_names(Settings, "")}
    assert leaves - allowed == set(EXCLUDED)
    assert not allowed & {"POSTGRES_PASSWORD", "TOKIWA_GATE__INGEST_TOKEN", "TOKIWA_AGENT__INGEST_TOKEN"}
    # Nor the *_FILE form of a secret that has one (ADR-0009 S3).
    assert not allowed & {"TOKIWA_GATE__CREDENTIAL_REF_KEY", "TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE"}
    assert {
        "ANTHROPIC_API_KEY",
        "TOKIWA_SERVER__SECRET_KEY_FILE",
        "TOKIWA_DATABASE__URL_FILE",
        "HTTPS_PROXY",
    } <= allowed


def test_server_service_has_no_env_file_with_the_whole_dotenv() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    server = text[text.index("\n  tokiwa:\n") : text.index("\n  postgres:\n")]
    assert "../.env" not in server
    assert "../server.env" in server  # the explicit escape hatch


def test_every_masking_setting_reaches_the_gate() -> None:
    """The Gate masks what it records before the server sees it, so a setting that stops at the server does nothing."""
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    gate = text[text.index("\n  gate:\n") :]
    settings = [f"TOKIWA_LLM__REDACTION__{name.upper()}" for name in RedactionSettings.model_fields]
    assert [name for name in settings if f"\n      {name}:" not in gate] == []


def test_parse_dotenv() -> None:
    text = "# c\nexport A=1\nB='two words'\nC=\"x\"\nD=v # comment\n\nnot a line\n"
    assert parse_dotenv(text) == {"A": "1", "B": "two words", "C": "x", "D": "v"}


def test_check_env_reports_typos_and_names_the_server_never_gets() -> None:
    findings = {
        f.name: f.problem
        for f in check_env(
            {
                "TOKIWA_SERVR__BASE_URL": "x",  # typo
                "TOKIWA_SERVER__BASE_URL": "x",
                "TOKIWA_GATE__INGEST_TOKEN": "tkw_x",  # belongs to the gate
                "TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE": "/run/secrets/x",  # so does this one
                "TOKIWA_NOTIFY_SMTP_OPS": "pw",  # allowed password name, but not passed
                "POSTGRES_PASSWORD": "pw",  # compose interpolation only: fine
                "TOKIWA_DB_APP_PASSWORD": "pw",
                "COMPOSE_PROFILES": "postgres",
                "UNRELATED": "1",
            }
        )
    }
    assert set(findings) == {
        "TOKIWA_SERVR__BASE_URL",
        "TOKIWA_GATE__INGEST_TOKEN",
        "TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE",
        "TOKIWA_NOTIFY_SMTP_OPS",
    }
    assert "Gate" in findings["TOKIWA_GATE__INGEST_TOKEN"]
    assert "Gate" in findings["TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE"]


def test_every_image_env_default_survives_the_allowlist() -> None:
    # A value-less `NAME:` whose variable is not in .env is null and removes the image's ENV value. Every TOKIWA_*
    # the Dockerfile sets must therefore be rendered with its default (regression of #110: DB / keys under
    # /data/data, no UI, no bundled Sigma rules).
    import re
    import shlex

    text = (REPO / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    env_blocks = re.findall(r"^ENV ((?:.*\\\n)*.*)$", text, flags=re.M)
    image: dict[str, str] = {}
    for block in env_blocks:
        for token in shlex.split(block.replace("\\\n", " ")):
            name, _, value = token.partition("=")
            if name.startswith("TOKIWA_"):
                image[name] = value
    assert image == IMAGE_DEFAULTS
    compose = (REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    for name, value in image.items():
        assert f"{name}: '${{{name}:-{value}}}'" in compose, name


def test_compose_interpolation_variables_are_not_reported_as_typos() -> None:
    # A new ${VAR} in deploy/compose.yaml must be registered (deploy_env.COMPOSE_ONLY and
    # config_diagnostics.OPERATIONAL_ENV_VARS), otherwise `tokiwa config check-env .env` calls it a typo.
    import re

    text = (REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    names = set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)", text))
    assert {"TOKIWA_MEM_LIMIT", "TOKIWA_GATE_CPUS", "POSTGRES_MEM_LIMIT"} <= names
    findings = check_env(dict.fromkeys(names, "x"))
    assert findings == [], [(f.name, f.problem) for f in findings]


def test_env_example_is_clean_and_cli_exit_codes(tmp_path: Path) -> None:
    from tokiwa.cli import app

    ok = CliRunner().invoke(app, ["config", "check-env", str(REPO / ".env.example")])
    assert ok.exit_code == 0, ok.output
    bad = tmp_path / ".env"
    bad.write_text("TOKIWA_LLM_PROVIDER=mock\n")
    res = CliRunner().invoke(app, ["config", "check-env", str(bad)])
    assert res.exit_code == 1 and "TOKIWA_LLM_PROVIDER" in res.output


def test_no_service_lists_an_image_default_without_a_value() -> None:
    """The #110 regression for every service, not only the generated server block (Gate, lab, future services).

    A value-less ``environment`` key (``NAME:`` / ``- NAME``) that .env does not set removes the image's ENV value
    from the container; image defaults must be written with a ``${NAME:-default}`` fallback (or a fixed value).
    """
    import yaml

    for path in (REPO / "deploy" / "compose.yaml", REPO / "lab" / "compose.yaml"):
        services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
        for name, service in services.items():
            env = service.get("environment") or {}
            if isinstance(env, list):
                env = {
                    item.split("=", 1)[0]: (item.split("=", 1)[1] if "=" in item else None) for item in env
                }
            bad = sorted(k for k, v in env.items() if k in IMAGE_DEFAULTS and v is None)
            assert not bad, f"{path.relative_to(REPO)} service {name}: value-less image defaults {bad}"

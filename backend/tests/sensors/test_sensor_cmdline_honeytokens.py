"""Honeytokens in process command lines: what survives the agent's masking and reaches the deception matcher.

Why this file exists: audit #215 (decision B) turned ``agent.send_cmdline`` off by default and the agent masks
secret-looking arguments before sending (``tokiwa.sensors.cmdline.mask_argv`` + ``redact_text``). Decoy
credentials look like secrets on purpose, so some of them are masked away before the server's ``deception.trip``
detector (which scans ``process.cmdline`` / ``network.process.cmdline`` of every event kind) can see them. These
tests pin, per command-line form, whether the value survives and which credential slot trips, so a change to the
masking rules or to the matcher shows up here as a diff instead of a silent loss of detection.

The outcomes are examples under the default redaction settings, not a complete list: the masking is heuristic.
Rows marked "known gap" document current behaviour that is *not* desired; flip them when it is fixed.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from test_sensor_host import conn, fake_psutil, listen

from tokiwa.config import DeceptionSettings, reset_settings_cache
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.deception import service
from tokiwa.deception.matcher import DeceptionIndex, Trip, TripType, match_event
from tokiwa.deception.tokens import Slot, derive_key, honey_values, validate_token
from tokiwa.schemas.events import Event, EventKind
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind
from tokiwa.sensors.host import HostSensor
from tokiwa.util import new_id

KEY = b"unit-test-derive-key"
# Fixed (not generate_token()): the companion values are an HMAC of the token, so a random token would give a
# different DB password / AWS key id on every run and a failure would not reproduce.
TOKEN = "svc_live_" + "CmdlineHoneytokenFixtureAbCdEfGh"
PID = 300


def _asset(token: str = TOKEN) -> DeceptionAsset:
    return DeceptionAsset(
        id=new_id(),
        kind=DeceptionKind.DECOY_PATH,
        name="env decoy",
        path="/.env",
        token=token,
        content_template=None,
        description=None,
        enabled=True,
        created_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
        trip_count=0,
        last_tripped=None,
    )


ASSET = _asset()
VALUES = honey_values(DeceptionKind.DECOY_PATH, TOKEN, KEY)
API = VALUES[Slot.API_KEY]
AKID = VALUES[Slot.AWS_KEY_ID]
ASECRET = VALUES[Slot.AWS_SECRET]
DBUSER = VALUES[Slot.DB_USER]
DBPASS = VALUES[Slot.DB_PASSWORD]
CANARY = VALUES[Slot.CANARY]


def _connection_event(argv: list[str], *, send_cmdline: bool = True) -> Event:
    """What the host agent sends for a process with an outbound connection (first cycle: every conn is new)."""
    procs = {PID: {"name": argv[0], "exe": f"/usr/bin/{argv[0]}", "cmdline": argv, "username": "app"}}
    sensor = HostSensor(
        "sensor-1",
        "web-1",
        ephemeral_range=(32768, 60999),
        send_cmdline=send_cmdline,
        psutil_module=fake_psutil(
            lambda: [conn("10.0.0.5", 41000, "203.0.113.9", 443, "ESTABLISHED", PID)], procs
        ),
    )
    events = [e for e in sensor.collect_events() if e.kind == EventKind.CONNECTION]
    assert len(events) == 1
    return events[0]


def _trips(event: Event) -> list[Trip]:
    return match_event(event, DeceptionIndex.build([ASSET], key=KEY, settings=DeceptionSettings()))


@pytest.fixture(autouse=True)
def _redaction_settings(settings: Any) -> None:
    """redact_text reads get_settings(); the `settings` fixture gives a clean test configuration."""


def test_fixture_values_are_usable_tokens() -> None:
    """Guard: if a redact pattern ever starts matching the fixture itself, fail here, not as a matrix diff."""
    assert validate_token(TOKEN) is None
    assert len(TOKEN) == len("svc_live_") + 32


# (argv, slot that trips). The value in that slot must appear verbatim in the sent cmdline.
SURVIVES: dict[str, tuple[list[str], Slot]] = {
    "positional": (["python3", "agent.py", API], Slot.API_KEY),
    "custom_header": (["curl", "-H", f"X-Custom: {API}", "https://shop.example/"], Slot.API_KEY),
    "url_path": (["curl", f"https://shop.example/files/{API}/"], Slot.API_KEY),
    # queries whose name is not secret-like survive (`key=` included); secret-like names are in MASKED below
    "url_query_key": (["curl", f"https://shop.example/api?key={API}"], Slot.API_KEY),
    "url_query_neutral_name": (["curl", f"https://shop.example/api?ref={API}"], Slot.API_KEY),
    "url_query_code": (["curl", f"https://shop.example/cb?code={API}"], Slot.API_KEY),
    "aws_key_id_env": (["env", f"AWS_ACCESS_KEY_ID={AKID}", "aws", "s3", "ls"], Slot.AWS_KEY_ID),
    "aws_configure_key_id": (["aws", "configure", "set", "aws_access_key_id", AKID], Slot.AWS_KEY_ID),
    # the pair's password is masked, but the DB user name alone still trips
    "mysql_user_and_password": (["mysql", "-u", DBUSER, f"-p{DBPASS}", "-h", "db"], Slot.DB_USER),
    "curl_basic_user_and_password": (
        ["curl", "-u", f"{DBUSER}:{DBPASS}", "https://shop.example/"],
        Slot.DB_USER,
    ),
    # #247: positional passwords of the listed programs are masked now (see MASKED); as with ``mysql -u``, the decoy
    # DB user name next to the masked password still trips.
    "htpasswd_user_and_password": (["htpasswd", "-b", "/etc/pw", DBUSER, DBPASS], Slot.DB_USER),
    "sqlplus_user_and_password": (["sqlplus", f"{DBUSER}/{DBPASS}@orcl"], Slot.DB_USER),
}


@pytest.mark.parametrize(("argv", "slot"), list(SURVIVES.values()), ids=list(SURVIVES))
def test_values_that_survive_masking_trip_as_honeytoken(argv: list[str], slot: Slot) -> None:
    event = _connection_event(argv)
    assert event.process is not None and event.process.cmdline is not None
    assert VALUES[slot] in event.process.cmdline
    trips = _trips(event)
    # process.cmdline and network.process.cmdline carry the same text: still one trip per asset
    assert len(trips) == 1
    trip = trips[0]
    assert trip.trip_type == TripType.HONEYTOKEN
    assert trip.asset.id == ASSET.id
    assert trip.slots == [slot.value]
    assert "process.cmdline" in trip.fields


# (argv, value that must be masked away). No trip: the matcher never sees the value.
MASKED: dict[str, tuple[list[str], str]] = {
    "secret_option": (["tool", "--token", API], API),
    "secret_option_equals": (["tool", f"--api-key={API}"], API),
    "api_key_header": (["curl", "-H", f"X-Api-Key: {API}", "https://shop.example/"], API),
    "authorization_bearer": (["curl", "-H", f"Authorization: Bearer {API}", "https://shop.example/"], API),
    "canary_header": (["curl", "-H", f"x-debug-auth: {CANARY}", "https://shop.example/"], CANARY),
    "url_query_token": (["curl", f"https://shop.example/api?token={API}"], API),
    "url_query_api_key": (["curl", f"https://shop.example/api?api_key={API}"], API),
    # signed-URL signatures (decided 2026-12-08): masked by mask_argv, so a honeytoken placed there does not trip
    "url_query_signature": (["curl", f"https://b.example/f?X-Amz-Signature={API}&X-Amz-Expires=60"], API),
    "url_query_sas_sig": (["curl", f"https://b.example/f?sv=1&sig={API}"], API),
    "aws_secret_env": (["env", f"AWS_SECRET_ACCESS_KEY={ASECRET}", "aws", "s3", "ls"], ASECRET),
    "mysql_password_only": (["mysql", "-u", "root", f"-p{DBPASS}", "-h", "db"], DBPASS),
    # URL credentials are masked as a whole, so even the decoy DB user name is lost
    "url_credentials": (["psql", f"postgresql://{DBUSER}:{DBPASS}@db:5432/app"], DBUSER),
    "url_credentials_password_only": (["psql", f"postgresql://root:{DBPASS}@db:5432/app"], DBPASS),
    "curl_basic_password_only": (["curl", "-u", f"root:{DBPASS}", "https://shop.example/"], DBPASS),
    "sshpass": (["sshpass", "-p", DBPASS, "ssh", "admin@db"], DBPASS),
    "redis_cli_auth": (["redis-cli", "-a", DBPASS, "-h", "cache"], DBPASS),
    # #247: positional / program-specific passwords (was "known_gap_positional_password")
    "positional_password": (["htpasswd", "-b", "/etc/pw", "admin", DBPASS], DBPASS),
    "htpasswd_nb": (["htpasswd", "-nb", "admin", DBPASS], DBPASS),
    "sqlplus_logon": (["sqlplus", f"scott/{DBPASS}@orcl"], DBPASS),
    "ldapsearch_w": (["ldapsearch", "-x", "-D", "cn=admin", "-w", DBPASS], DBPASS),
    "docker_login_p": (["docker", "login", "-u", "bot", "-p", DBPASS, "registry.example"], DBPASS),
    "lftp_user_comma_pass": (["lftp", "-u", f"bot,{DBPASS}", "ftp.example"], DBPASS),
    "keytool_storepass": (["keytool", "-list", "-keystore", "ks.jks", "-storepass", DBPASS], DBPASS),
    "xfreerdp_p": (["xfreerdp", "/u:admin", f"/p:{DBPASS}", "/v:10.0.0.9"], DBPASS),
    "impacket_target": (["secretsdump.py", f"admin:{DBPASS}@10.0.0.9"], DBPASS),
}


@pytest.mark.parametrize(("argv", "value"), list(MASKED.values()), ids=list(MASKED))
def test_values_masked_by_the_agent_do_not_trip(argv: list[str], value: str) -> None:
    event = _connection_event(argv)
    assert event.process is not None and event.process.cmdline is not None
    assert value not in event.process.cmdline
    assert "[REDACTED" in event.process.cmdline
    assert _trips(event) == []


def test_canary_in_a_command_line_is_observed_but_never_an_ai_follow() -> None:
    """A local process argv is not the instructed form (canary header), so it must not be a decisive AI verdict."""
    event = _connection_event(["curl", f"https://shop.example/api/internal/{CANARY}/"])
    trips = _trips(event)
    assert len(trips) == 1
    assert trips[0].trip_type == TripType.AI_CANARY_TOKEN
    assert trips[0].ai_followed is False
    assert trips[0].slots == [Slot.CANARY.value]


@pytest.mark.parametrize(
    "argv",
    [entry[0] for entry in SURVIVES.values()],
    ids=list(SURVIVES),
)
def test_nothing_trips_while_cmdline_is_withheld(argv: list[str]) -> None:
    """send_cmdline=False (the default since #215): no command line, so no cmdline-based trip at all."""
    event = _connection_event(argv, send_cmdline=False)
    assert event.process is not None and event.process.cmdline is None
    assert event.network is not None and event.network.process is not None
    assert event.network.process.cmdline is None
    assert _trips(event) == []


# ------------------------------------------------------------------ end to end (ingest -> detector -> alert)


@pytest.fixture
def _fresh_deception_index() -> Iterator[None]:
    service.invalidate()
    yield
    service.invalidate()


async def _env_decoy(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> dict[str, Any]:
    assets = (await client.get("/api/v1/deception/assets", headers=admin_headers)).json()
    return next(a for a in assets if a["path"] == "/.env")


async def _ingest_trip_alerts(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], events: list[Event]
) -> list[AlertRow]:
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [e.model_dump(mode="json") for e in events]},
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    async with session_scope() as s:
        rows = (
            (await s.execute(select(AlertRow).where(AlertRow.id.in_(r.json()["alert_ids"])))).scalars().all()
        )
    return [a for a in rows if a.detector == "deception.trip"]


class _ListenerHost:
    """Processes that only listen (no connection): every agent cycle sends one PORT_SNAPSHOT."""

    def __init__(self, host: str) -> None:
        self.listeners: list[Any] = []
        self.procs: dict[int, dict[str, Any]] = {}
        self.sensor = HostSensor(
            "sensor-1",
            host,
            ephemeral_range=(32768, 60999),
            send_cmdline=True,
            psutil_module=fake_psutil(lambda: list(self.listeners), self.procs),
        )

    def start(self, pid: int, port: int, argv: list[str]) -> None:
        self.procs[pid] = {"name": argv[0], "exe": f"/usr/bin/{argv[0]}", "cmdline": argv}
        self.listeners.append(listen("0.0.0.0", port, pid))

    def cycle(self) -> list[Event]:
        events = self.sensor.collect_events()
        assert [e.kind for e in events] == [EventKind.PORT_SNAPSHOT]
        return events


@pytest.mark.usefixtures("_fresh_deception_index")
async def test_ingested_connection_event_with_a_decoy_token_raises_a_honeytoken_alert(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
) -> None:
    """The real path: the server's deception.trip detector runs on every event kind, CONNECTION included."""
    env = await _env_decoy(client, admin_headers)
    db_user = honey_values(DeceptionKind.DECOY_PATH, env["token"], derive_key())[Slot.DB_USER]
    event = _connection_event(["mysql", "-u", db_user, "-pwhatever", "-h", "db"])
    alerts = await _ingest_trip_alerts(client, ingest_headers, [event])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.details["trip_type"] == "honeytoken"
    assert a.severity == "critical" and a.category == "deception"
    assert a.details["asset_id"] == env["id"]


@pytest.mark.usefixtures("_fresh_deception_index")
async def test_listener_process_trips_through_the_derived_port_change(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
) -> None:
    """The matcher does not scan the snapshot's listener list, but the server derives a PORT_CHANGE(opened) per
    new listener (enrich/ports.py) that carries the owning process, cmdline included, so a listener trips once
    when it appears (with the default ports_first_snapshot=info, also on the host's first snapshot)."""
    env = await _env_decoy(client, admin_headers)
    host = _ListenerHost("listener-info-1")
    host.start(400, 8080, ["python3", "srv.py", env["token"]])
    events = host.cycle()
    assert all(_trips(e) == [] for e in events)  # not the raw snapshot ...
    alerts = await _ingest_trip_alerts(client, ingest_headers, events)
    assert len(alerts) == 1  # ... but the derived event
    assert alerts[0].details["trip_type"] == "honeytoken" and alerts[0].details["asset_id"] == env["id"]


@pytest.mark.usefixtures("_fresh_deception_index")
async def test_known_gap_learn_mode_first_snapshot_is_not_matched(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """known gap (#248): with ports_first_snapshot=learn the first snapshot derives no PORT_CHANGE, so a decoy token in
    the argv of a process already listening when the agent starts never trips (until that listener changes).
    A listener that appears later still trips (positive control: the miss is the first snapshot only).
    Flip the first assertion when the matcher also scans port.listeners[].process.cmdline."""
    monkeypatch.setenv("TOKIWA_AGENT__PORTS_FIRST_SNAPSHOT", "learn")
    reset_settings_cache()
    env = await _env_decoy(client, admin_headers)
    host = _ListenerHost("listener-learn-1")
    host.start(400, 8080, ["python3", "srv.py", env["token"]])
    assert await _ingest_trip_alerts(client, ingest_headers, host.cycle()) == []  # the gap
    host.start(401, 9090, ["python3", "worker.py", env["token"]])
    later = await _ingest_trip_alerts(client, ingest_headers, host.cycle())
    assert len(later) == 1
    assert later[0].details["trip_type"] == "honeytoken" and later[0].details["asset_id"] == env["id"]

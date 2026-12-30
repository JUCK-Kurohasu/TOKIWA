"""``tokiwa gate run`` -- start the reverse-proxy sensor / enforcer as its own process.

Settings resolution: CLI flag > ``TOKIWA_GATE__*`` env / ``tokiwa.yaml`` (``GateSettings``) > defaults.
Prefer ``TOKIWA_GATE__INGEST_TOKEN`` or ``--token-file`` over ``--token``: command lines are visible to every
local user via ``ps``.
"""

from __future__ import annotations

import logging
from pathlib import Path

import typer
from pydantic import SecretStr

from tokiwa.config import ConfigError, GateSettings, get_settings
from tokiwa.gate.spoolcheck import DirInfo, find_leftovers, free_bytes, purge, resolve_spool_dir, scan_dir
from tokiwa.util import keep_addresses_out_of_the_log

app = typer.Typer(help="TOKIWA Gate: reverse-proxy sensor / enforcer", no_args_is_help=True)


def parse_listen(value: str, default_host: str, default_port: int) -> tuple[str, int]:
    """``0.0.0.0:8080`` / ``[::]:8080`` / ``:8080`` / ``8080`` / ``localhost`` -> (host, port)."""
    v = value.strip()
    if not v:
        return default_host, default_port
    if v.startswith("["):
        host, _, rest = v[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port else default_port
    if v.isdigit():
        return default_host, int(v)
    if v.count(":") == 1:
        host, port = v.split(":")
        return host or default_host, int(port) if port else default_port
    if ":" in v:  # bare IPv6 without port
        return v, default_port
    return v, default_port


def resolve_settings(
    base: GateSettings,
    *,
    upstream: str | None = None,
    listen: str | None = None,
    server: str | None = None,
    token: str | None = None,
    token_file: Path | None = None,
    verify_tls: bool | None = None,
    server_ca_file: Path | None = None,
    server_client_cert: Path | None = None,
    server_client_key: Path | None = None,
    allow_insecure_server: bool | None = None,
    policy_public_key: str | None = None,
    policy_public_key_file: Path | None = None,
    sensor_id: str | None = None,
    capture_body_bytes: int | None = None,
    trust_forwarded_for: bool | None = None,
    policy_refresh: float | None = None,
    batch_size: int | None = None,
    flush_interval: float | None = None,
    inflight_report_seconds: float | None = None,
    spool_max_mb: int | None = None,
    spool_dir: Path | None = None,
) -> GateSettings:
    update: dict[str, object] = {}
    if upstream:
        update["upstream"] = upstream
    if listen:
        host, port = parse_listen(listen, base.listen_host, base.listen_port)
        update["listen_host"], update["listen_port"] = host, port
    if server:
        update["server_url"] = server
    if token_file is not None:
        update["ingest_token"] = SecretStr(token_file.read_text(encoding="utf-8").strip())
        update["token_file"] = token_file  # watched for rotation (gate.tokens.TokenSource)
    if token:
        update["ingest_token"] = SecretStr(token)
        update["token_file"] = None  # an explicit --token wins and is not reloaded
    if verify_tls is not None:
        update["verify_tls"] = verify_tls
    if server_ca_file is not None:
        update["server_ca_file"] = server_ca_file
    if server_client_cert is not None:
        update["server_client_cert"] = server_client_cert
    if server_client_key is not None:
        update["server_client_key"] = server_client_key
    if allow_insecure_server is not None:
        update["allow_insecure_server"] = allow_insecure_server
    if policy_public_key:
        update["policy_public_key"] = policy_public_key
    if policy_public_key_file is not None:
        update["policy_public_key_file"] = policy_public_key_file
    if sensor_id:
        update["sensor_id"] = sensor_id
    if capture_body_bytes is not None:
        update["capture_body_bytes"] = max(0, capture_body_bytes)
    if trust_forwarded_for is not None:
        update["trust_forwarded_for"] = trust_forwarded_for
    if policy_refresh is not None:
        update["policy_refresh_seconds"] = policy_refresh
    if batch_size is not None:
        update["batch_size"] = batch_size
    if flush_interval is not None:
        update["flush_interval_seconds"] = flush_interval
    if inflight_report_seconds is not None:
        update["inflight_report_seconds"] = max(0.0, inflight_report_seconds)
    if spool_max_mb is not None:
        update["spool_max_mb"] = max(0, spool_max_mb)
    if spool_dir is not None:
        update["spool_dir"] = spool_dir
    return base.model_copy(update=update)


@app.command("policy-key")
def policy_key(
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of text"),
    mldsa: bool = typer.Option(
        False,
        "--mldsa",
        help="Also create the server's ML-DSA-65 key (hybrid signature, issue #244) when it does not exist yet. "
        "Without it an existing ML-DSA key is printed, a missing one is not created",
    ),
) -> None:
    """Print the server's policy signing PUBLIC key(s), to pin on each Gate (run on the server host / in its container).

    Reads ``<server.data_dir>/gate-policy-signing.key`` and creates it (mode 600) when the server has not yet. Only the
    public half is printed. Pin it: ``tokiwa gate run --policy-public-key ed25519:...`` (or
    ``TOKIWA_GATE__POLICY_PUBLIC_KEY``). Deleting the key file rotates the key: pinned Gates then refuse the
    server until they get the new one.

    Hybrid (post-quantum) signature: ``--mldsa`` also creates ``gate-policy-signing-mldsa65.key`` (ML-DSA-65, mode
    600). From then on the server signs with both for Gates that ask for it, and this command prints an
    ``mldsa65:<fingerprint>`` pin. Pin both on a Gate (``ed25519:<key>,mldsa65:<fingerprint>``) to make it accept a
    policy only when both signatures verify. Gates without the mldsa65 pin keep working unchanged. Back up the
    ML-DSA key file with the database (``tokiwa backup`` includes it).
    """
    import json

    from tokiwa.policy_signing import (
        ALGORITHM,
        MLDSAUnavailable,
        key_file,
        key_id_of,
        load_mldsa_signing_key,
        load_signing_key,
        mldsa_key_file,
        mldsa_pin_text,
        public_key_text,
    )

    data_dir = get_settings().server.data_dir
    try:
        key = load_signing_key(data_dir)
    except (OSError, ValueError) as exc:
        typer.echo(f"error: policy signing key unavailable ({key_file(data_dir)}): {exc}", err=True)
        raise typer.Exit(1) from exc
    assert key is not None
    public = key.public_key()
    info: dict[str, str | None] = {
        "algorithm": ALGORITHM,
        "key_id": key_id_of(public),
        "public_key": public_key_text(public),
        "key_file": str(key_file(data_dir)),
        "mldsa65_pin": None,
        "mldsa65_key_file": None,
    }
    mldsa_error: str | None = None
    if mldsa or mldsa_key_file(data_dir).exists():
        try:
            mldsa_key = load_mldsa_signing_key(data_dir, create=mldsa)
        except (OSError, ValueError, MLDSAUnavailable) as exc:
            # The Ed25519 key above is still good: print it, then fail so a script notices the hybrid is not usable.
            mldsa_error = f"ML-DSA-65 key unavailable ({mldsa_key_file(data_dir)}): {exc}"
        else:
            if mldsa_key is not None:
                info["mldsa65_pin"] = mldsa_pin_text(mldsa_key.public_key())
                info["mldsa65_key_file"] = str(mldsa_key_file(data_dir))
    if json_out:
        typer.echo(json.dumps(info))
    else:
        typer.echo(f"key id:     {info['key_id']}")
        typer.echo(f"key file:   {info['key_file']}  (private; back it up with the database)")
        typer.echo(f"public key: {info['public_key']}")
        typer.echo(
            "pin it:     TOKIWA_GATE__POLICY_PUBLIC_KEY=<public key>  (or --policy-public-key / --policy-public-key-file)"
        )
        if info["mldsa65_pin"]:
            typer.echo(f"ML-DSA-65:  {info['mldsa65_pin']}  (SHA-256 of the public key)")
            typer.echo(
                f"  key file: {info['mldsa65_key_file']}  (private; back it up with the database: `tokiwa backup` includes it)"
            )
            typer.echo(
                f"  hybrid:   TOKIWA_GATE__POLICY_PUBLIC_KEY={info['public_key']},{info['mldsa65_pin']}"
                "  (the Gate then needs BOTH signatures)"
            )
        else:
            typer.echo(
                "ML-DSA-65:  not configured (hybrid off). Create the key with: tokiwa gate policy-key --mldsa"
            )
    if mldsa_error:
        typer.echo(f"error: {mldsa_error}", err=True)
        raise typer.Exit(1)


spool_app = typer.Typer(
    help="Inspect / remove the Gate's disk spool (plaintext, already-redacted events waiting for the server)",
    no_args_is_help=True,
)
app.add_typer(spool_app, name="spool")


def _spool_targets(sensor_id: str | None, spool_dir: Path | None) -> tuple[Path, list[Path], int]:
    """(this sensor's spool dir, directories searched for other ``gate-spool-*``, cap in bytes)."""
    s = get_settings()
    own = resolve_spool_dir(
        sensor_id or s.gate.sensor_id,
        spool_dir if spool_dir is not None else s.gate.spool_dir,
        s.server.data_dir,
    )
    search = [s.server.data_dir]
    if own.parent not in search:
        search.append(own.parent)
    return own, search, s.gate.spool_max_mb * 1024 * 1024


def _mib(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MiB"


def _describe(info: DirInfo) -> list[str]:
    if not info.exists:
        return ["  (does not exist)"]
    if not info.is_dir:
        return ["  (exists but is not a directory)"]
    owner = f"uid {info.uid}" if info.uid is not None else "?"
    mode = f"{info.mode:04o}" if info.mode is not None else "?"
    lines = [f"  mode {mode}, owner {owner}" + (f", read error: {info.error}" if info.error else "")]
    if not info.segments:
        lines.append("  no segments")
    else:
        oldest = info.oldest_event.isoformat(timespec="seconds") if info.oldest_event else "-"
        how = "first event" if info.oldest_from == "event" else "file time"
        lines.append(
            f"  segments {len(info.segments)}, events pending {info.events} (lines, torn ones included), "
            f"{_mib(info.bytes)}, oldest {oldest} ({how})"
        )
        if info.insecure_segments:
            lines.append(f"  {info.insecure_segments} segment(s) readable by group / other")
    if info.foreign_files:
        lines.append(f"  {len(info.foreign_files)} other file(s) that are not spool segments (never touched)")
    return lines


def _info_json(info: DirInfo) -> dict[str, object]:
    return {
        "path": str(info.path),
        "exists": info.exists,
        "mode": f"{info.mode:04o}" if info.mode is not None else None,
        "uid": info.uid,
        "segments": len(info.segments),
        "events": info.events,
        "bytes": info.bytes,
        "oldest": info.oldest_event.isoformat() if info.oldest_event else None,
        "oldest_from": info.oldest_from,
        "other_files": len(info.foreign_files),
    }


@spool_app.command("status")
def spool_status(
    sensor_id: str | None = typer.Option(None, help="Sensor id whose spool to show (default gate.sensor_id)"),
    spool_dir: Path | None = typer.Option(
        None, help="Spool directory (default <server.data_dir>/gate-spool-<id>)"
    ),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of text"),
) -> None:
    """Show what the disk spool holds: segments, events / bytes pending, oldest timestamp, other spool directories.

    Read-only; run it on the Gate host (or in its container, same user as the Gate). Reads the files to count lines
    but prints sizes, counts and one timestamp only - never event contents. The directory may belong to a running
    Gate: the numbers are a snapshot.
    """
    import json

    own, search, cap = _spool_targets(sensor_id, spool_dir)
    info = scan_dir(own)
    others = find_leftovers(own, search, with_lines=True)
    free = free_bytes(own)
    if json_out:
        typer.echo(
            json.dumps(
                {
                    "own": _info_json(info),
                    "others": [_info_json(d) for d in others],
                    "free_bytes": free,
                    "cap_bytes": cap,
                }
            )
        )
        return
    typer.echo(f"spool directory: {own}")
    for line in _describe(info):
        typer.echo(line)
    free_text = _mib(free) if free is not None else "unknown"
    typer.echo(
        f"  free on that filesystem: {free_text}; cap {_mib(cap)}"
        if cap
        else f"  free: {free_text}; spool off"
    )
    if others:
        typer.echo(f"other spool directories under {', '.join(str(p) for p in search)} ({len(others)}):")
        for d in others:
            typer.echo(f"- {d.path}")
            for line in _describe(d):
                typer.echo(line)
        typer.echo(
            "  (a directory may belong to another running Gate that shares this data directory; "
            "remove the ones you do not need with `tokiwa gate spool purge`)"
        )
    else:
        typer.echo("no other gate-spool-* directories")


@spool_app.command("purge")
def spool_purge(
    scope: str = typer.Option(
        "others",
        help="others = leftover gate-spool-* directories of other sensor ids / earlier runs (default); "
        "own = this sensor's spool; all = both",
    ),
    sensor_id: str | None = typer.Option(
        None, help="Sensor id whose spool is 'own' (default gate.sensor_id)"
    ),
    spool_dir: Path | None = typer.Option(
        None, help="Directory that is 'own' (default <server.data_dir>/gate-spool-<id>)"
    ),
    yes: bool = typer.Option(
        False, "--yes", help="Actually delete. Without it this is a dry run that only lists what would go"
    ),
) -> None:
    """Delete spooled events that were never sent (decommissioning, a changed sensor id). DRY RUN unless ``--yes``.

    Removes only files named like spool segments (``spool-<10 digits>.jsonl``) - nothing else, never recursively - and
    then the directory if it is empty. Events deleted here are lost (they were not delivered to the server): let the
    Gate send them first (``tokiwa gate spool status`` shows nothing pending) if you still want them. Stop the Gate
    before purging its own spool.
    """
    if scope not in ("others", "own", "all"):
        typer.echo("error: --scope must be one of: others, own, all", err=True)
        raise typer.Exit(2)
    own, search, _cap = _spool_targets(sensor_id, spool_dir)
    targets: list[DirInfo] = []
    if scope in ("own", "all"):
        targets.append(scan_dir(own, with_lines=False))
    if scope in ("others", "all"):
        targets += find_leftovers(own, search, with_lines=False)
    failed = False
    total_files = total_bytes = 0
    for info in targets:
        res = purge(info, delete=yes)
        if not res.files and not res.kept and not res.errors:
            typer.echo(f"{info.path}: nothing to remove" + ("" if info.exists else " (does not exist)"))
            continue
        count = res.deleted if yes else len(res.files)
        size = sum(sz for _, sz in res.files)
        total_files += count
        total_bytes += size
        typer.echo(
            f"{info.path}: {'deleted' if yes else 'would delete'} {count} segment file(s), {_mib(size)}"
        )
        if res.removed_dir:
            typer.echo("  removed the (now empty) directory")
        elif not yes and res.files and not res.kept:
            typer.echo("  would remove the directory afterwards (it is then empty)")
        if res.kept:
            typer.echo(f"  kept {len(res.kept)} file(s) that are not spool segments: the directory stays")
        for err in res.errors:
            failed = True
            typer.echo(f"  error: {err}", err=True)
    if not targets:
        typer.echo("nothing selected")
    typer.echo(
        f"{'deleted' if yes else 'would delete'} {total_files} segment file(s), {_mib(total_bytes)} in total"
        + ("" if yes else "  - dry run: add --yes to delete")
    )
    if failed:
        raise typer.Exit(1)


@app.command("derive-key")
def derive_key(
    fingerprint_only: bool = typer.Option(
        False,
        "--fingerprint",
        help="Print the fingerprint of the configured deception.gate_derive_key instead of a new key",
    ),
) -> None:
    """Make (or check) the key behind ``deception.gate_derive_key`` (audit #233).

    Without options: prints a new random key (64 hex characters) to put into the server's AND every Gate's
    ``TOKIWA_DECEPTION__GATE_DERIVE_KEY`` (or a secret file named by ``TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE``) - never
    through the policy API, never into a repository. With ``--fingerprint``: prints the short check value of the key
    configured in *this* process (the policy carries the server's; the Gate refuses to serve decoys when they differ),
    so compare the output on the server and on each Gate. The key itself is never printed in that mode.
    """
    import secrets

    from tokiwa.deception.gate_derive import GateDeriveError, load_gate_keys

    if not fingerprint_only:
        typer.echo(secrets.token_hex(32))
        return
    try:
        keys = load_gate_keys(get_settings().deception)
    except GateDeriveError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from exc
    if keys is None:
        typer.echo("deception.gate_derive_key is not set in this process", err=True)
        raise typer.Exit(1)
    typer.echo(keys.fingerprint)


@app.command("run")
def run(
    upstream: str | None = typer.Option(None, help="Upstream base URL, e.g. http://127.0.0.1:3000"),
    listen: str | None = typer.Option(None, help="Listen address host:port (default 0.0.0.0:8080)"),
    server: str | None = typer.Option(None, help="TOKIWA server URL, e.g. http://127.0.0.1:8788"),
    token: str | None = typer.Option(None, help="API token (scopes ingest+gate). Prefer --token-file / env"),
    token_file: Path | None = typer.Option(
        None, help="File containing the API token; re-read when it changes (rotation without restart)"
    ),
    verify_tls: bool | None = typer.Option(
        None,
        "--verify-tls/--no-verify-tls",
        help="Check the TOKIWA server's TLS certificate (default on; --no-verify-tls is for the lab only)",
    ),
    server_ca_file: Path | None = typer.Option(
        None, help="PEM CA bundle that signs the server's certificate (trusted instead of the public CA list)"
    ),
    server_client_cert: Path | None = typer.Option(
        None, help="Client certificate (PEM) when the server / its proxy requires mutual TLS"
    ),
    server_client_key: Path | None = typer.Option(
        None, help="Private key for --server-client-cert (omit when the key is in the same PEM file)"
    ),
    allow_insecure_server: bool | None = typer.Option(
        None,
        "--allow-insecure-server/--no-allow-insecure-server",
        help="The path to the server is private (compose network, VPN): do not warn about plain http:// / --no-verify-tls",
    ),
    policy_public_key: str | None = typer.Option(
        None,
        help="Server's policy signing key (ed25519:<base64>, from `tokiwa gate policy-key`); with it the Gate "
        "refuses a policy that is not signed by it. Add mldsa65:<fingerprint> to also require the post-quantum "
        "ML-DSA-65 signature (both must verify). Several keys: comma-separated",
    ),
    policy_public_key_file: Path | None = typer.Option(
        None, help="File with the server's policy public key(s), one per line (see --policy-public-key)"
    ),
    sensor_id: str | None = typer.Option(None, help="Sensor id recorded on events (default gate-1)"),
    capture_body_bytes: int | None = typer.Option(None, help="Request body prefix to capture (bytes)"),
    trust_forwarded_for: bool | None = typer.Option(
        None,
        "--trust-forwarded-for/--no-trust-forwarded-for",
        help="Use the right-most X-Forwarded-For entry as client IP (only behind a trusted proxy)",
    ),
    policy_refresh: float | None = typer.Option(None, help="Policy refresh interval (seconds)"),
    batch_size: int | None = typer.Option(None, help="Events per ingest batch"),
    flush_interval: float | None = typer.Option(None, help="Max seconds between ingest flushes"),
    inflight_report_seconds: float | None = typer.Option(
        None,
        help="Announce a request still running after N seconds as a gate.health event (default 15, 0 = off)",
    ),
    upstream_timeout: float = typer.Option(30.0, help="Upstream read/write timeout (seconds)"),
    max_queue: int = typer.Option(
        10_000,
        help="Max events buffered in memory; past half of it the oldest go to the disk spool, past it they are dropped",
    ),
    spool_max_mb: int | None = typer.Option(
        None,
        help="Disk spool size cap in MiB for events waiting for the server (default 256, 0 = memory only)",
    ),
    spool_dir: Path | None = typer.Option(
        None, help="Spool directory (default <server.data_dir>/gate-spool-<sensor-id>)"
    ),
    preserve_host: bool = typer.Option(
        True,
        "--preserve-host/--rewrite-host",
        help="Forward the client Host header (default) or the upstream's",
    ),
    access_log: bool = typer.Option(False, help="Enable uvicorn access log (the gate captures anyway)"),
    limit_concurrency: int | None = typer.Option(
        None, help="Max concurrent connections+tasks before uvicorn answers 503 (default: unlimited)"
    ),
    log_level: str | None = typer.Option(None, help="Log level (default from TOKIWA_LOG_LEVEL)"),
) -> None:
    """Run TOKIWA Gate in front of an upstream web app."""
    import uvicorn

    from tokiwa.gate.app import GateOptions, create_gate_app
    from tokiwa.gate.httpserver import limited_protocol

    s = get_settings()
    level = (log_level or s.log_level).upper()
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    keep_addresses_out_of_the_log()
    if token:
        # The gate is a long-running listener: its command line is visible to every local user (ps, /proc) and
        # to Docker admins, and TOKIWA's own host sensor reports listening processes' command lines (#143).
        typer.echo(
            "warning: --token puts the API token on the command line (visible in ps / docker inspect); "
            "use --token-file or TOKIWA_GATE__INGEST_TOKEN instead",
            err=True,
        )
    gate_settings = resolve_settings(
        s.gate,
        upstream=upstream,
        listen=listen,
        server=server,
        token=token,
        token_file=token_file,
        verify_tls=verify_tls,
        server_ca_file=server_ca_file,
        server_client_cert=server_client_cert,
        server_client_key=server_client_key,
        allow_insecure_server=allow_insecure_server,
        policy_public_key=policy_public_key,
        policy_public_key_file=policy_public_key_file,
        sensor_id=sensor_id,
        capture_body_bytes=capture_body_bytes,
        trust_forwarded_for=trust_forwarded_for,
        policy_refresh=policy_refresh,
        batch_size=batch_size,
        flush_interval=flush_interval,
        inflight_report_seconds=inflight_report_seconds,
        spool_max_mb=spool_max_mb,
        spool_dir=spool_dir,
    )
    options = GateOptions(upstream_timeout=upstream_timeout, max_queue=max_queue, preserve_host=preserve_host)
    try:
        asgi_app = create_gate_app(gate_settings, options=options, redaction=s.llm.redaction)
    except ConfigError as exc:
        # A refused configuration (unusable TLS files, TOKIWA_STRICT_CONFIG=1 findings): the reason, not a traceback.
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(
        f"TOKIWA Gate {gate_settings.sensor_id}: http://{gate_settings.listen_host}:{gate_settings.listen_port}"
        f" -> {gate_settings.upstream} (server {gate_settings.server_url})"
    )
    uvicorn.run(
        asgi_app,
        host=gate_settings.listen_host,
        port=gate_settings.listen_port,
        log_level=level.lower(),
        access_log=access_log,
        # The gate decides itself whether to trust X-Forwarded-For (trust_forwarded_for).
        proxy_headers=False,
        # Upstream's Server/Date headers are forwarded; uvicorn's would duplicate them.
        server_header=False,
        date_header=False,
        lifespan="on",
        limit_concurrency=limit_concurrency,
        http=limited_protocol(gate_settings.max_request_header_bytes, gate_settings.max_request_headers),
    )

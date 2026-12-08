"""Structural checks for lab/compose.yaml (the sandbox has no Docker daemon to run it)."""

from __future__ import annotations

from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parents[3] / "lab"


def test_compose_structure() -> None:
    doc = yaml.safe_load((LAB / "compose.yaml").read_text(encoding="utf-8"))
    services = doc["services"]
    assert {"tokiwa-init", "tokiwa", "gate", "victim", "agent", "sim"} <= set(services)
    declared_volumes = set(doc.get("volumes") or {})
    for name, svc in services.items():
        for dep in svc.get("depends_on") or {}:
            assert dep in services, f"{name} depends on unknown service {dep}"
        for vol in svc.get("volumes") or []:
            src = (
                vol["source"] if isinstance(vol, dict) else vol.split(":", 1)[0]
            )  # long syntax (subpath mounts)
            if src.startswith("."):
                # lab/nginx/tokiwa-json.conf is owned by the sensors module; it may land via another branch
                if "nginx/" not in src:
                    assert (LAB / src).exists(), f"{name}: missing {src}"
            else:
                assert src in declared_volumes, f"{name}: undeclared volume {src}"
    assert services["tokiwa"]["build"]["dockerfile"] == "deploy/Dockerfile"
    assert services["gate"]["environment"]["TOKIWA_GATE__UPSTREAM"] == "http://victim:3000"
    # the simulator only ever targets the lab gate
    assert "http://gate:8080" in services["sim"]["command"]
    # no secrets in the compose file: tokens come from the shared volume at runtime
    text = (LAB / "compose.yaml").read_text(encoding="utf-8")
    assert "tkw_" not in text


# --- Network separation (audit #106): the victim must not reach the TOKIWA API/UI ---------------------------------


def _nets(svc: dict[str, object]) -> set[str]:
    """Network names of a service, for both the list and the mapping form of ``networks:``."""
    raw = svc.get("networks")
    if isinstance(raw, dict):
        return set(raw)
    return set(raw or [])  # type: ignore[arg-type]


def _compose() -> dict[str, dict[str, object]]:
    doc = yaml.safe_load((LAB / "compose.yaml").read_text(encoding="utf-8"))
    return doc


def test_victim_and_tokiwa_share_no_network() -> None:
    doc = _compose()
    services = doc["services"]
    # every service names its networks itself: none falls back to a default / the anchor
    for name, svc in services.items():
        assert _nets(svc), f"{name}: no explicit network"
    assert not _nets(services["victim"]) & _nets(services["tokiwa"])
    declared = set(doc["networks"])
    for name, svc in services.items():
        assert _nets(svc) <= declared, f"{name}: undeclared network"


def test_only_the_gate_is_on_both_networks() -> None:
    services = _compose()["services"]
    victim_side, control_side = _nets(services["victim"]), _nets(services["tokiwa"])
    both = [
        n
        for n, svc in services.items()
        if _nets(svc) & victim_side and _nets(svc) & control_side
    ]
    assert both == ["gate"]


def test_services_can_reach_the_peers_they_name() -> None:
    """Every service that mentions ``tokiwa:8788`` / ``victim:3000`` / ``gate:8080`` shares a network with it."""
    services = _compose()["services"]
    for target, port in (("tokiwa", "8788"), ("victim", "3000"), ("gate", "8080")):
        needle = f"{target}:{port}"
        for name, svc in services.items():
            if name == target:
                continue
            blob = str(svc.get("command")) + str(svc.get("environment"))
            if needle in blob:
                assert _nets(svc) & _nets(services[target]), f"{name} cannot reach {needle}"
    # nginx's site config proxies to the victim
    assert "victim:3000" in (LAB / "proxy" / "nginx-site.conf").read_text(encoding="utf-8")
    assert _nets(services["nginx"]) & _nets(services["victim"])
    # the attacker side reaches the gate, not the server
    assert _nets(services["sim"]) & _nets(services["gate"])
    assert not _nets(services["sim"]) & _nets(services["tokiwa"])
    # the host-agent reads the nginx logs through a volume, so it stays off the victim's network
    assert not _nets(services["agent"]) & _nets(services["victim"])


def test_published_ports_stay_on_loopback_and_unchanged() -> None:
    services = _compose()["services"]
    assert services["tokiwa"]["ports"] == ["127.0.0.1:8788:8788"]
    assert services["gate"]["ports"] == ["127.0.0.1:8080:8080"]


def test_gate_trusts_the_simulator_network() -> None:
    import ipaddress
    import json

    doc = _compose()
    services = doc["services"]
    trusted = [
        ipaddress.ip_network(c)
        for c in json.loads(services["gate"]["environment"]["TOKIWA_GATE__TRUSTED_PROXIES"])
    ]
    for net_name in _nets(services["sim"]):
        subnet = ipaddress.ip_network(doc["networks"][net_name]["ipam"]["config"][0]["subnet"])
        assert any(subnet.subnet_of(t) for t in trusted), f"{net_name} is not in gate trusted_proxies"
    # the gate's fixed addresses sit inside their networks
    for net_name, cfg in services["gate"]["networks"].items():
        subnet = ipaddress.ip_network(doc["networks"][net_name]["ipam"]["config"][0]["subnet"])
        assert ipaddress.ip_address(cfg["ipv4_address"]) in subnet

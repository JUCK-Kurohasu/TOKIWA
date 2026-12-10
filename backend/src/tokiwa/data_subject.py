"""Subject identifiers for ``tokiwa data`` (#236): canonical spellings and the keyed hash used in the audit log.

Why a keyed hash: ``tokiwa data purge`` exists to erase a subject (an IP address, a session). Writing that subject in
plaintext into the audit log -- which is deliberately never rewritten -- would keep exactly what was erased. So the
audit entry stores ``HMAC-SHA256(key, "<kind>:<canonical value>")`` instead (first 32 hex digits = 128 bits). The
operator can still answer "was X purged or exported, and when?" with ``tokiwa data audit-lookup``: the command hashes X
and compares.

Why a key and not a plain SHA-256: IPv4 has 2^32 values, so an unkeyed hash can be reversed by trying every address.
With the key (a file in ``server.data_dir``) only someone holding the key can test a guess. The key is **not**
``secret.key`` (that one rotates with the JWT key; same reasoning as ``llm.key`` and ``deception.key``): rotating the
login key must not orphan the audit trail, and a leaked key must not give forged logins. Without the key the entries
can no longer be matched -- keep it in the backup (``tokiwa backup`` includes ``audit-subject.key``).

Limits (documented, not hidden): the hash of a CIDR is the hash of the exact network string, so ``--ip X`` does not
find a purge that was run with a ``--cidr`` containing X (look up the CIDR itself); audit entries written before this
module existed keep their plaintext (the audit log is an integrity record and is not rewritten; age them out with
``retention.audit_days``); anyone who can read the key can confirm a guess for a *known* address, so the hash protects
against casual reading of the audit log, not against an attacker who holds both the DB and the key file.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import logging
import secrets
from pathlib import Path
from typing import Literal

from tokiwa.auth.files import create_private_file, read_private_file
from tokiwa.config import get_settings

log = logging.getLogger(__name__)

KEY_FILE_NAME = "audit-subject.key"
KEY_BYTES = 32
HASH_HEX_LENGTH = (
    32  # truncated from the 64 hex digits of HMAC-SHA256 (128 bits: collisions are not a concern here)
)
HASH_LABEL = "hmac-sha256/128"  # recorded in the audit details so a later change of scheme is visible

SubjectKind = Literal["ip", "cidr", "session"]
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class SubjectKeyError(RuntimeError):
    """The audit subject key file is unusable (message is safe to show: it never contains key material)."""


# -- canonical spellings -------------------------------------------------------------------------------------


def unmap_ip(ip: IPAddr) -> IPAddr:
    """IPv4-mapped IPv6 (``::ffff:1.2.3.4``) -> the IPv4 address; other IPv6 lose any zone id."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ipaddress.IPv6Address(int(ip))  # drops the scope id (``fe80::1%eth0``)
    return ip


def parse_ip(value: str) -> IPAddr:
    """Parse an address as typed (ValueError if it is not one) and unwrap IPv4-mapped IPv6."""
    return unmap_ip(ipaddress.ip_address(value.strip()))


def parse_cidr(value: str) -> IPNet:
    """Parse a network (host bits allowed: ``10.0.0.7/24`` -> ``10.0.0.0/24``); IPv4-mapped IPv6 networks become IPv4."""
    net = ipaddress.ip_network(value.strip(), strict=False)
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.IPv4Network((mapped, net.prefixlen - 96), strict=False)
    return net


def canonical_ip(value: str) -> str:
    return str(parse_ip(value))


def canonical_cidr(value: str) -> str:
    return str(parse_cidr(value))


def canonical_subject(kind: SubjectKind, value: str) -> str:
    """The one spelling of a subject used for hashing and matching (ValueError for an unparsable ip / cidr)."""
    if kind == "ip":
        return canonical_ip(value)
    if kind == "cidr":
        return canonical_cidr(value)
    return value.strip()


# -- key -----------------------------------------------------------------------------------------------------


def key_path() -> Path:
    return Path(get_settings().server.data_dir) / KEY_FILE_NAME


def _read_key(path: Path) -> bytes | None:
    text = read_private_file(path)
    if text is None:
        if path.exists():
            raise SubjectKeyError(
                f"{path} is empty; restore it from a backup (or delete it to start a new key)"
            )
        return None
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise SubjectKeyError(f"{path} is not a hex-encoded key; restore it from a backup") from None
    if len(key) != KEY_BYTES:
        raise SubjectKeyError(f"{path} does not hold {KEY_BYTES} bytes; restore it from a backup")
    with contextlib.suppress(OSError):
        if path.stat().st_mode & 0o077:
            log.warning("%s is readable by other users; restrict it with: chmod 600 %s", path, path)
    return key


def load_key(*, create: bool) -> bytes | None:
    """The HMAC key. ``create=True`` makes it (atomically, mode 0600) on first use; ``False`` returns None if absent.

    Never logged or printed. A concurrent process that creates the file first wins and we read its key.
    """
    path = key_path()
    key = _read_key(path)
    if key is None and create:
        create_private_file(path, secrets.token_hex(KEY_BYTES) + "\n")
        key = _read_key(path)
    return key


def subject_hmac(key: bytes, kind: SubjectKind, canonical: str) -> str:
    """``HMAC-SHA256(key, "<kind>:<canonical>")`` as 32 hex digits (the kind keeps a session id spelled like an IP
    from colliding with that IP)."""
    digest = hmac.new(key, f"{kind}:{canonical}".encode(), hashlib.sha256).hexdigest()
    return digest[:HASH_HEX_LENGTH]

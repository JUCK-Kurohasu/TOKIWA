"""Telling the clients behind one address apart by their credential (ADR-0009 S3, #49 / #192).

A session is one address and one client fingerprint. People running the same script behind one NAT address share it, and
what they do at once looks like the bursts and pauses of an LLM agent: all of the simulated API users behind one address
came out as AI. With ``gate.credential_ref_key`` set, an event says which credential its request used (a keyed reference,
:mod:`tokiwa.credential_ref`), and the *shared* session of the address and client treats several credentials as follows:

1. **Judged apart.** As long as nothing speaks against it (:func:`is_hostile`), each credential is judged on its own
   requests, and the session gets the highest of these scores. Requests without an accepted credential are judged together.
   A credential with fewer requests than a verdict needs is left out: alone it says nothing, and several of them together
   are the mixture of people this is about.
2. **A session of its own** for a credential that had :data:`MIN_ACCEPTED` requests accepted by the site and did nothing
   suspicious (:func:`is_suspicious`). It ends with the first suspicious request, and the credential gets no other.
3. **Judged as a whole.** The shared session goes on seeing every request of the address and client, also those that count
   for a session of their own. As soon as one of them is hostile, it is judged on all of them, as without references. The
   same goes for a client that says it is an AI agent: there is nobody to protect from being taken for one.

Why not simply one session per credential? Because a client chooses what it sends. With a new made-up token on every
request an agent would have as many sessions as requests, none of them long enough for a verdict; that is the hole
ADR-0008 A closed for the User-Agent. Rule 3 closes it here: once an attacker attacks, the verdict on the shared session is
the one it would get without references, however it spreads its requests over credentials. The other two rules only decide
who else is drawn into it.

What is given up: an undeclared client that only looks around, without anything the detectors know as an attack, a
discovery document of the AI ecosystem or a decoy, and spreads its requests over several credentials the site accepts (or
ignores) is judged in pieces. A client that changes its address has that today.

Two credentials are not always two people: many sites issue a new session cookie at login, and short-lived tokens are
renewed. Such a user has several sessions one after the other, which costs nothing but a longer list.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace

from tokiwa.aidetect.features import RequestObs, SessionExtras, is_client_discovery
from tokiwa.aidetect.recon import AI_ECOSYSTEM_KINDS
from tokiwa.aidetect.scoring import MIN_REQUESTS_FOR_VERDICT

# Accepted requests (2xx / 304) before a credential gets a session of its own: as many as a verdict needs. The first ones
# stay in the shared session, which may be an attacker's.
MIN_ACCEPTED = MIN_REQUESTS_FOR_VERDICT
# Credentials remembered per shared session: as many as its window has requests, so one that did something suspicious is
# not forgotten before the request itself is. Sessions of single credentials per address and client: a client with many
# accepted credentials must not fill the session table.
MAX_CREDENTIALS = 256
MAX_OWN_SESSIONS = 64
# Credentials judged apart in one go, those with the most requests first (each costs about as much as a small session).
MAX_JUDGED = 16
# Counters inherited from the previous session of the key (CarrySummary) that are hostile by themselves.
_HOSTILE_CARRY = ("attack_requests", "nl_attack_payloads", "ai_ecosystem_probes")


@dataclass(slots=True)
class CredentialUse:
    """What one credential did in a shared session."""

    accepted: int = 0
    suspicious: bool = False

    def note(self, o: RequestObs) -> None:
        if o.status is not None and (200 <= o.status < 300 or o.status == 304):
            self.accepted += 1

    @property
    def established(self) -> bool:
        return self.accepted >= MIN_ACCEPTED


def is_suspicious(o: RequestObs) -> bool:
    """A request after which its credential has no session of its own any more."""
    return bool(o.attack) or is_client_discovery(o)


def is_hostile(
    obs: Iterable[RequestObs], extras: SessionExtras, carried: Mapping[str, int] | None = None
) -> bool:
    """Evidence that there is an attacker in the shared session, whoever else is in it.

    A discovery document that ordinary tools fetch as well (OpenAPI, robots.txt) is not: contract tests start with one.
    Neither are refused credentials: several people coming back with expired tokens look the same.
    """
    if extras.canary_hits or extras.decoy_hits:
        return True
    if carried and any(carried.get(k) for k in _HOSTILE_CARRY):
        return True
    return any(o.attack or o.discovery in AI_ECOSYSTEM_KINDS for o in obs)


def alone(o: RequestObs) -> RequestObs:
    """A copy of ``o`` without its relation to a request of another credential (a "variant" of somebody else's payload)."""
    if not o.other_credential:
        return replace(o)
    return replace(
        o,
        other_credential=False,
        prev_gap_s=None,
        prev_status=None,
        is_variant=False,
        variant_similarity=None,
    )


def by_credential(
    obs: Sequence[RequestObs], uses: Mapping[str, CredentialUse], own: Collection[str]
) -> list[list[RequestObs]] | None:
    """The requests a shared session has to judge apart, or None when it holds one client and is judged as a whole.

    ``own``: credentials with a session of their own; they are judged there. Never empty: with too few requests everywhere
    it holds the largest group, which then gets no verdict.
    """
    accepted = {ref for ref, use in uses.items() if use.accepted}
    groups: dict[str | None, list[RequestObs]] = {}
    clients: set[str] = set()
    for o in obs:
        ref = o.credential if o.credential in accepted or o.credential in own else None
        if ref is not None:
            clients.add(ref)
        if ref is None or ref not in own:
            groups.setdefault(ref, []).append(o)
    if len(clients) < 2:
        return None
    largest = sorted(groups.values(), key=len, reverse=True)[:MAX_JUDGED]
    judged = [g for g in largest if len(g) >= MIN_REQUESTS_FOR_VERDICT] or largest[:1]
    return [[alone(o) for o in g] for g in judged] or [[]]

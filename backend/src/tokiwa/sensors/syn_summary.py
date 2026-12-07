"""The host sensor's half-open (SYN_RECV) summary event: label names shared by the sensor and the server (#216).

A SYN flood fills the kernel's half-open queue with thousands of entries, most of them with spoofed sources. One
``CONNECTION`` event per entry used to fill the per-cycle limit (``agent.max_connections_per_cycle``) and bury the
established connections; now a cycle sends **one summary event per local port** that had new half-open entries.

The summary is an ordinary ``CONNECTION`` event (no schema change) recognised by ``labels["connection_summary"]``:

* ``destination`` = the local address and port; ``network.state`` = ``SYN_RECV``, ``network.direction`` = ``inbound``;
* ``source`` is **empty** on purpose: the sources of half-open connections are unauthenticated (spoofable), and an
  event ``source`` feeds correlation, ``net.prefix_rotation`` and response proposals;
* ``syn_recv_new``: half-open connections new in this cycle (the number the summary is about);
  ``syn_recv_total``: all half-open entries on that port at the time; ``syn_recv_sources``: distinct sources among the
  new ones; ``syn_recv_sample``: up to ``SAMPLE_SOURCES`` of them, most half-open entries first (comma separated).

Only the sample carries addresses, so a consumer that wants per-source evidence (``net.port_scan``) sees at most the
sample of each port. :func:`summary_sources` parses it defensively (the labels come from a sensor, i.e. from a host
that may itself be compromised).
"""

from __future__ import annotations

import ipaddress

from tokiwa.schemas.events import Event, EventKind

SUMMARY_LABEL = "connection_summary"
SUMMARY_KIND = "syn_recv"
LABEL_NEW = "syn_recv_new"
LABEL_TOTAL = "syn_recv_total"
LABEL_SOURCES = "syn_recv_sources"
LABEL_SAMPLE = "syn_recv_sample"
SAMPLE_SOURCES = 8  # examples per summary; a flood's thousands of sources are counted, not listed
_PARSE_MAX = 32  # never trust a label to be as short as the sensor writes it


def is_syn_summary(event: Event) -> bool:
    return event.kind == EventKind.CONNECTION and event.labels.get(SUMMARY_LABEL) == SUMMARY_KIND


def summary_sources(event: Event) -> list[str]:
    """Valid, distinct IP addresses of a summary's sample (at most ``_PARSE_MAX``); [] for any other event."""
    if not is_syn_summary(event):
        return []
    out: list[str] = []
    for part in event.labels.get(LABEL_SAMPLE, "").split(","):
        try:
            ip = str(ipaddress.ip_address(part.strip()))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
        if len(out) >= _PARSE_MAX:
            break
    return out

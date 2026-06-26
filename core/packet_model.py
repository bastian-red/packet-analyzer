"""Normalized packet representation shared across capture, parsing, stats and UI.

A ``PacketRecord`` is the single data shape that flows through the whole
pipeline. Parsers build it from raw scapy packets; the stats and anomaly
layers read its fields; the CLI and web UI render it. Keeping one flat,
JSON-serializable shape avoids leaking scapy objects into the rest of the app.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class PacketRecord:
    """A single dissected packet, normalized to plain Python types."""

    no: int
    ts: float
    length: int
    proto: str
    src: str = ""
    dst: str = ""
    layers: list[str] = field(default_factory=list)
    sport: Optional[int] = None
    dport: Optional[int] = None
    info: str = ""

    # Optional protocol-specific fields used by stats / anomaly detectors.
    # They stay None/empty when the protocol is absent so consumers can rely
    # on a stable schema instead of probing for keys.
    src_mac: str = ""
    dst_mac: str = ""
    tcp_flags: str = ""
    arp_op: str = ""
    arp_psrc: str = ""
    arp_hwsrc: str = ""
    dns_qr: Optional[int] = None
    dns_qname: str = ""
    http_method: str = ""
    http_host: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict (for Socket.IO emit / JSON export)."""
        return asdict(self)

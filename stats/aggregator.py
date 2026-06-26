"""Traffic statistics aggregation.

Maintains running counters over the dissected packet stream and produces
JSON-serializable snapshots for the CLI summary and the web dashboard charts.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, Optional

from core.packet_model import PacketRecord


class Aggregator:
    """Accumulates per-protocol and per-host traffic statistics."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.total_bytes = 0
        self.protocols: Counter[str] = Counter()
        self.host_packets: Counter[str] = Counter()
        self.host_bytes: Counter[str] = Counter()
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None

    def update(self, rec: PacketRecord) -> None:
        self.total_packets += 1
        self.total_bytes += rec.length
        self.protocols[rec.proto] += 1
        if rec.src:
            self.host_packets[rec.src] += 1
            self.host_bytes[rec.src] += rec.length
        if self.first_ts is None:
            self.first_ts = rec.ts
        self.last_ts = rec.ts

    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)

    def top_talkers(self, n: int = 10) -> list[dict[str, Any]]:
        return [
            {"host": host, "packets": pkts, "bytes": self.host_bytes[host]}
            for host, pkts in self.host_packets.most_common(n)
        ]

    def snapshot(self, top_n: int = 10) -> dict[str, Any]:
        dur = self.duration()
        pps = self.total_packets / dur if dur > 0 else 0.0
        bps = self.total_bytes / dur if dur > 0 else 0.0
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration": round(dur, 3),
            "pps": round(pps, 2),
            "bps": round(bps, 2),
            "protocols": dict(self.protocols.most_common()),
            "top_talkers": self.top_talkers(top_n),
            "generated_at": time.time(),
        }

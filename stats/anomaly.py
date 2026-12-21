"""Heuristic anomaly detection over the dissected packet stream.

Each detector uses simple sliding-window threshold counters. The goal is to be
explainable and demonstrable for learning, not to be a production IDS. All
thresholds live in :class:`AnomalyConfig` so they can be tuned per environment.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from typing import Any, Optional

from core.packet_model import PacketRecord


@dataclass
class AnomalyConfig:
    """Tunable thresholds for the heuristic detectors."""

    window_seconds: float = 5.0
    # Distinct destination ports a single source may touch before it looks
    # like a port scan.
    port_scan_threshold: int = 15
    # SYN packets to a single destination within the window before it looks
    # like a SYN flood.
    syn_flood_threshold: int = 100
    # DNS queries from a single source within the window before it looks like
    # a DNS flood.
    dns_flood_threshold: int = 50
    # Minimum seconds between repeated alerts for the same key (anti-spam).
    alert_cooldown: float = 10.0


@dataclass
class Alert:
    """A single anomaly finding."""

    type: str
    severity: str
    src: str
    detail: str
    ts: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _prune(window: deque, now: float, span: float) -> None:
    """Drop entries older than ``span`` seconds from the left of ``window``."""
    while window and now - window[0][0] > span:
        window.popleft()


class AnomalyDetector:
    """Runs all heuristic detectors and emits :class:`Alert` objects."""

    def __init__(self, config: Optional[AnomalyConfig] = None) -> None:
        self.cfg = config or AnomalyConfig()
        # src -> deque[(ts, (dst, dport))] for port-scan tracking.
        self._scan: dict[str, deque] = defaultdict(deque)
        # dst -> deque[ts] of SYN packets for SYN-flood tracking.
        self._syn: dict[str, deque] = defaultdict(deque)
        # src -> deque[ts] of DNS queries for DNS-flood tracking.
        self._dns: dict[str, deque] = defaultdict(deque)
        # ip -> mac learned from ARP replies, for spoof detection.
        self._arp_table: dict[str, str] = {}
        # key -> last alert ts, for cooldown.
        self._last_alert: dict[str, float] = {}

    def _cooldown_ok(self, key: str, now: float) -> bool:
        last = self._last_alert.get(key)
        if last is not None and now - last < self.cfg.alert_cooldown:
            return False
        self._last_alert[key] = now
        return True

    def inspect(self, rec: PacketRecord) -> list[Alert]:
        """Return any alerts triggered by this packet."""
        alerts: list[Alert] = []
        now = rec.ts

        # ARP spoofing: an IP suddenly claimed by a different MAC.
        if rec.proto == "ARP" and rec.arp_op == "is-at" and rec.arp_psrc:
            known = self._arp_table.get(rec.arp_psrc)
            if known and known != rec.arp_hwsrc:
                key = f"arp:{rec.arp_psrc}"
                if self._cooldown_ok(key, now):
                    alerts.append(
                        Alert(
                            type="arp_spoofing",
                            severity="high",
                            src=rec.arp_psrc,
                            detail=f"{rec.arp_psrc} moved from {known} to {rec.arp_hwsrc}",
                            ts=now,
                        )
                    )
            self._arp_table[rec.arp_psrc] = rec.arp_hwsrc
            return alerts

        # Port scan and SYN flood key off TCP SYN packets (SYN set, ACK clear).
        if rec.proto in ("TCP", "HTTP") and rec.tcp_flags == "S" and rec.src:
            scan = self._scan[rec.src]
            scan.append((now, (rec.dst, rec.dport)))
            _prune(scan, now, self.cfg.window_seconds)
            distinct_ports = {p for _, (_, p) in scan}
            if len(distinct_ports) > self.cfg.port_scan_threshold:
                key = f"scan:{rec.src}"
                if self._cooldown_ok(key, now):
                    alerts.append(
                        Alert(
                            type="port_scan",
                            severity="medium",
                            src=rec.src,
                            detail=f"{rec.src} probed {len(distinct_ports)} ports "
                            f"in {self.cfg.window_seconds:.0f}s",
                            ts=now,
                        )
                    )

            if rec.dst:
                syn = self._syn[rec.dst]
                syn.append((now,))
                _prune(syn, now, self.cfg.window_seconds)
                if len(syn) > self.cfg.syn_flood_threshold:
                    key = f"syn:{rec.dst}"
                    if self._cooldown_ok(key, now):
                        alerts.append(
                            Alert(
                                type="syn_flood",
                                severity="high",
                                src=rec.src,
                                detail=f"{len(syn)} SYNs to {rec.dst} "
                                f"in {self.cfg.window_seconds:.0f}s",
                                ts=now,
                            )
                        )

        # DNS flood: many queries from one source in the window.
        if rec.proto == "DNS" and rec.dns_qr == 0 and rec.src:
            dns = self._dns[rec.src]
            dns.append((now,))
            _prune(dns, now, self.cfg.window_seconds)
            if len(dns) > self.cfg.dns_flood_threshold:
                key = f"dns:{rec.src}"
                if self._cooldown_ok(key, now):
                    alerts.append(
                        Alert(
                            type="dns_flood",
                            severity="medium",
                            src=rec.src,
                            detail=f"{len(dns)} DNS queries from {rec.src} "
                            f"in {self.cfg.window_seconds:.0f}s",
                            ts=now,
                        )
                    )

        return alerts

"""Pipeline orchestrator: dissect -> aggregate -> detect -> notify.

The engine is transport-agnostic: it does not know whether packets come from a
live interface or a ``.pcap`` file. Callers feed it raw scapy packets via
:meth:`process` and register callbacks to receive normalized records and alerts.
This is what lets the CLI and the web UI share one analysis path.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from core.packet_model import PacketRecord
from parsers.dissect import dissect
from stats.aggregator import Aggregator
from stats.anomaly import Alert, AnomalyConfig, AnomalyDetector

PacketCallback = Callable[[PacketRecord], None]
AlertCallback = Callable[[Alert], None]


class Engine:
    """Drives a raw packet through the full analysis pipeline."""

    def __init__(
        self,
        on_packet: Optional[PacketCallback] = None,
        on_alert: Optional[AlertCallback] = None,
        anomaly_config: Optional[AnomalyConfig] = None,
    ) -> None:
        self.aggregator = Aggregator()
        self.detector = AnomalyDetector(anomaly_config)
        self.on_packet = on_packet
        self.on_alert = on_alert
        self._count = 0

    def process(self, pkt) -> tuple[PacketRecord, list[Alert]]:
        """Dissect, aggregate, detect, and fire callbacks for one packet."""
        self._count += 1
        rec = dissect(pkt, self._count)
        self.aggregator.update(rec)
        alerts = self.detector.inspect(rec)
        if self.on_packet is not None:
            self.on_packet(rec)
        if self.on_alert is not None:
            for alert in alerts:
                self.on_alert(alert)
        return rec, alerts

    def stats(self, top_n: int = 10) -> dict[str, Any]:
        return self.aggregator.snapshot(top_n)

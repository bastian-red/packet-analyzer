"""Read packets from a ``.pcap`` file.

Uses scapy's streaming ``PcapReader`` so large captures are processed one
packet at a time instead of loaded wholesale into memory. ``replay_pcap`` can
optionally reproduce the original inter-packet timing for a realistic live-like
playback in the web dashboard.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from scapy.utils import PcapReader

# The handler's return value is ignored (Engine.process returns its result).
PacketHandler = Callable[[Any], object]


def read_pcap(path: str, prn: PacketHandler, count: Optional[int] = None) -> int:
    """Stream packets from ``path`` to ``prn``. Returns the number processed."""
    processed = 0
    with PcapReader(path) as reader:
        for pkt in reader:
            prn(pkt)
            processed += 1
            if count is not None and processed >= count:
                break
    return processed


def replay_pcap(
    path: str,
    prn: PacketHandler,
    speed: float = 1.0,
    paced: bool = False,
    max_gap: float = 1.0,
    stop_flag: Optional[Callable[[], bool]] = None,
) -> int:
    """Replay a pcap, optionally honoring original inter-packet gaps.

    ``speed`` divides the original gaps (2.0 = twice as fast). ``max_gap`` caps
    any single sleep so a long idle period in the capture does not stall the
    replay. ``stop_flag`` is polled to allow cooperative cancellation.
    """
    processed = 0
    prev_ts: Optional[float] = None
    with PcapReader(path) as reader:
        for pkt in reader:
            if stop_flag is not None and stop_flag():
                break
            if paced and prev_ts is not None:
                try:
                    gap = (float(pkt.time) - prev_ts) / max(speed, 1e-6)
                except Exception:
                    gap = 0.0
                if gap > 0:
                    time.sleep(min(gap, max_gap))
            try:
                prev_ts = float(pkt.time)
            except Exception:
                prev_ts = None
            prn(pkt)
            processed += 1
    return processed

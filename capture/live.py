"""Live capture wrapper around scapy's non-blocking AsyncSniffer.

AsyncSniffer runs the capture in its own thread, so the caller (CLI loop or
Flask request handler) stays responsive and can stop the capture cleanly.
Live capture requires raw-socket privileges (run as root or grant the Python
binary CAP_NET_RAW); see the README.
"""

from __future__ import annotations

from typing import Callable, Optional

from scapy.arch import get_if_list
from scapy.sendrecv import AsyncSniffer


def list_interfaces() -> list[str]:
    """Return the network interface names visible to scapy."""
    try:
        return list(get_if_list())
    except Exception:
        return []


class LiveCapture:
    """Start/stop a background live capture, calling ``prn`` per packet."""

    def __init__(
        self,
        prn: Callable[[object], None],
        iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
    ) -> None:
        self.prn = prn
        self.iface = iface
        self.bpf_filter = bpf_filter
        self._sniffer: Optional[AsyncSniffer] = None

    @property
    def running(self) -> bool:
        return self._sniffer is not None and self._sniffer.running

    def start(self) -> None:
        if self.running:
            return
        # store=False keeps memory flat during long captures; we process each
        # packet immediately via prn instead of retaining them.
        self._sniffer = AsyncSniffer(
            prn=self.prn,
            iface=self.iface,
            filter=self.bpf_filter,
            store=False,
        )
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer is not None and self._sniffer.running:
            try:
                self._sniffer.stop()
            finally:
                self._sniffer = None

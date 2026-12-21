"""Protocol dissection: turn a raw scapy packet into a :class:`PacketRecord`.

The deepest recognized protocol wins for the ``proto`` label (HTTP over TCP
over IP shows as ``HTTP``), mirroring how Wireshark fills its protocol column.
All scapy access is defensive: a malformed or truncated packet yields a
best-effort record instead of raising, so a single bad frame never aborts a
live capture.
"""

from __future__ import annotations

import time

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from core.packet_model import PacketRecord

# HTTP request methods used to recognize plaintext HTTP in a TCP payload.
_HTTP_METHODS = (
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"HEAD",
    b"OPTIONS",
    b"PATCH",
    b"TRACE",
    b"CONNECT",
)

# Human-readable order for TCP flag letters.
_TCP_FLAG_ORDER = "FSRPAUEC"
_ARP_OPS = {1: "who-has", 2: "is-at"}


def _tcp_flags_str(flags) -> str:
    """Render scapy TCP flags as an ordered uppercase string like ``SA``."""
    try:
        present = set(str(flags))
    except Exception:
        return ""
    return "".join(f for f in _TCP_FLAG_ORDER if f in present)


def _http_from_payload(payload: bytes) -> tuple[str, str]:
    """Best-effort HTTP detection from a raw TCP payload.

    Returns ``(method, host)`` where ``method`` is the request verb or
    ``"RESPONSE"`` for a status line, and an empty string when not HTTP.
    """
    if not payload:
        return "", ""
    head = payload[:16]
    method = ""
    if head.startswith(b"HTTP/"):
        method = "RESPONSE"
    else:
        for m in _HTTP_METHODS:
            if head.startswith(m + b" "):
                method = m.decode()
                break
    if not method:
        return "", ""
    host = ""
    for line in payload.split(b"\r\n"):
        if line[:5].lower() == b"host:":
            host = line[5:].strip().decode(errors="replace")
            break
    return method, host


def dissect(pkt, no: int = 0) -> PacketRecord:
    """Normalize one scapy packet into a :class:`PacketRecord`."""
    try:
        length = len(pkt)
    except Exception:
        length = 0
    try:
        ts = float(pkt.time)
    except Exception:
        ts = time.time()

    try:
        layers = [layer.__name__ for layer in pkt.layers()]
    except Exception:
        layers = []

    rec = PacketRecord(no=no, ts=ts, length=length, proto="UNKNOWN", layers=layers)

    # Link layer (Ethernet) addresses, when present.
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        rec.src_mac = eth.src or ""
        rec.dst_mac = eth.dst or ""

    # ARP is its own L2/L3 case and short-circuits the rest.
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        rec.proto = "ARP"
        rec.src = arp.psrc or ""
        rec.dst = arp.pdst or ""
        rec.arp_op = _ARP_OPS.get(int(arp.op), str(arp.op))
        rec.arp_psrc = arp.psrc or ""
        rec.arp_hwsrc = arp.hwsrc or ""
        rec.info = (
            f"{rec.arp_op} {arp.pdst} tell {arp.psrc}"
            if int(arp.op) == 1
            else f"{arp.psrc} is-at {arp.hwsrc}"
        )
        return rec

    # Network layer addresses.
    if pkt.haslayer(IP):
        ip = pkt[IP]
        rec.src, rec.dst = ip.src, ip.dst
        rec.proto = "IPv4"
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        rec.src, rec.dst = ip6.src, ip6.dst
        rec.proto = "IPv6"

    if pkt.haslayer(ICMP):
        rec.proto = "ICMP"
        icmp = pkt[ICMP]
        rec.info = f"type={icmp.type} code={icmp.code}"
        return rec

    # Transport layer.
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        rec.sport, rec.dport = int(tcp.sport), int(tcp.dport)
        rec.tcp_flags = _tcp_flags_str(tcp.flags)
        rec.proto = "TCP"
        payload = bytes(tcp.payload) if isinstance(tcp.payload, Raw) else b""
        method, host = _http_from_payload(payload)
        if method:
            rec.proto = "HTTP"
            rec.http_method = method
            rec.http_host = host
            rec.info = f"{method} {host}".strip() if method != "RESPONSE" else "HTTP response"
        else:
            rec.info = f"{rec.sport} -> {rec.dport} [{rec.tcp_flags}]"
        return rec

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        rec.sport, rec.dport = int(udp.sport), int(udp.dport)
        rec.proto = "UDP"
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            rec.proto = "DNS"
            rec.dns_qr = int(dns.qr)
            qname = ""
            try:
                # scapy 2.7 made qd a PacketListField; index the first record.
                qd = dns.qd
                first = qd[0] if isinstance(qd, list) or hasattr(qd, "__getitem__") else qd
                if first is not None:
                    qname = first.qname.decode(errors="replace").rstrip(".")
            except Exception:
                qname = ""
            rec.dns_qname = qname
            kind = "response" if rec.dns_qr else "query"
            rec.info = f"DNS {kind} {qname}".strip()
        else:
            rec.info = f"{rec.sport} -> {rec.dport}"
        return rec

    # Fell through every known layer; keep whatever proto/addresses we set.
    if not rec.info:
        rec.info = rec.proto
    return rec

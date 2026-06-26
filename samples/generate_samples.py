#!/usr/bin/env python3
"""Generate small, deterministic .pcap fixtures for demos and tests.

Run from the project root:  python samples/generate_samples.py
Creates:
  samples/demo.pcap      mixed benign traffic (ARP, DNS, TCP, HTTP, ICMP, UDP)
  samples/portscan.pcap  a single host probing many ports (port-scan anomaly)
"""

from __future__ import annotations

import os

from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR
from scapy.packet import Raw
from scapy.utils import wrpcap

HERE = os.path.dirname(os.path.abspath(__file__))
MAC_A = "aa:bb:cc:00:00:01"
MAC_B = "aa:bb:cc:00:00:02"


def _stamp(packets, start=1_700_000_000.0, step=0.01):
    """Assign increasing timestamps so sliding-window detectors behave."""
    for i, pkt in enumerate(packets):
        pkt.time = start + i * step
    return packets


def build_demo():
    eth = Ether(src=MAC_A, dst=MAC_B)
    pkts = [
        eth / ARP(op=1, psrc="192.168.1.10", pdst="192.168.1.1",
                  hwsrc=MAC_A),
        eth / ARP(op=2, psrc="192.168.1.1", pdst="192.168.1.10",
                  hwsrc=MAC_B),
        eth / IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=51000, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="example.com")),
        eth / IP(src="8.8.8.8", dst="192.168.1.10")
            / UDP(sport=53, dport=51000)
            / DNS(qr=1, qd=DNSQR(qname="example.com")),
        eth / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=51001, dport=80, flags="S"),
        eth / IP(src="93.184.216.34", dst="192.168.1.10")
            / TCP(sport=80, dport=51001, flags="SA"),
        eth / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=51001, dport=80, flags="PA")
            / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        eth / IP(src="93.184.216.34", dst="192.168.1.10")
            / TCP(sport=80, dport=51001, flags="PA")
            / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"),
        eth / IP(src="192.168.1.10", dst="192.168.1.1") / ICMP(),
        eth / IP(src="192.168.1.1", dst="192.168.1.10") / ICMP(type=0),
    ]
    return _stamp(pkts)


def build_portscan(ports=40):
    eth = Ether(src=MAC_A, dst=MAC_B)
    attacker, victim = "192.168.1.50", "192.168.1.20"
    pkts = [
        eth / IP(src=attacker, dst=victim) / TCP(sport=40000 + p, dport=p, flags="S")
        for p in range(1, ports + 1)
    ]
    return _stamp(pkts, step=0.001)


def main() -> None:
    demo = os.path.join(HERE, "demo.pcap")
    scan = os.path.join(HERE, "portscan.pcap")
    wrpcap(demo, build_demo())
    wrpcap(scan, build_portscan())
    print(f"wrote {demo} and {scan}")


if __name__ == "__main__":
    main()

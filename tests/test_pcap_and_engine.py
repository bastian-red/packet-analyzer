"""End-to-end-ish tests: write a pcap, read it back through the engine."""

import os

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap

from capture.pcap_reader import read_pcap
from core.engine import Engine
from stats.anomaly import AnomalyConfig


def _write_pcap(tmp_path, packets):
    path = os.path.join(str(tmp_path), "t.pcap")
    wrpcap(path, packets)
    return path


def test_read_pcap_counts(tmp_path):
    pkts = [Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=p, flags="S")
            for p in range(5)]
    path = _write_pcap(tmp_path, pkts)
    seen = []
    n = read_pcap(path, seen.append)
    assert n == 5 and len(seen) == 5


def test_engine_pipeline_stats_and_alert(tmp_path):
    # 20 SYNs from one host to distinct ports -> port-scan alert + stats.
    base = 1_700_000_000.0
    pkts = []
    for p in range(1, 21):
        pkt = Ether() / IP(src="10.0.0.50", dst="10.0.0.9") / TCP(sport=40000 + p,
                                                                  dport=p, flags="S")
        pkt.time = base + p * 0.001
        pkts.append(pkt)
    path = _write_pcap(tmp_path, pkts)

    alerts = []
    engine = Engine(on_alert=alerts.append,
                    anomaly_config=AnomalyConfig(port_scan_threshold=10))
    read_pcap(path, engine.process)

    snap = engine.stats()
    assert snap["total_packets"] == 20
    assert snap["protocols"].get("TCP") == 20
    assert any(a.type == "port_scan" for a in alerts)

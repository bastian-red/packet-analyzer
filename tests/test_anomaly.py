"""Heuristic anomaly detector tests using crafted PacketRecord sequences."""

from core.packet_model import PacketRecord
from stats.anomaly import AnomalyConfig, AnomalyDetector


def _tcp_syn(no, ts, src, dst, dport):
    return PacketRecord(
        no=no,
        ts=ts,
        length=54,
        proto="TCP",
        src=src,
        dst=dst,
        sport=40000 + dport,
        dport=dport,
        tcp_flags="S",
    )


def test_port_scan_triggers():
    det = AnomalyDetector(AnomalyConfig(port_scan_threshold=5, window_seconds=5))
    alerts = []
    for port in range(1, 12):
        alerts += det.inspect(_tcp_syn(port, 1000.0 + port * 0.01, "10.0.0.50", "10.0.0.20", port))
    types = {a.type for a in alerts}
    assert "port_scan" in types


def test_port_scan_window_expiry():
    # Ports spread far apart in time never accumulate past the threshold.
    det = AnomalyDetector(AnomalyConfig(port_scan_threshold=5, window_seconds=2))
    alerts = []
    for port in range(1, 20):
        alerts += det.inspect(_tcp_syn(port, 1000.0 + port * 10.0, "10.0.0.50", "10.0.0.20", port))
    assert not alerts


def test_syn_flood_triggers():
    det = AnomalyDetector(
        AnomalyConfig(syn_flood_threshold=10, window_seconds=5, port_scan_threshold=10_000)
    )
    alerts = []
    for i in range(20):
        # Same dst, same dport: port-scan stays low, SYN count climbs.
        alerts += det.inspect(_tcp_syn(i, 1000.0 + i * 0.01, "10.0.0.5", "10.0.0.9", 80))
    assert any(a.type == "syn_flood" for a in alerts)


def test_arp_spoof_triggers():
    det = AnomalyDetector()
    r1 = PacketRecord(
        no=1,
        ts=1.0,
        length=42,
        proto="ARP",
        src="10.0.0.1",
        arp_op="is-at",
        arp_psrc="10.0.0.1",
        arp_hwsrc="aa:aa:aa:aa:aa:aa",
    )
    r2 = PacketRecord(
        no=2,
        ts=2.0,
        length=42,
        proto="ARP",
        src="10.0.0.1",
        arp_op="is-at",
        arp_psrc="10.0.0.1",
        arp_hwsrc="bb:bb:bb:bb:bb:bb",
    )
    assert not det.inspect(r1)
    alerts = det.inspect(r2)
    assert any(a.type == "arp_spoofing" for a in alerts)


def test_dns_flood_triggers():
    det = AnomalyDetector(AnomalyConfig(dns_flood_threshold=10, window_seconds=5))
    alerts = []
    for i in range(20):
        rec = PacketRecord(
            no=i,
            ts=1000.0 + i * 0.01,
            length=60,
            proto="DNS",
            src="10.0.0.7",
            dst="8.8.8.8",
            dns_qr=0,
            dns_qname="a.test",
        )
        alerts += det.inspect(rec)
    assert any(a.type == "dns_flood" for a in alerts)


def test_benign_traffic_no_alerts():
    det = AnomalyDetector()
    alerts = []
    for i in range(5):
        alerts += det.inspect(_tcp_syn(i, 1000.0 + i, "10.0.0.1", "10.0.0.2", 80 + i))
    assert not alerts

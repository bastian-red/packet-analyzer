"""Parser tests: craft packets in memory (no privileges) and check fields."""

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from parsers.dissect import dissect


def test_arp_request():
    pkt = Ether() / ARP(op=1, psrc="10.0.0.2", pdst="10.0.0.1", hwsrc="aa:bb:cc:dd:ee:ff")
    rec = dissect(pkt, 1)
    assert rec.proto == "ARP"
    assert rec.src == "10.0.0.2" and rec.dst == "10.0.0.1"
    assert rec.arp_op == "who-has"


def test_arp_reply_fields():
    pkt = Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="11:22:33:44:55:66")
    rec = dissect(pkt, 2)
    assert rec.arp_op == "is-at"
    assert rec.arp_psrc == "10.0.0.1"
    assert rec.arp_hwsrc == "11:22:33:44:55:66"


def test_dns_query():
    pkt = (
        Ether()
        / IP(src="1.1.1.1", dst="8.8.8.8")
        / UDP(sport=5000, dport=53)
        / DNS(qr=0, qd=DNSQR(qname="example.org"))
    )
    rec = dissect(pkt, 3)
    assert rec.proto == "DNS"
    assert rec.dns_qr == 0
    assert rec.dns_qname == "example.org"
    assert rec.dport == 53


def test_tcp_syn_flags():
    pkt = Ether() / IP(src="1.2.3.4", dst="5.6.7.8") / TCP(sport=1234, dport=80, flags="S")
    rec = dissect(pkt, 4)
    assert rec.proto == "TCP"
    assert rec.tcp_flags == "S"
    assert rec.sport == 1234 and rec.dport == 80


def test_http_request_detected():
    payload = b"GET /path HTTP/1.1\r\nHost: site.test\r\n\r\n"
    pkt = (
        Ether()
        / IP(src="1.2.3.4", dst="5.6.7.8")
        / TCP(sport=4444, dport=80, flags="PA")
        / Raw(load=payload)
    )
    rec = dissect(pkt, 5)
    assert rec.proto == "HTTP"
    assert rec.http_method == "GET"
    assert rec.http_host == "site.test"


def test_icmp():
    pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP()
    rec = dissect(pkt, 6)
    assert rec.proto == "ICMP"


def test_plain_udp_not_dns():
    pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=4000, dport=4001)
    rec = dissect(pkt, 7)
    assert rec.proto == "UDP"
    assert rec.dns_qname == ""

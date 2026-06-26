"""Statistics aggregation tests."""

from core.packet_model import PacketRecord
from stats.aggregator import Aggregator


def _rec(no, ts, proto, src, length):
    return PacketRecord(no=no, ts=ts, length=length, proto=proto, src=src)


def test_counts_and_protocols():
    agg = Aggregator()
    agg.update(_rec(1, 100.0, "TCP", "10.0.0.1", 100))
    agg.update(_rec(2, 101.0, "TCP", "10.0.0.1", 200))
    agg.update(_rec(3, 102.0, "DNS", "10.0.0.2", 50))
    snap = agg.snapshot()
    assert snap["total_packets"] == 3
    assert snap["total_bytes"] == 350
    assert snap["protocols"] == {"TCP": 2, "DNS": 1}
    assert snap["duration"] == 2.0


def test_top_talkers_order():
    agg = Aggregator()
    for i in range(5):
        agg.update(_rec(i, 100.0 + i, "UDP", "10.0.0.1", 10))
    agg.update(_rec(99, 110.0, "UDP", "10.0.0.9", 10))
    talkers = agg.snapshot()["top_talkers"]
    assert talkers[0]["host"] == "10.0.0.1"
    assert talkers[0]["packets"] == 5
    assert talkers[0]["bytes"] == 50

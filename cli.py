#!/usr/bin/env python3
"""Command-line interface for the packet analyzer.

Two subcommands share the same analysis engine as the web UI:

    cli.py read  <file.pcap> [--proto tcp,dns] [--stats] [--json out.json]
    cli.py live  [--iface eth0] [--bpf "tcp or udp"] [--proto dns] [--count N]

Live capture needs raw-socket privileges (sudo or CAP_NET_RAW). Reading a pcap
needs none.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from core.engine import Engine
from core.packet_model import PacketRecord
from stats.anomaly import Alert

# ANSI colors keyed by protocol label; only used when stdout is a TTY.
_COLORS = {
    "ARP": "\033[35m",
    "IPv4": "\033[37m",
    "IPv6": "\033[37m",
    "ICMP": "\033[36m",
    "TCP": "\033[32m",
    "UDP": "\033[34m",
    "DNS": "\033[33m",
    "HTTP": "\033[33m",
    "UNKNOWN": "\033[90m",
}
_RESET = "\033[0m"
_RED = "\033[31m"


def _color(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def _proto_set(value: Optional[str]) -> Optional[set[str]]:
    if not value:
        return None
    return {p.strip().upper() for p in value.split(",") if p.strip()}


def _print_header(color: bool) -> None:
    header = f"{'NO':>5}  {'TIME':<12} {'SOURCE':<22} {'DEST':<22} {'PROTO':<6} {'LEN':>5}  INFO"
    print(_color(header, "\033[1m", color))


def _print_row(rec: PacketRecord, color: bool) -> None:
    code = _COLORS.get(rec.proto, "")
    src = f"{rec.src}:{rec.sport}" if rec.sport is not None else rec.src
    dst = f"{rec.dst}:{rec.dport}" if rec.dport is not None else rec.dst
    line = (
        f"{rec.no:>5}  {rec.ts % 86400:<12.3f} {src:<22.22} {dst:<22.22} "
        f"{_color(f'{rec.proto:<6}', code, color)} {rec.length:>5}  {rec.info}"
    )
    print(line)


def _print_stats(engine: Engine) -> None:
    snap = engine.stats()
    print("\n=== Statistics ===")
    print(
        f"packets={snap['total_packets']}  bytes={snap['total_bytes']}  "
        f"duration={snap['duration']}s  pps={snap['pps']}  bps={snap['bps']}"
    )
    print("protocols:")
    for proto, count in snap["protocols"].items():
        print(f"  {proto:<8} {count}")
    print("top talkers:")
    for row in snap["top_talkers"]:
        print(f"  {row['host']:<24} {row['packets']:>6} pkts  {row['bytes']:>10} bytes")


def run(args: argparse.Namespace) -> int:
    color = sys.stdout.isatty() and not args.no_color
    wanted = _proto_set(getattr(args, "proto", None))
    records: list[PacketRecord] = []
    printed = {"header": False}

    def on_packet(rec: PacketRecord) -> None:
        if wanted is not None and rec.proto not in wanted:
            return
        if args.json:
            records.append(rec)
            return
        if not printed["header"]:
            _print_header(color)
            printed["header"] = True
        _print_row(rec, color)

    def on_alert(alert: Alert) -> None:
        msg = f"[ALERT/{alert.severity}] {alert.type}: {alert.detail}"
        print(_color(msg, _RED, color), file=sys.stderr)

    engine = Engine(on_packet=on_packet, on_alert=on_alert)

    if args.command == "read":
        from capture.pcap_reader import read_pcap

        try:
            read_pcap(args.pcap, engine.process, count=args.limit)
        except FileNotFoundError:
            print(f"error: file not found: {args.pcap}", file=sys.stderr)
            return 1
    else:  # live
        from capture.live import LiveCapture

        captured = {"n": 0}

        def prn(pkt) -> None:
            engine.process(pkt)
            captured["n"] += 1
            if args.count and captured["n"] >= args.count:
                cap.stop()

        cap = LiveCapture(prn, iface=args.iface, bpf_filter=args.bpf)
        try:
            cap.start()
        except PermissionError:
            print("error: live capture needs root/CAP_NET_RAW (try sudo)", file=sys.stderr)
            return 1
        if cap._sniffer is not None:
            try:
                # Block until the requested count is reached or Ctrl-C.
                while cap.running:
                    cap._sniffer.join(0.2)
            except KeyboardInterrupt:
                cap.stop()

    if args.json:
        with open(args.json, "w") as fh:
            json.dump([r.to_dict() for r in records], fh, indent=2)
        print(f"wrote {len(records)} records to {args.json}")
    if args.stats:
        _print_stats(engine)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Mini packet analyzer (educational).")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    sub = parser.add_subparsers(dest="command", required=True)

    pr = sub.add_parser("read", help="read and analyze a .pcap file")
    pr.add_argument("pcap", help="path to a .pcap file")
    pr.add_argument("--proto", help="comma-separated protocol filter, e.g. tcp,dns")
    pr.add_argument("--limit", type=int, default=None, help="max packets to read")
    pr.add_argument("--stats", action="store_true", help="print summary statistics")
    pr.add_argument("--json", help="write dissected packets to this JSON file")

    pl = sub.add_parser("live", help="capture live traffic (needs privileges)")
    pl.add_argument("--iface", help="interface to capture on")
    pl.add_argument("--bpf", help="BPF capture filter, e.g. 'tcp or udp'")
    pl.add_argument("--proto", help="comma-separated display filter, e.g. dns")
    pl.add_argument("--count", type=int, default=0, help="stop after N packets (0=unlimited)")
    pl.add_argument("--stats", action="store_true", help="print summary on exit")
    pl.add_argument("--json", help="write dissected packets to this JSON file")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())

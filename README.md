# Packet Analyzer (mini Wireshark)

[![CI](https://github.com/bastian-red/packet-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/packet-analyzer/actions/workflows/ci.yml)

An educational packet sniffer and analyzer built with Python and
[Scapy](https://scapy.net/). It captures live traffic or reads `.pcap` files,
dissects the common protocols (Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS,
HTTP), computes traffic statistics, and flags simple network anomalies. The same
analysis engine powers both a command-line tool and a real-time web dashboard
(Flask + WebSockets).

> **Scope and ethics.** This project is for **educational and defensive**
> purposes only. Capture traffic **only on networks, machines, or lab
> environments you own or are explicitly authorized to test**. You are
> responsible for complying with the laws and policies that apply to you.

## Features

- **Live capture** with a non-blocking sniffer (scapy `AsyncSniffer`) and BPF
  capture filters.
- **Offline analysis** of `.pcap` files via a streaming reader (constant memory).
- **Protocol dissection** into a single normalized record shape, with a
  Wireshark-style info column.
- **Statistics**: per-protocol counts, top talkers, totals, and packet/byte rate.
- **Heuristic anomaly detection**: port scan, SYN flood, ARP spoofing, DNS flood.
- **Two interfaces**: a colored CLI and a live web dashboard streaming packets,
  charts, and alerts over WebSockets.

## Screenshots

The web dashboard streaming a capture over WebSockets. Loading
`samples/portscan.pcap` fires a port-scan alert in the alerts panel:

![Dashboard replaying portscan.pcap with a port-scan alert](assets/dashboard-portscan.png)

Replaying `samples/demo.pcap` shows mixed-protocol traffic with per-protocol
counts and top talkers:

![Dashboard replaying demo.pcap with mixed traffic](assets/dashboard-overview.png)

## Architecture

```text
packet-analyzer/
|-- core/          # PacketRecord model + Engine (dissect -> stats -> detect -> notify)
|-- capture/       # live.py (AsyncSniffer) and pcap_reader.py (streaming read/replay)
|-- parsers/       # dissect.py: raw scapy packet -> PacketRecord
|-- stats/         # aggregator.py (counters) and anomaly.py (heuristic detectors)
|-- ui/            # Flask + Socket.IO app, templates and static assets
|-- cli.py         # argparse CLI (read / live)
|-- samples/       # generator + generated .pcap fixtures
|-- tests/         # pytest suite (runs unprivileged)
`-- requirements.txt
```

Data flow: a source (`capture/`) yields raw scapy packets; `parsers/dissect.py`
normalizes each into a `PacketRecord`; `core/engine.py` updates `stats/` and runs
`anomaly` detectors, then invokes callbacks. The CLI prints rows; the web app
streams them to the browser. Capture is fully decoupled from analysis, so both
front-ends share one code path.

## Installation

Requires Python 3.11+ and `libpcap` on the host for live capture
(`sudo apt install libpcap0.8` on Debian/Ubuntu; reading `.pcap` files needs
neither root nor libpcap).

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Generate the sample captures used by the demos:

```bash
python samples/generate_samples.py   # writes samples/demo.pcap and samples/portscan.pcap
```

## Usage

### CLI

Read and analyze a capture file (no privileges needed):

```bash
python cli.py read samples/demo.pcap --stats
python cli.py read samples/demo.pcap --proto dns,http      # filter by protocol
python cli.py read samples/portscan.pcap --stats           # prints a port-scan alert
python cli.py read samples/demo.pcap --json out.json        # export dissected packets
```

Capture live traffic (needs privileges, see below):

```bash
sudo python cli.py live --iface wlp2s0 --bpf "tcp or udp" --count 100 --stats
```

### Web dashboard

```bash
python ui/app.py        # then open http://127.0.0.1:5000
```

In the browser you can:

- **Load a `.pcap`** to replay it through the dashboard (works without privileges).
- **Start live** capture on an interface with an optional BPF filter
  (requires the privileges below; otherwise the API returns a clear error).
- Filter the live table by protocol, watch per-protocol and top-talker charts
  update over WebSockets, and see anomaly alerts as they fire.

Try `samples/portscan.pcap` to see a port-scan alert appear in the alerts panel.

The dashboard loads Socket.IO and Chart.js from public CDNs, so the browser needs
internet access for those two assets.

### Docker

```bash
docker compose up --build        # then open http://127.0.0.1:5000
```

The container runs the dashboard under gunicorn as an unprivileged user with every
capability dropped, and the port is published on loopback only. Load a `.pcap` from the
browser to analyze it. Live capture is not available there (it needs `CAP_NET_RAW` and the
host's interfaces); use the local install for that.

## Live capture privileges

Raw packet capture needs `CAP_NET_RAW`. Either run with `sudo`, or grant the
Python interpreter the capability once (note this applies to that interpreter
for all programs):

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(which python3)")"
```

## Anomaly heuristics

Sliding-window threshold detectors (all thresholds configurable in
`stats/anomaly.py` via `AnomalyConfig`):

| Detector | Trigger |
| --- | --- |
| Port scan | one source hits more than N distinct destination ports |
| SYN flood | SYN rate to a single destination exceeds the threshold |
| ARP spoofing | an IP is suddenly advertised by a different MAC address |
| DNS flood | query rate from a single source exceeds the threshold |

These are intentionally simple and explainable, not a production IDS.

## Tests

The test and lint tools are dev-only dependencies:

```bash
pip install -r requirements-dev.txt
```

```bash
pytest -q
```

The suite crafts packets in memory and reads generated `.pcap` files, so it runs
fully unprivileged and offline. It covers protocol dissection, statistics
aggregation, every anomaly detector, and the pcap-read + engine pipeline.

## Dashboard security defaults

Defaults live in `ui/security.py` and are covered by `tests/test_ui_security.py`:

- **Origins**: Socket.IO accepts same-origin connections only. Add explicit origins with `DASHBOARD_ORIGINS=http://host:port,...`; `*` is refused.
- **Secret key**: read from `SECRET_KEY`. If unset, a random per-process key is generated, never a fixed default.
- **Bind**: the dashboard listens on loopback. A non-loopback host is refused unless `DASHBOARD_ALLOW_REMOTE=1` is set, and Werkzeug's dev server is only enabled on loopback, so remote exposure needs a production WSGI server.

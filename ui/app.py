#!/usr/bin/env python3
"""Flask + Socket.IO web dashboard for the packet analyzer.

A background worker drives the shared :class:`Engine` from either a live
interface or a paced ``.pcap`` replay. Dissected packets, periodic stats, and
anomaly alerts are pushed to the browser over WebSockets. All emits are funneled
through one Socket.IO background task (the emitter loop) so we never call
``emit`` directly from scapy's capture thread.

Run:  python ui/app.py        (live capture needs sudo / CAP_NET_RAW)
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading

# Allow running this file directly: make the project root importable.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, render_template, request
from flask_socketio import SocketIO
from werkzeug.utils import secure_filename

from core.engine import Engine
from core.packet_model import PacketRecord
from stats.anomaly import Alert
from ui.security import allowed_origins, resolve_secret_key, run_kwargs

app = Flask(__name__)
app.config["SECRET_KEY"] = resolve_secret_key()
app.config["UPLOAD_DIR"] = tempfile.mkdtemp(prefix="pktanalyzer-")
# threading async mode avoids an eventlet/gevent dependency.
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=allowed_origins())


class Session:
    """Holds the current analysis engine and capture source state."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.engine: Engine | None = None
        self.packets: list[dict] = []
        self.alerts: list[dict] = []
        self.live = None  # LiveCapture instance when capturing live
        self._stop = False
        self.source = "idle"

    def reset(self, source: str) -> Engine:
        with self.lock:
            self.packets.clear()
            self.alerts.clear()
            self.engine = Engine(on_packet=self._on_packet, on_alert=self._on_alert)
            self._stop = False
            self.source = source
            return self.engine

    def _on_packet(self, rec: PacketRecord) -> None:
        with self.lock:
            # Cap the pending buffer so a fast capture without listeners cannot
            # grow memory without bound; the emitter drains it every 250ms.
            if len(self.packets) < 5000:
                self.packets.append(rec.to_dict())

    def _on_alert(self, alert: Alert) -> None:
        with self.lock:
            self.alerts.append(alert.to_dict())

    def drain(self) -> tuple[list[dict], list[dict]]:
        with self.lock:
            pkts, alerts = self.packets, self.alerts
            self.packets, self.alerts = [], []
            return pkts, alerts

    def stop_requested(self) -> bool:
        return self._stop

    def stop(self) -> None:
        self._stop = True
        if self.live is not None:
            self.live.stop()
            self.live = None
        self.source = "idle"


session = Session()
_emitter_started = False
_emitter_lock = threading.Lock()


def _emitter_loop() -> None:
    """Single task that pushes buffered packets/alerts/stats to clients."""
    ticks = 0
    while True:
        socketio.sleep(0.25)
        pkts, alerts = session.drain()
        if pkts:
            socketio.emit("packets", pkts)
        for alert in alerts:
            socketio.emit("alert", alert)
        ticks += 1
        if ticks % 4 == 0 and session.engine is not None:  # ~1s
            socketio.emit("stats", session.engine.stats())


def _ensure_emitter() -> None:
    global _emitter_started
    with _emitter_lock:
        if not _emitter_started:
            socketio.start_background_task(_emitter_loop)
            _emitter_started = True


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/interfaces")
def api_interfaces():
    from capture.live import list_interfaces
    return jsonify(list_interfaces())


@app.route("/api/stats")
def api_stats():
    if session.engine is None:
        return jsonify({})
    return jsonify(session.engine.stats())


@app.route("/capture/start", methods=["POST"])
def capture_start():
    from capture.live import LiveCapture
    data = request.get_json(silent=True) or {}
    iface = data.get("iface") or None
    bpf = data.get("bpf") or None
    session.stop()
    engine = session.reset(f"live:{iface or 'default'}")
    cap = LiveCapture(engine.process, iface=iface, bpf_filter=bpf)
    try:
        cap.start()
    except PermissionError:
        return jsonify({"ok": False,
                        "error": "live capture needs root/CAP_NET_RAW"}), 403
    except Exception as exc:  # pragma: no cover - environment dependent
        return jsonify({"ok": False, "error": str(exc)}), 400
    session.live = cap
    return jsonify({"ok": True, "source": session.source})


@app.route("/capture/stop", methods=["POST"])
def capture_stop():
    session.stop()
    return jsonify({"ok": True})


@app.route("/upload", methods=["POST"])
def upload():
    file = request.files.get("pcap")
    if file is None or not file.filename:
        return jsonify({"ok": False, "error": "no file"}), 400
    name = secure_filename(file.filename)
    path = os.path.join(app.config["UPLOAD_DIR"], name)
    file.save(path)
    paced = request.form.get("paced", "true").lower() != "false"

    engine = session.reset(f"pcap:{name}")

    def worker() -> None:
        from capture.pcap_reader import replay_pcap
        replay_pcap(path, engine.process, paced=paced,
                    stop_flag=session.stop_requested)
        if session.engine is not None:
            socketio.emit("stats", session.engine.stats())
        socketio.emit("done", {"source": session.source})

    socketio.start_background_task(worker)
    return jsonify({"ok": True, "source": session.source})


@socketio.on("connect")
def on_connect():
    _ensure_emitter()
    if session.engine is not None:
        socketio.emit("stats", session.engine.stats())


if __name__ == "__main__":
    _ensure_emitter()
    socketio.run(app, host="127.0.0.1", port=5000, debug=False,
                 **run_kwargs("127.0.0.1"))

"use strict";

// Client for the packet-analyzer dashboard: receives batched packets, stats and
// alerts over Socket.IO and renders a capped live table plus charts.

const MAX_ROWS = 500; // keep the DOM table bounded for long captures

const socket = io();
const body = document.getElementById("pkt-body");
const rowCount = document.getElementById("row-count");
const protoFilter = document.getElementById("proto-filter");
const sourceBadge = document.getElementById("source-badge");
const alertList = document.getElementById("alert-list");
const alertCount = document.getElementById("alert-count");

let shown = 0;
let alerts = 0;

function setSource(text, active) {
  sourceBadge.textContent = text;
  sourceBadge.classList.toggle("active", !!active);
}

function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString("en-GB") + "." +
    String(d.getMilliseconds()).padStart(3, "0");
}

function addRow(p) {
  const filter = protoFilter.value;
  if (filter && p.proto !== filter) return;

  const tr = document.createElement("tr");
  const src = p.sport != null ? `${p.src}:${p.sport}` : p.src;
  const dst = p.dport != null ? `${p.dst}:${p.dport}` : p.dst;
  tr.innerHTML =
    `<td>${p.no}</td><td>${fmtTime(p.ts)}</td>` +
    `<td>${src}</td><td>${dst}</td>` +
    `<td><span class="proto-tag p-${p.proto}">${p.proto}</span></td>` +
    `<td>${p.length}</td><td>${escapeHtml(p.info)}</td>`;
  body.prepend(tr);
  shown += 1;
  while (body.childElementCount > MAX_ROWS) body.lastElementChild.remove();
  rowCount.textContent = `${shown} shown`;
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

// ---- Charts ----
const ctx = document.getElementById("proto-chart");
const protoChart = new Chart(ctx, {
  type: "bar",
  data: { labels: [], datasets: [{ label: "packets", data: [], backgroundColor: "#4f9cff" }] },
  options: {
    indexAxis: "y",
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks: { color: "#8b97a7" }, grid: { color: "#1b2230" } },
      y: { ticks: { color: "#d6dde6" }, grid: { display: false } },
    },
  },
});

function renderStats(s) {
  document.getElementById("m-packets").textContent = s.total_packets || 0;
  document.getElementById("m-bytes").textContent = (s.total_bytes || 0).toLocaleString();
  document.getElementById("m-pps").textContent = s.pps || 0;

  const protos = s.protocols || {};
  protoChart.data.labels = Object.keys(protos);
  protoChart.data.datasets[0].data = Object.values(protos);
  protoChart.update("none");

  const talkers = document.getElementById("talkers");
  talkers.innerHTML = "";
  (s.top_talkers || []).forEach((t) => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="host">${t.host}</span>` +
      `<span class="val">${t.packets} pkts / ${t.bytes} B</span>`;
    talkers.appendChild(li);
  });
}

function addAlert(a) {
  const li = document.createElement("li");
  if (a.severity === "medium") li.classList.add("sev-medium");
  li.innerHTML = `<span class="a-type">${a.type}</span>` +
    `<span class="a-detail">${escapeHtml(a.detail)}</span>`;
  alertList.prepend(li);
  alerts += 1;
  alertCount.textContent = alerts;
}

// ---- Socket events ----
socket.on("packets", (batch) => batch.forEach(addRow));
socket.on("stats", renderStats);
socket.on("alert", addAlert);
socket.on("done", (d) => setSource(`${d.source} (done)`, false));

// ---- Controls ----
async function loadInterfaces() {
  try {
    const res = await fetch("/api/interfaces");
    const ifaces = await res.json();
    const sel = document.getElementById("iface");
    sel.innerHTML = '<option value="">default</option>';
    ifaces.forEach((i) => {
      const o = document.createElement("option");
      o.value = o.textContent = i;
      sel.appendChild(o);
    });
  } catch (e) { /* interfaces optional */ }
}

function clearTable() {
  body.innerHTML = "";
  shown = 0;
  rowCount.textContent = "0 shown";
}

document.getElementById("btn-live").addEventListener("click", async () => {
  clearTable();
  const iface = document.getElementById("iface").value;
  const bpf = document.getElementById("bpf").value;
  const res = await fetch("/capture/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ iface, bpf }),
  });
  const data = await res.json();
  if (data.ok) setSource(data.source, true);
  else alert(data.error || "could not start capture");
});

document.getElementById("btn-stop").addEventListener("click", async () => {
  await fetch("/capture/stop", { method: "POST" });
  setSource("idle", false);
});

document.getElementById("pcap").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  if (!file) return;
  clearTable();
  const form = new FormData();
  form.append("pcap", file);
  const res = await fetch("/upload", { method: "POST", body: form });
  const data = await res.json();
  if (data.ok) setSource(data.source, true);
  else alert(data.error || "upload failed");
  ev.target.value = "";
});

protoFilter.addEventListener("change", clearTable);

loadInterfaces();

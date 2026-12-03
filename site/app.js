// Leaderboard page. Reads data/latest.json and data/history.json, both built from real probes.
"use strict";

const STATUS = {
  "pq":          { label: "Hybrid PQ",          icon: "✓", color: "var(--good)" },
  "pq-draft":    { label: "Obsolete PQ draft",  icon: "!", color: "var(--warning)" },
  "classical":   { label: "Classical only",     icon: "–", color: "var(--serious)" },
  "tls12":       { label: "No TLS 1.3",         icon: "×", color: "var(--critical)" },
  "unreachable": { label: "Not measured",       icon: "?", color: "var(--none)" },
};
const ORDER = ["pq", "pq-draft", "classical", "tls12", "unreachable"];
const PAGE = location.href.replace(/[#?].*$/, "").replace(/index\.html$/, "");
const $ = (id) => document.getElementById(id);
const fmt = (n) => n.toLocaleString("en-US");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

function statusHTML(s) {
  const st = STATUS[s];
  return `<span class="status"><span class="ic" style="background:${st.color}">${st.icon}</span>${st.label}</span>`;
}

const tip = $("tip");
function showTip(html, ev) {
  tip.innerHTML = html;
  tip.hidden = false;
  const x = Math.min(ev.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = x + "px";
  tip.style.top = ev.clientY + 14 + "px";
}
function hideTip() { tip.hidden = true; }

function renderHero(latest, h) {
  $("date").textContent = "measured " + latest.date;
  $("pct").textContent = Math.round(h.pct_pq) + "%";
  $("sub").innerHTML =
    `<b>${fmt(h.pq)}</b> of the <b>${fmt(h.reachable)}</b> sites in the Tranco top ${fmt(h.listed)} that answered ` +
    `HTTPS chose a hybrid post-quantum key exchange. The rest use classical key exchange only, so traffic ` +
    `recorded today could be decrypted if a large quantum computer is ever built. ${fmt(h.unreachable)} domains, ` +
    `mostly CDN, DNS and API hostnames, did not answer HTTPS and are not counted.`;
}

function renderDist(h) {
  const total = ORDER.reduce((a, s) => a + h[s], 0);
  const dist = $("dist"), legend = $("legend");
  dist.setAttribute("aria-label", ORDER.map((s) => `${STATUS[s].label}: ${h[s]}`).join(", "));
  for (const s of ORDER) {
    if (!h[s]) continue;
    const seg = document.createElement("div");
    seg.className = "seg";
    seg.style.flex = String(h[s]);
    seg.style.background = STATUS[s].color;
    const pct = ((100 * h[s]) / total).toFixed(1);
    seg.addEventListener("mousemove", (e) => showTip(`<b>${STATUS[s].label}</b><br>${fmt(h[s])} sites · ${pct}% of listed`, e));
    seg.addEventListener("mouseleave", hideTip);
    dist.appendChild(seg);
    const li = document.createElement("li");
    li.innerHTML = `<span class="sw" style="background:${STATUS[s].color}"></span>${STATUS[s].label} <b>${fmt(h[s])}</b>`;
    legend.appendChild(li);
  }
}

function renderTrend(history) {
  const W = 960, H = 220, L = 40, R = 16, T = 12, B = 28;
  const pts = history.map((d, i) => ({ d, x: history.length === 1 ? (L + W - R) / 2 : L + (i * (W - L - R)) / (history.length - 1), y: T + (H - T - B) * (1 - d.pct_pq / 100) }));
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Share of reachable top sites using hybrid PQ key exchange over time">`;
  svg += `<g class="axis">`;
  for (const v of [0, 25, 50, 75, 100]) {
    const y = T + (H - T - B) * (1 - v / 100);
    svg += `<line class="gridline" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 8}" y="${y + 4}" text-anchor="end">${v}%</text>`;
  }
  const step = Math.max(1, Math.ceil(pts.length / 8));
  pts.forEach((p, i) => { if (i % step === 0 || i === pts.length - 1) svg += `<text x="${p.x}" y="${H - 6}" text-anchor="middle">${p.d.date}</text>`; });
  svg += `</g>`;
  if (pts.length > 1) svg += `<polyline fill="none" stroke="var(--series-1)" stroke-width="2" stroke-linejoin="round" points="${pts.map((p) => `${p.x},${p.y}`).join(" ")}"/>`;
  svg += `<line id="xh" stroke="var(--text-muted)" stroke-width="1" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  pts.forEach((p, i) => { svg += `<circle data-i="${i}" cx="${p.x}" cy="${p.y}" r="${i === pts.length - 1 ? 5 : 4}" fill="var(--series-1)" stroke="var(--surface-1)" stroke-width="2"/>`; });
  const last = pts[pts.length - 1];
  svg += `<text x="${last.x}" y="${last.y - 12}" text-anchor="middle" fill="var(--text-primary)" font-size="13" font-weight="600">${last.d.pct_pq}%</text>`;
  svg += `<rect id="hit" x="${L}" y="0" width="${W - L - R}" height="${H}" fill="transparent"/></svg>`;
  const box = $("trend");
  box.innerHTML = svg;
  const s = box.querySelector("svg"), xh = box.querySelector("#xh");
  s.addEventListener("mousemove", (e) => {
    const r = s.getBoundingClientRect();
    const x = ((e.clientX - r.left) / r.width) * W;
    let best = pts[0];
    for (const p of pts) if (Math.abs(p.x - x) < Math.abs(best.x - x)) best = p;
    xh.setAttribute("x1", best.x); xh.setAttribute("x2", best.x); xh.setAttribute("visibility", "visible");
    showTip(`<b>${best.d.date}</b><br>${best.d.pct_pq}% hybrid PQ · ${fmt(best.d.pq)} of ${fmt(best.d.reachable)} sites`, e);
  });
  s.addEventListener("mouseleave", () => { xh.setAttribute("visibility", "hidden"); hideTip(); });
  $("trend-note").textContent = history.length === 1
    ? "First measurement. A new point is added every week."
    : `${history.length} weekly measurements.`;
}

function renderTable(sites) {
  const f = $("f");
  for (const s of ORDER) f.insertAdjacentHTML("beforeend", `<option value="${s}">${STATUS[s].label}</option>`);
  const tbody = $("rows");
  const draw = () => {
    const q = $("q").value.trim().toLowerCase(), fs = f.value;
    const rows = sites.filter((r) => (!q || r.domain.includes(q)) && (!fs || r.status === fs));
    tbody.innerHTML = rows.map((r) => `<tr>
      <td class="num">${r.rank}</td>
      <td>${esc(r.domain)}${r.host && r.host !== r.domain && r.status !== "unreachable" ? ` <span class="host">via ${esc(r.host)}</span>` : ""}</td>
      <td>${statusHTML(r.status)}</td>
      <td class="dim">${esc(r.group || (r.tls && r.tls !== "TLS 1.3" ? r.tls : ""))}</td>
      <td class="dim">${esc(r.cert || "")}</td>
      <td>${r.status === "unreachable" ? "" : `<button class="copy" data-d="${esc(r.domain)}" title="Copy a README badge for this site">badge</button>`}</td>
    </tr>`).join("");
    $("count").textContent = `${fmt(rows.length)} of ${fmt(sites.length)} sites shown.`;
  };
  $("q").addEventListener("input", draw);
  f.addEventListener("change", draw);
  tbody.addEventListener("click", async (e) => {
    const b = e.target.closest("button.copy");
    if (!b) return;
    const d = b.dataset.d;
    const md = `[![PQ key exchange](https://img.shields.io/endpoint?url=${encodeURIComponent(PAGE + "badge/" + d + ".json")})](${PAGE}#table)`;
    try { await navigator.clipboard.writeText(md); b.textContent = "copied"; } catch { prompt("Badge markdown:", md); }
    setTimeout(() => (b.textContent = "badge"), 1500);
  });
  const q = new URLSearchParams(location.search).get("q");
  if (q) $("q").value = q;
  draw();
}

Promise.all([fetch("data/latest.json").then((r) => r.json()), fetch("data/history.json").then((r) => r.json())])
  .then(([latest, history]) => {
    const h = history[history.length - 1];
    renderHero(latest, h);
    renderDist(h);
    renderTrend(history);
    renderTable(latest.sites);
  })
  .catch((err) => { $("sub").textContent = "Could not load the data: " + err; });

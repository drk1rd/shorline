// Leaderboard page. Reads data/latest.json and data/history.json, both built from real probes.
"use strict";

const STATUS = {
  "pq":          { label: "Hybrid PQ",         short: "Hybrid PQ",       icon: "dot", color: "var(--good)" },
  "pq-draft":    { label: "Obsolete PQ draft", short: "PQ draft",        icon: "tri", color: "var(--warning)" },
  "classical":   { label: "Classical only",    short: "Classical",       icon: "dia", color: "var(--serious)" },
  "tls12":       { label: "No TLS 1.3",        short: "No TLS 1.3",      icon: "sq", color: "var(--critical)" },
  "unreachable": { label: "Not measured",      short: "Not measured",    icon: "ring", color: "var(--none)" },
};
const ORDER = ["pq", "pq-draft", "classical", "tls12", "unreachable"];
const EXPLAIN = {
  "pq": "Chose a hybrid post-quantum key exchange. Traffic recorded today stays private even against a future quantum computer.",
  "pq-draft": "Chose an obsolete pre-standard Kyber group. It should move to the standardized X25519MLKEM768.",
  "classical": "TLS 1.3, but with classical key exchange only. Recorded traffic could be decrypted if a large quantum computer is ever built.",
  "tls12": "Does not offer TLS 1.3, which every hybrid post-quantum key exchange requires.",
  "unreachable": "Did not answer HTTPS on port 443 (often a CDN, DNS or API hostname), so it is not counted.",
};
const PAGE = location.href.replace(/[#?].*$/, "").replace(/index\.html$/, "").replace(/preview\.html$/, "");
const PER_PAGE = 15;
const $ = (id) => document.getElementById(id);
const fmt = (n) => n.toLocaleString("en-US");
const pct = (a, b) => (b ? (100 * a) / b : 0);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const reachable = (r) => r.status !== "unreachable";

// One drawn shape per status, so status never relies on color alone (labels sit beside it too).
const SHAPES = {
  dot: (c) => `<circle cx="5" cy="5" r="4.5" fill="${c}"/>`,
  tri: (c) => `<path d="M5 0.5 9.6 9.3H0.4Z" fill="${c}"/>`,
  dia: (c) => `<path d="M5 0 10 5 5 10 0 5Z" fill="${c}"/>`,
  sq: (c) => `<rect x="0.8" y="0.8" width="8.4" height="8.4" rx="1.2" fill="${c}"/>`,
  ring: (c) => `<circle cx="5" cy="5" r="3.8" fill="none" stroke="${c}" stroke-width="1.8"/>`,
};
function mark(s, cls = "ic") {
  const st = STATUS[s];
  return `<svg class="${cls}" viewBox="0 0 10 10" aria-hidden="true">${SHAPES[st.icon](st.color)}</svg>`;
}
function statusHTML(s, short) {
  const st = STATUS[s];
  return `<span class="status">${mark(s)}${short ? st.short : st.label}</span>`;
}
function badgeMd(d) {
  return `[![PQ key exchange](https://img.shields.io/endpoint?url=${encodeURIComponent(PAGE + "badge/" + d + ".json")})](${PAGE}?q=${encodeURIComponent(d)})`;
}
async function copy(text, btn) {
  try { await navigator.clipboard.writeText(text); } catch { prompt("Copy:", text); return; }
  const t = btn.textContent; btn.textContent = "Copied"; setTimeout(() => (btn.textContent = t), 1400);
}

/* tooltip */
const tip = $("tip");
function showTip(html, ev) {
  tip.innerHTML = html; tip.hidden = false;
  tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px";
  tip.style.top = ev.clientY + 14 + "px";
}
const hideTip = () => (tip.hidden = true);
function hover(el, html) { el.addEventListener("mousemove", (e) => showTip(html, e)); el.addEventListener("mouseleave", hideTip); }

/* hero */
function renderHero(latest, h) {
  $("date").textContent = `Measured ${latest.date} · updated weekly`;
  $("pct").textContent = Math.round(h.pct_pq) + "%";
  $("sub").innerHTML = `<b>${fmt(h.pq)}</b> of the <b>${fmt(h.reachable)}</b> sites in the Tranco top ${fmt(h.listed)} that answered HTTPS chose a hybrid post-quantum key exchange. Look up any of them:`;
}

function renderDist(h) {
  $("dist").setAttribute("aria-label", ORDER.map((s) => `${STATUS[s].label}: ${h[s]}`).join(", "));
  for (const s of ORDER) {
    if (!h[s] && s === "pq-draft") continue;
    // Percentages use the same base as the headline: sites that answered HTTPS.
    const p = s === "unreachable" ? "" : pct(h[s], h.reachable).toFixed(1) + "%";
    if (h[s]) {
      const seg = document.createElement("div");
      seg.className = "seg"; seg.style.flex = String(h[s]); seg.style.background = STATUS[s].color;
      hover(seg, `<b>${STATUS[s].label}</b><br>${fmt(h[s])} sites${p ? ` · ${p} of reachable` : " · not counted"}`);
      $("dist").appendChild(seg);
    }
    $("legend").insertAdjacentHTML("beforeend",
      `<li>${mark(s, "sw")}${STATUS[s].label}<b>${fmt(h[s])}</b><span class="pc">${p || "–"}</span></li>`);
  }
}

/* horizontal bars: [{label, value, total, color, tip}] */
function bars(el, items, asPct) {
  const max = Math.max(...items.map((i) => (asPct ? 100 : i.value)), 1);
  el.innerHTML = "";
  for (const i of items) {
    const v = asPct ? pct(i.value, i.total) : i.value;
    const row = document.createElement("div");
    row.className = "bar";
    row.innerHTML = `<span class="lbl" title="${esc(i.label)}">${esc(i.label)}</span>
      <span class="track"><span class="fill" style="display:block;width:${(100 * v) / max}%;background:${i.color}"></span></span>
      <span class="val">${asPct ? Math.round(v) + "%" : fmt(v)}</span>`;
    hover(row, i.tip);
    el.appendChild(row);
  }
}

function renderInsights(sites) {
  const tiers = [[1, 100], [101, 500], [501, 1000]].map(([lo, hi]) => {
    const t = sites.filter((r) => r.rank >= lo && r.rank <= hi && reachable(r));
    const n = t.filter((r) => r.status === "pq").length;
    return { label: `Rank ${lo}–${hi}`, value: n, total: t.length, color: "var(--good)", tip: `<b>Rank ${lo}–${hi}</b><br>${n} of ${t.length} reachable sites use hybrid PQ` };
  });
  bars($("tiers"), tiers, true);

  const pq = sites.filter((r) => r.status === "pq");
  const g = {};
  for (const r of pq) g[r.group] = (g[r.group] || 0) + 1;
  bars($("groups"), Object.entries(g).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({
    label: k, value: v, total: pq.length, color: "var(--series-1)", tip: `<b>${esc(k)}</b><br>${v} of ${pq.length} hybrid PQ sites`,
  })), true);

  const reach = sites.filter((r) => reachable(r) && r.cert);
  const fam = {};
  for (const r of reach) {
    const f = /^RSA/.test(r.cert) ? "RSA" : /^ECDSA/.test(r.cert) ? "ECDSA" : /ML-DSA|SLH-DSA/.test(r.cert) ? "Post-quantum" : r.cert.split("-")[0];
    fam[f] = (fam[f] || 0) + 1;
  }
  if (!fam["Post-quantum"]) fam["Post-quantum"] = 0;
  const colors = { RSA: "var(--series-1)", ECDSA: "var(--series-2)", "Post-quantum": "var(--good)" };
  bars($("certs"), Object.entries(fam).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({
    label: k, value: v, total: reach.length, color: colors[k] || "var(--none)", tip: `<b>${esc(k)}</b><br>${v} of ${reach.length} certificates`,
  })), true);
  $("cert-note").textContent = fam["Post-quantum"]
    ? `${fam["Post-quantum"]} site(s) already serve a post-quantum certificate.`
    : "No site serves a post-quantum certificate yet. Key exchange is the part that can be upgraded today, and the one that protects recorded traffic.";

  const hold = sites.filter((r) => r.status === "classical" || r.status === "tls12").slice(0, 18);
  $("holdouts").innerHTML = hold.map((r) =>
    `<button class="chip" data-d="${esc(r.domain)}">${mark(r.status)}${esc(r.domain)} <span class="rk">#${r.rank}</span></button>`).join("");
  $("holdouts").addEventListener("click", (e) => { const c = e.target.closest(".chip"); if (c) lookup(c.dataset.d, true); });
}

/* trend */
function renderTrend(history) {
  const W = 560, H = 190, L = 36, R = 14, T = 16, B = 26;
  const pts = history.map((d, i) => ({ d, x: history.length === 1 ? (L + W - R) / 2 : L + (i * (W - L - R)) / (history.length - 1), y: T + (H - T - B) * (1 - d.pct_pq / 100) }));
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Share of reachable top sites using hybrid PQ key exchange, by week"><g class="axis">`;
  for (const v of [0, 50, 100]) {
    const y = T + (H - T - B) * (1 - v / 100);
    svg += `<line class="gridline" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 8}" y="${y + 4}" text-anchor="end">${v}%</text>`;
  }
  const step = Math.max(1, Math.ceil(pts.length / 6));
  pts.forEach((p, i) => { if (i % step === 0 || i === pts.length - 1) svg += `<text x="${p.x}" y="${H - 6}" text-anchor="middle">${p.d.date}</text>`; });
  svg += `</g>`;
  if (pts.length > 1) svg += `<polyline fill="none" stroke="var(--series-1)" stroke-width="2" stroke-linejoin="round" points="${pts.map((p) => `${p.x},${p.y}`).join(" ")}"/>`;
  svg += `<line id="xh" stroke="var(--text-muted)" stroke-width="1" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  pts.forEach((p, i) => { svg += `<circle cx="${p.x}" cy="${p.y}" r="${i === pts.length - 1 ? 5 : 4}" fill="var(--series-1)" stroke="var(--surface-1)" stroke-width="2"/>`; });
  const last = pts[pts.length - 1];
  svg += `<text x="${last.x}" y="${last.y - 12}" text-anchor="middle" fill="var(--text-primary)" font-size="13" font-weight="600">${last.d.pct_pq}%</text></svg>`;
  $("trend").innerHTML = svg;
  const s = $("trend").querySelector("svg"), xh = s.querySelector("#xh");
  s.addEventListener("mousemove", (e) => {
    const r = s.getBoundingClientRect(), x = ((e.clientX - r.left) / r.width) * W;
    const best = pts.reduce((a, p) => (Math.abs(p.x - x) < Math.abs(a.x - x) ? p : a));
    xh.setAttribute("x1", best.x); xh.setAttribute("x2", best.x); xh.setAttribute("visibility", "visible");
    showTip(`<b>${best.d.date}</b><br>${best.d.pct_pq}% hybrid PQ · ${fmt(best.d.pq)} of ${fmt(best.d.reachable)}`, e);
  });
  s.addEventListener("mouseleave", () => { xh.setAttribute("visibility", "hidden"); hideTip(); });
  $("trend-note").textContent = history.length === 1 ? "first measurement; a point is added weekly" : `${history.length} weekly measurements`;
}

/* table */
let SITES = [], filter = "", page = 0, highlight = "";
function renderFilters() {
  const counts = {}; for (const r of SITES) counts[r.status] = (counts[r.status] || 0) + 1;
  const opts = [["", "All", SITES.length], ...ORDER.filter((s) => counts[s]).map((s) => [s, STATUS[s].short, counts[s]])];
  $("filters").innerHTML = opts.map(([v, l, n]) => `<button data-f="${v}" aria-pressed="${v === filter}">${l} <span class="n">${fmt(n)}</span></button>`).join("");
}
function rowsFiltered() {
  const q = $("q").value.trim().toLowerCase();
  return SITES.filter((r) => (!q || r.domain.includes(q)) && (!filter || r.status === filter));
}
function drawTable() {
  const rows = rowsFiltered();
  const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE));
  page = Math.min(page, pages - 1);
  const slice = rows.slice(page * PER_PAGE, (page + 1) * PER_PAGE);
  $("rows").innerHTML = slice.map((r) => `<tr class="${r.domain === highlight ? "hl" : ""}">
    <td class="num">${r.rank}</td>
    <td>${esc(r.domain)}${r.host && r.host !== r.domain && reachable(r) ? ` <span class="host">via www</span>` : ""}</td>
    <td>${statusHTML(r.status, true)}</td>
    <td class="dim hide-s">${esc(r.group || (r.tls && r.tls !== "TLS 1.3" ? r.tls : ""))}</td>
    <td class="dim hide-s">${esc(r.cert || "")}</td>
    <td>${reachable(r) ? `<button class="btn" data-badge="${esc(r.domain)}" title="Copy a README badge for this site">Badge</button>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="6" class="dim">No sites match.</td></tr>`;
  $("count").textContent = rows.length ? `${fmt(page * PER_PAGE + 1)}–${fmt(page * PER_PAGE + slice.length)} of ${fmt(rows.length)}` : "";
  $("prev").disabled = page === 0;
  $("next").disabled = page >= pages - 1;
}
function initTable() {
  renderFilters();
  $("filters").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; filter = b.dataset.f; page = 0; renderFilters(); drawTable(); });
  $("q").addEventListener("input", () => { page = 0; drawTable(); });
  $("prev").addEventListener("click", () => { page--; drawTable(); });
  $("next").addEventListener("click", () => { page++; drawTable(); });
  $("rows").addEventListener("click", (e) => { const b = e.target.closest("[data-badge]"); if (b) copy(badgeMd(b.dataset.badge), b); });
  drawTable();
}

/* lookup */
function lookup(raw, scroll) {
  const d = raw.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/^www\./, "");
  $("suggest").hidden = true;
  if (!d) return;
  $("lq").value = d;
  const r = SITES.find((s) => s.domain === d);
  const box = $("result");
  box.hidden = false;
  if (!r) {
    box.innerHTML = `<div class="r-top"><span class="r-dom">${esc(d)}</span></div>
      <p>Not in this week's Tranco top 1,000. Check it yourself in a second:</p>
      <div class="cmd" style="margin-top:10px"><code>uvx shorline probe ${esc(d)}</code><button class="btn" id="rc">Copy</button></div>`;
    $("rc").onclick = (e) => copy(`uvx shorline probe ${d}`, e.target);
  } else {
    const facts = [r.group, r.tls && r.tls !== "TLS 1.3" ? r.tls : "", r.cert ? `${r.cert} certificate` : ""].filter(Boolean).join(" · ");
    box.innerHTML = `<div class="r-top"><span class="r-dom">${esc(r.domain)} <span class="note" style="margin:0">#${r.rank}</span></span>${statusHTML(r.status)}</div>
      <p>${EXPLAIN[r.status]}</p>${facts ? `<p class="note" style="margin-top:6px">${esc(facts)}</p>` : ""}
      ${reachable(r) ? `<p style="margin-top:10px"><button class="btn" id="rb">Copy README badge</button> <button class="btn" id="rt">Show in table</button></p>` : ""}`;
    if (reachable(r)) {
      $("rb").onclick = (e) => copy(badgeMd(r.domain), e.target);
      $("rt").onclick = () => showInTable(r);
    }
  }
  history.replaceState(null, "", `?q=${encodeURIComponent(d)}`);
  if (scroll) box.scrollIntoView({ behavior: "smooth", block: "center" });
}
function showInTable(r) {
  filter = ""; $("q").value = ""; renderFilters();
  page = Math.floor(SITES.indexOf(r) / PER_PAGE); highlight = r.domain; drawTable();
  $("sites").scrollIntoView({ behavior: "smooth" });
}
function initLookup() {
  const inp = $("lq"), sug = $("suggest");
  let items = [], idx = -1;
  const paint = () => { sug.innerHTML = items.map((r, i) => `<li class="${i === idx ? "on" : ""}" data-d="${esc(r.domain)}">${esc(r.domain)}${statusHTML(r.status, true)}</li>`).join(""); sug.hidden = !items.length; };
  inp.addEventListener("input", () => {
    const q = inp.value.trim().toLowerCase().replace(/^www\./, "");
    items = q ? SITES.filter((r) => r.domain.startsWith(q)).concat(SITES.filter((r) => !r.domain.startsWith(q) && r.domain.includes(q))).slice(0, 6) : [];
    idx = -1; paint();
  });
  inp.addEventListener("keydown", (e) => {
    if (sug.hidden) return;
    if (e.key === "ArrowDown") { idx = Math.min(idx + 1, items.length - 1); paint(); e.preventDefault(); }
    if (e.key === "ArrowUp") { idx = Math.max(idx - 1, 0); paint(); e.preventDefault(); }
    if (e.key === "Escape") sug.hidden = true;
  });
  sug.addEventListener("mousedown", (e) => { const li = e.target.closest("li"); if (li) { e.preventDefault(); lookup(li.dataset.d); } });
  inp.addEventListener("blur", () => setTimeout(() => (sug.hidden = true), 100));
  $("lookup").addEventListener("submit", (e) => { e.preventDefault(); lookup(idx >= 0 ? items[idx].domain : inp.value); });
}

document.addEventListener("click", (e) => { const b = e.target.closest("[data-copy]"); if (b) copy(b.dataset.copy, b); });

Promise.all([fetch("data/latest.json").then((r) => r.json()), fetch("data/history.json").then((r) => r.json())])
  .then(([latest, hist]) => {
    SITES = latest.sites;
    const h = hist[hist.length - 1];
    renderHero(latest, h);
    renderDist(h);
    renderInsights(SITES);
    renderTrend(hist);
    initTable();
    initLookup();
    const q = new URLSearchParams(location.search).get("q");
    if (q) lookup(q);
  })
  .catch((err) => { $("sub").textContent = "Could not load the data: " + err; });

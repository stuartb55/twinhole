"use strict";

// ---------- helpers ------------------------------------------------------------

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

const BLOCKED = new Set([
  "GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA",
  "EXTERNAL_BLOCKED_EDE15", "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME", "SPECIAL_DOMAIN",
]);
const NOUN = { groups: "group", domains: "domain", lists: "adlist", clients: "client", hosts: "local DNS", cnames: "CNAME" };

const fmt = {
  num: (n) => (n == null ? "–" : Number(n).toLocaleString("en-GB")),
  pct: (n) => (n == null ? "–" : `${Number(n).toFixed(1)}%`),
  time: (ts) => new Date(ts * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
  dateTime: (ts) => new Date(ts * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }),
  day: (ts) => new Date(ts * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "2-digit" }),
  ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return `${Math.round(s)}s ago`;
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 172800) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)} days ago`;
  },
};

async function api(path, { method, body } = {}) {
  const init = { method: method || (body === undefined ? "GET" : "POST"), headers: {} };
  if (body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const r = await fetch(path, init);
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) {
    const detail = data && data.detail;
    throw new Error(typeof detail === "string" ? detail : detail ? JSON.stringify(detail) : `HTTP ${r.status}`);
  }
  return data;
}

let toastTimer;
function toast(message, bad = false) {
  $(".toast")?.remove();
  const t = document.createElement("div");
  t.className = "toast" + (bad ? " bad" : "");
  t.textContent = message;
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), bad ? 8000 : 4000);
}

// ---------- state & routing ----------------------------------------------------

const state = {
  status: null,
  page: null,
  charts: [],
  timers: [],
  historyRange: "24h",
  topDays: 7,
  topPihole: "",
  manageTab: "domains",
  manage: null,
  queries: null,
  queryFilter: { text: "", status: "all", pihole: "" },
  deviceFilter: { text: "", scope: "active", unnamed: false, oneOnly: false, silent: false },
  target: "both",
  gen: 0, // bumped on each page change, so a slow fetch for the old page is dropped
  live: null, // the current page's refresh: { fn, every, last }
  statusAt: 0, // Date.now() when state.status arrived, to count timers down between fetches
};

const pages = { overview, history, queries, lookup, devices, sync, manage, actions };

function piholes() { return state.status ? state.status.piholes : []; }
function byId(id) { return piholes().find((p) => p.id === id); }
function colorFor(id) { return byId(id)?.role === "secondary" ? css("--c-sec") : css("--c-main"); }
function chip(id) {
  const p = byId(id);
  if (!p) return `<span class="pill">${esc(id)}</span>`;
  return `<span class="pill ${p.role === "secondary" ? "sec" : "main"}">${esc(p.name)}</span>`;
}
function writesOff() { return !state.status?.writes; }

function cleanup() {
  state.charts.forEach((c) => c.destroy());
  state.charts = [];
  state.timers.forEach((t) => clearInterval(t));
  state.timers = [];
  state.live = null;
}

// ---------- live refresh -------------------------------------------------------------

// A page calls live() to keep itself current: fn runs after a status refresh, at most every
// `every` ms. fn returns false to skip a round, e.g. while you're typing in a form.
const TICK = 15000;
// alive() at the start of a page gives a check that it's still the page being shown.
function alive() {
  const gen = state.gen;
  return () => gen === state.gen;
}
function live(fn, every = TICK) {
  state.live = { fn, every, last: Date.now() };
}

let ticking = false, again = false;
async function tick() {
  if (document.hidden) return;
  if (ticking) { again = true; return; } // run once more when this one finishes
  ticking = true;
  try {
    const page = state.live;
    await refreshStatus();
    if (page && page === state.live && Date.now() - page.last >= page.every - 1000) {
      if ((await page.fn()) !== false) page.last = Date.now();
    }
  } catch (e) {
    console.warn("refresh failed", e);
  } finally {
    ticking = false;
  }
  if (again) { again = false; tick(); }
}
function forceTick() {
  if (state.live) state.live.last = 0;
  tick();
}

// Seconds left on a timed pause, counted down locally between status fetches.
function remaining(until) {
  if (!until || !state.status) return 0;
  return Math.max(0, until - state.status.now - (Date.now() - state.statusAt) / 1000);
}
function countdown(sec) {
  sec = Math.ceil(sec);
  if (sec >= 3600) return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
  return `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, "0")}`;
}
function blockingCell(p) {
  if (p.blocking == null) return `<span class="muted">–</span>`;
  if (p.blocking === "enabled") return `<span class="pill ok">enabled</span>`;
  const left = remaining(p.blocking_until);
  return `<span class="pill bad">${esc(p.blocking)}</span>${left ? ` <span class="muted">re-enables in <span data-until="${p.blocking_until}">${countdown(left)}</span></span>` : ""}`;
}

// True while you're typing in or have changed a field on the page, so a refresh doesn't wipe it.
function editingForm(root) {
  const a = document.activeElement;
  if (a && root.contains(a) && a.matches("input, select, textarea")) return true;
  return $$("form input, form textarea", root).some((i) => (i.type === "checkbox" || i.type === "radio" ? i.checked !== i.defaultChecked : i.value !== i.defaultValue));
}

// When a pause should end, fetch again just after so the page flips back to enabled.
let expiryTimer;
function scheduleExpiry() {
  clearTimeout(expiryTimer);
  // A pause that has just run out but still reads as off is retried every few seconds for a bit.
  const waits = piholes().filter((p) => p.blocking_until && p.blocking !== "enabled").map((p) => {
    const left = remaining(p.blocking_until);
    return left > 0 ? left + 4 : remaining(p.blocking_until + 30) > 0 ? 3 : null;
  }).filter((x) => x != null);
  if (waits.length) expiryTimer = setTimeout(forceTick, Math.min(...waits) * 1000);
}

setInterval(() => {
  $$("[data-until]").forEach((n) => (n.textContent = countdown(remaining(Number(n.dataset.until)))));
}, 1000);

async function go() {
  const page = (location.hash.slice(1) || "overview").split(/[/?]/)[0];
  const fn = pages[page] || overview;
  cleanup();
  state.gen++;
  state.page = page in pages ? page : "overview";
  $$("#nav button").forEach((b) => b.classList.toggle("active", b.dataset.page === state.page));
  const el = $("#page");
  el.onclick = el.onchange = null; // drop the previous page's handlers
  try {
    await fn(el);
  } catch (e) {
    el.innerHTML = `<div class="banner bad">Couldn't load this page: ${esc(e.message)}</div>`;
  }
}

async function refreshStatus() {
  try {
    state.status = await api("/api/status");
    state.statusAt = Date.now();
  } catch (e) {
    $("#updated").textContent = `twinhole unreachable: ${e.message}`;
    return;
  }
  const s = state.status;
  // Update notices are sent to ntfy but aren't problems: the Versions row already shows them.
  s.alerts = s.alerts.filter((a) => !a.key.endsWith(":update"));
  $("#mode").innerHTML = s.writes ? "" : `<span class="pill">Read-only</span>`;
  $("#updated").textContent = `Checked ${fmt.time(Math.max(...s.piholes.map((p) => p.checked || 0)) || s.now)}`;
  const navOverview = $('#nav [data-page="overview"]');
  navOverview.innerHTML = "Overview" + (s.alerts.length ? `<span class="count">${s.alerts.length}</span>` : "");
  const navSync = $('#nav [data-page="sync"]');
  navSync.innerHTML = "Sync" + (s.sync.count ? `<span class="count" style="background:var(--warn)">${s.sync.count}</span>` : "");
  scheduleExpiry();
}

document.addEventListener("click", (e) => {
  const nav = e.target.closest("#nav button");
  if (nav) location.hash = nav.dataset.page;
});
window.addEventListener("hashchange", go);

// ---------- overview -------------------------------------------------------------

// What's wrong with a Pi-hole, in a few words each, worst first. Empty when it's healthy.
const ALERT_REASONS = { gravity: "blocklists are stale", update: null, api: null, dns4: null, dns6: null, blocking: null, recursion: null, dnssec: null,
  temp: "running hot", disk: "disk nearly full", lists: "an adlist isn't working", "lists-cached": "an adlist couldn't be downloaded" };
function health(p) {
  if (p.api.ok === null) return ["unknown", "Checking…", []];
  const r = p.resolver || {};
  const bad = [], warn = [];
  if (!p.api.ok) bad.push("API not answering");
  if (p.dns.v4 && !p.dns.v4.ok) bad.push("DNS (IPv4) failing");
  if (p.dns.v6 && !p.dns.v6.ok) warn.push("DNS (IPv6) failing");
  if (p.api.ok && p.blocking && p.blocking !== "enabled") warn.push(p.blocking_until ? "blocking paused" : `blocking ${p.blocking}`);
  if (r.recursion?.ok === false) warn.push("can't resolve new names");
  if (r.dnssec?.ok === false) warn.push("not validating DNSSEC");
  for (const a of state.status.alerts.filter((a) => a.key.startsWith(p.id + ":"))) {
    const kind = a.key.slice(p.id.length + 1);
    const reason = kind in ALERT_REASONS ? ALERT_REASONS[kind] : a.title.replace(p.name, "").trim();
    if (reason && !warn.includes(reason)) warn.push(reason);
  }
  if (p.maintenance) return ["unknown", "Maintenance", [...bad, ...warn]];
  if (bad.length) return ["bad", "Not working", [...bad, ...warn]];
  if (warn.length) return ["warn", "Needs attention", warn];
  return ["ok", "Healthy", []];
}

function dnsCell(r) {
  if (!r) return `<span class="muted">not checked (no IPv6 address)</span>`;
  if (r.ok) return `<span class="dot ok"></span>${r.ms} ms <span class="muted mono">${esc(r.server)}</span>`;
  return `<span class="dot bad"></span>${esc(r.error)} <span class="muted mono">${esc(r.server)}</span>`;
}

function upstreamCell(p) {
  const ups = p.resolver?.upstreams;
  if (!ups) return `<span class="muted">–</span>`;
  if (!ups.length) return `<span class="muted">none used yet</span>`;
  const s = p.summary || {};
  const forwarded = s.forwarded || 0;
  return ups.map((u) => `<span class="mono">${esc(u.server)}</span> · ${u.ms} ms avg${ups.length > 1 && forwarded ? ` · ${fmt.pct((100 * u.count) / forwarded)}` : ""}`).join("<br>");
}

function cacheCell(p) {
  const s = p.summary || {};
  const answered = (s.cached || 0) + (s.forwarded || 0);
  if (!answered) return `<span class="muted">–</span>`;
  return `${fmt.pct((100 * s.cached) / answered)} of lookups answered from cache`;
}

function recursionCell(p) {
  const r = p.resolver?.recursion;
  if (!r) return `<span class="muted">not checked yet</span>`;
  const when = `<span class="muted">checked ${fmt.ago(r.checked)}</span>`;
  return r.ok ? `<span class="dot ok"></span>resolving new names${r.ms != null ? ` · ${r.ms} ms` : ""} ${when}`
    : `<span class="dot bad"></span>${esc(r.error || "failing")} ${when}`;
}

function dnssecCell(p) {
  const d = p.resolver?.dnssec;
  if (!d) return `<span class="muted">not checked yet</span>`;
  const dot = d.ok === true ? "ok" : d.ok === false ? "bad" : "unknown";
  return `<span class="dot ${dot}"></span>${esc(d.detail || "unknown")} <span class="muted">checked ${fmt.ago(d.checked)}</span>`;
}

function uptimeCell(p) {
  const r = p.reliability || {};
  if (r.uptime_pct == null) return `<span class="muted">not measured yet</span>`;
  const partial = r.since && state.status.now - r.since < 29 * 86400;
  const dot = r.uptime_pct >= 99.9 ? "ok" : r.uptime_pct >= 99 ? "warn" : "bad";
  return `<span class="dot ${dot}"></span>${r.uptime_pct.toFixed(r.uptime_pct === 100 ? 0 : 2)}% <span class="muted">${partial ? `since ${new Date(r.since * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short" })}` : "last 30 days"}</span>`;
}

function outageCell(p) {
  const now = state.status.alerts.find((a) => ["api", "dns4", "dns6", "recursion"].some((k) => a.key === `${p.id}:${k}`));
  if (now) return `<span class="dot bad"></span>now: ${esc(now.title)} <span class="muted">since ${fmt.dateTime(now.since)}</span>`;
  const o = p.reliability?.last_outage;
  if (!o) return `<span class="muted">none recorded</span>`;
  return `${fmt.dateTime(o.since)}, ${duration(o.until - o.since)} <span class="muted">${esc(o.title)}</span>`;
}

function duration(s) {
  if (s < 120) return `${Math.round(s)} s`;
  if (s < 7200) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
  return `${Math.round(s / 86400)} days`;
}

// "v6.5.1" -> [6, 5, 1]; null when there's no number in it.
function verParts(v) {
  const m = String(v || "").match(/\d+(\.\d+)*/);
  return m ? m[0].split(".").map(Number) : null;
}
// Negative when a is older than b, 0 when equal or not comparable.
function cmpVer(a, b) {
  const x = verParts(a), y = verParts(b);
  if (!x || !y) return 0;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d;
  }
  return 0;
}
// Only the older of two different versions is marked, so the up-to-date one doesn't look wrong.
function versionText(text, mine, theirs, outdated) {
  const older = outdated || (theirs && cmpVer(mine, theirs) < 0);
  const title = older ? (theirs && cmpVer(mine, theirs) < 0 ? `Older than the other Pi-hole's ${theirs}` : "An update is available")
    : theirs && mine !== theirs ? `The other Pi-hole has ${theirs}` : "";
  return `<span title="${esc(title)}" class="${older ? "outdated" : ""}">${esc(text)}</span>`;
}

function versionsCell(p, other) {
  if (!p.versions) return `<span class="muted">–</span>`;
  const parts = ["core", "web", "ftl"].map((k) => {
    const v = p.versions[k];
    return versionText(`${k === "ftl" ? "FTL" : k[0].toUpperCase() + k.slice(1)} ${v.local || "?"}`, v.local, other?.versions?.[k]?.local, v.update);
  });
  const updates = ["core", "web", "ftl"].filter((k) => p.versions[k].update);
  return parts.join(" · ") + (updates.length ? ` <span class="pill warn" title="${esc(updates.map((k) => `${k}: ${p.versions[k].remote}`).join(", "))}">update available</span>` : "");
}

function resolverVersionCell(p, other) {
  const v = p.resolver?.version;
  if (!v) return `<span class="muted">–</span>`;
  if (!v.version) {
    return `<span class="muted" title="twinhole asks ${esc(v.server)} for its version. Unbound has to listen on the Pi-hole's LAN address and allow twinhole's address; see the README.">not readable (${esc(v.error || "no answer")})</span>`;
  }
  const update = v.update ? ` <span class="pill warn" title="${esc(`Latest Unbound release: ${v.latest}`)}">update available</span>` : "";
  return `${versionText(v.name ? `${v.name} ${v.version}` : v.version, v.version, other?.resolver?.version?.version, v.update)}${update} <span class="muted mono">${esc(v.server)}</span>`;
}

function gravityCell(p) {
  const g = p.gravity || {};
  if (!g.last_update) return "–";
  const stale = (state.status.now - g.last_update) / 86400 > 8;
  return `<span class="dot ${stale ? "warn" : "ok"}"></span>updated ${fmt.ago(g.last_update)} · ${fmt.num(g.domains_being_blocked)} domains`;
}

const LIST_PROBLEMS = {
  unavailable: "couldn't be downloaded, and there's no earlier copy",
  empty: "has no domains in it",
  cached: "couldn't be downloaded, so it's using the last copy",
};
function adlistsCell(p) {
  const l = p.lists;
  if (!l) return `<span class="muted">not checked yet</span>`;
  if (!l.enabled) return `<span class="muted">none enabled</span>`;
  if (!l.problems.length) return `<span class="dot ok"></span>${l.enabled} enabled, all working`;
  return `<span class="dot warn"></span>${l.problems.length} of ${l.enabled} need${l.problems.length === 1 ? "s" : ""} a look
    <ul class="list-problems">${l.problems.map((x) => `<li><span title="${esc(x.address)}">${esc(x.name)}</span> <span class="muted">${LIST_PROBLEMS[x.problem]}</span></li>`).join("")}</ul>`;
}

function hardwareCell(p) {
  const h = p.hardware;
  if (!h) return `<span class="muted">not read yet</span>`;
  const parts = [
    h.temp != null && `<span class="${h.hot ? "warn-text" : ""}">${Math.round(h.temp)} °C</span>`,
    h.load_pct != null && `<span title="5-minute average; 100% means every CPU core is busy">load ${Math.round(h.load_pct)}%</span>`,
    h.memory_pct != null && `memory ${Math.round(h.memory_pct)}%`,
    h.uptime != null && `up ${duration(h.uptime)}`,
  ].filter(Boolean);
  const disk = h.disk_warning ? `<br><span class="warn-text">${esc(h.disk_warning)}</span>` : "";
  return `<span class="dot ${h.hot || h.disk_warning ? "warn" : "ok"}"></span>${parts.join(" · ")}${disk}`;
}

// Silence a Pi-hole's alerts while you work on it, or show how long is left.
function maintenanceRow(p) {
  const off = writesOff() ? "disabled title='Read-only mode'" : "";
  const btn = (v, label) => `<button class="btn small" data-maint="${v}" data-role="${esc(p.role)}" ${off}>${label}</button>`;
  const m = p.maintenance;
  if (!m) {
    return `<div class="maint"><span class="muted" title="Silences this Pi-hole's alerts while you update or restart it, and leaves the downtime out of its uptime">Maintenance</span>
      ${btn("30", "30 min")}${btn("60", "1 hour")}${btn("open", "Until I end it")}</div>`;
  }
  return `<div class="maint on"><span><b>Alerts silenced</b> ${m.until ? `for <span data-until="${m.until}">${countdown(remaining(m.until))}</span>, or until it's been back up for 5 min` : `since ${fmt.dateTime(m.since)}, until you end it`}</span>
    ${btn("off", "End maintenance")}</div>`;
}

async function setMaintenance(v, target) {
  const body = v === "off" ? { target, on: false } : v === "open" ? { target } : { target, minutes: Number(v) };
  const name = piholes().find((p) => p.role === target)?.name || target;
  try {
    await api("/api/actions/maintenance", { body });
    toast(v === "off" ? `Maintenance ended on ${name}` : `Alerts for ${name} are silenced`);
  } catch (err) { toast(err.message, true); }
  forceTick();
}

function piholeCard(p, other) {
  const [level, label, reasons] = health(p);
  const s = p.summary || {};
  return `
  <section class="card pihole-card" id="card-${esc(p.role)}" style="--c:${p.role === "secondary" ? "var(--c-sec)" : "var(--c-main)"}">
    <div class="title">
      <h2>${esc(p.name)}</h2>
      <span class="pill">${p.role}</span>
      <span class="pill ${level}" style="margin-left:auto"><span class="dot ${level}"></span>${label}</span>
    </div>
    ${reasons.length ? `<div class="reasons ${level}">${esc(reasons.join(" · "))}</div>` : ""}
    <div class="small muted"><a href="${esc(p.url)}/admin/" target="_blank" rel="noopener">${esc(p.url)}</a></div>
    <div class="stats">
      <div class="stat"><b>${fmt.num(s.total)}</b><span>queries (24h)</span></div>
      <div class="stat"><b>${fmt.pct(s.percent_blocked)}</b><span>blocked</span></div>
      <div class="stat"><b>${fmt.num(s.clients_active)}</b><span title="Devices that queried this Pi-hole in the last 24 hours, each counted once however many addresses it uses">active devices</span></div>
    </div>
    <dl class="kv">
      <dt>Uptime</dt><dd>${uptimeCell(p)}</dd>
      <dt>Last outage</dt><dd>${outageCell(p)}</dd>
      <dt>API</dt><dd>${p.api.ok === null ? "–" : p.api.ok ? `<span class="dot ok"></span>answering` : `<span class="dot bad"></span>${esc(p.api.error)}`}</dd>
      <dt>DNS (IPv4)</dt><dd>${dnsCell(p.dns.v4)}</dd>
      <dt>DNS (IPv6)</dt><dd>${dnsCell(p.dns.v6)}</dd>
      <dt>Upstream</dt><dd>${upstreamCell(p)}</dd>
      <dt>Recursion</dt><dd>${recursionCell(p)}</dd>
      <dt>DNSSEC</dt><dd>${dnssecCell(p)}</dd>
      <dt>Cache</dt><dd>${cacheCell(p)}</dd>
      <dt>Blocking</dt><dd>${blockingCell(p)}</dd>
      <dt>Gravity</dt><dd>${gravityCell(p)}</dd>
      <dt>Adlists</dt><dd>${adlistsCell(p)}</dd>
      <dt>Hardware</dt><dd>${hardwareCell(p)}</dd>
      <dt>Versions</dt><dd>${versionsCell(p, other)}</dd>
      <dt>Resolver</dt><dd>${resolverVersionCell(p, other)}</dd>
    </dl>
    ${maintenanceRow(p)}
  </section>`;
}

// Pause or turn blocking back on, from the Overview or the Actions page.
async function setBlocking(v, target) {
  const body = v === "on" ? { target, enabled: true } : v === "off" ? { target, enabled: false } : { target, enabled: false, minutes: Number(v) };
  try {
    const r = await api("/api/actions/blocking", { body });
    const failed = r.results.filter((x) => !x.ok);
    failed.length ? toast(failed.map((x) => x.error).join(" · "), true)
      : toast(v === "on" ? "Blocking is on" : v === "off" ? "Blocking is off" : `Blocking paused for ${v < 60 ? `${v} min` : "1 hour"}`);
  } catch (err) { toast(err.message, true); }
  forceTick();
}

// The top of the Overview: both Pi-holes at a glance, and blocking controls.
function statusStrip(s) {
  const off = writesOff() ? "disabled title='Read-only mode'" : "";
  const who = s.piholes.map((p) => {
    const [level, label, reasons] = health(p);
    return `<a class="who" href="#card-${esc(p.role)}" data-jump="card-${esc(p.role)}"><span class="dot ${level}"></span><b>${esc(p.name)}</b> <span class="${level === "ok" || level === "unknown" ? "muted" : `${level}-text`}">${p.maintenance ? "maintenance" + (reasons.length ? ": " : "") : ""}${esc(p.maintenance && !reasons.length ? "" : reasons[0] ? (reasons.length > 1 ? `${reasons[0]} +${reasons.length - 1}` : reasons[0]) : label)}</span></a>`;
  }).join("");
  const paused = s.piholes.filter((p) => p.blocking && p.blocking !== "enabled");
  const left = Math.max(0, ...paused.map((p) => remaining(p.blocking_until)));
  const blocking = !paused.length
    ? `<span class="muted">Blocking on</span>
       <button class="btn small" data-block="5" ${off}>Pause 5 min</button>
       <button class="btn small" data-block="30" ${off}>30 min</button>
       <button class="btn small" data-block="60" ${off}>1 hour</button>`
    : `<span class="warn-text">Blocking ${paused.length === s.piholes.length ? "off" : `off on ${esc(paused.map((p) => p.name).join(", "))}`}${left ? `, back in <span data-until="${Math.max(...paused.map((p) => p.blocking_until || 0))}">${countdown(left)}</span>` : ""}</span>
       <button class="btn small primary" data-block="on" ${off}>Turn blocking on</button>`;
  const unsent = s.unsent_alerts ? `<div class="small warn-text">${s.unsent_alerts} alert${s.unsent_alerts > 1 ? "s" : ""} couldn't be sent to ntfy yet; twinhole keeps trying.</div>` : "";
  const hb = s.heartbeat?.enabled && s.heartbeat.error ? `<div class="small warn-text">Heartbeat failing: ${esc(s.heartbeat.error)}</div>` : "";
  return `<section class="card strip" id="ov-strip"><div class="strip-who">${who}</div><div class="strip-block">${blocking}</div>${unsent}${hb}</section>`;
}

function alertsBanner(s) {
  if (!s.alerts.length) return `<div id="ov-alerts"></div>`;
  return `<div id="ov-alerts" class="banner bad"><b>${s.alerts.length} active alert${s.alerts.length > 1 ? "s" : ""}</b><ul>${s.alerts.map((a) => `<li><b>${esc(a.title)}</b> – ${esc(a.detail)} <span class="muted">(since ${fmt.dateTime(a.since)})</span></li>`).join("")}</ul></div>`;
}

function syncCard(s, m, sec, events) {
  const sync = s.sync;
  const syncText = sync.error ? `<span class="dot bad"></span>Couldn't compare: ${esc(sync.error)}`
    : !sync.checked ? `<span class="muted">Not checked yet</span>`
    : sync.auto?.held ? `<span class="dot bad"></span>Auto-sync waiting for you: ${esc(sync.summary)}`
    : sync.count ? `<span class="dot warn"></span>${esc(sync.summary)}` : `<span class="dot ok"></span>In sync`;
  return `
    <section class="card" id="ov-sync">
      <div class="card-head"><h2>Sync</h2><div class="right"><a href="#sync">Review →</a></div></div>
      <p style="display:flex;gap:8px;align-items:center;margin:0 0 6px">${syncText}</p>
      <p class="small muted" style="margin:0">${esc(sec.name)} mirrors ${esc(m.name)}${sync.auto?.enabled && !sync.auto.cluster?.length ? ", synced automatically" : ""}. Checked ${fmt.ago(sync.checked)}.</p>
      <p style="display:flex;gap:8px;align-items:center;margin:10px 0 0">${settingsText(s.settings)}</p>
      <h3 style="margin-top:18px">Recent events</h3>
      ${eventsList(events.slice(0, 8))}
    </section>`;
}

function settingsText(st) {
  if (!st || !st.checked) return `<span class="muted">Settings not compared yet</span>`;
  if (st.error && !st.differences) return `<span class="dot bad"></span>Couldn't compare settings: ${esc(st.error)}`;
  return st.differences ? `<span class="dot warn"></span><a href="#sync">${st.differences} setting${st.differences > 1 ? "s" : ""} differ between the Pi-holes</a>`
    : `<span class="dot ok"></span>Settings match`;
}

// Replace an element (found by the id in `html`) only when its content changed, so a
// refresh doesn't disturb what you're looking at or reading.
const drawn = new Map(); // element id -> the HTML last put there
function patch(html) {
  const id = html.match(/id="([^"]+)"/)[1];
  const node = document.getElementById(id);
  if (node && drawn.get(id) !== html) {
    node.outerHTML = html;
    drawn.set(id, html);
  }
}

async function overview(el) {
  const here = alive();
  const s = state.status;
  if (!s) return;
  let dayAt = 0;
  drawn.clear();
  el.innerHTML = `
    <div id="ov-strip"></div>
    <div id="ov-alerts"></div>
    ${lookupForm("ov-lookup", "", true)}
    <div class="grid cols-2"><section id="card-main"></section><section id="card-secondary"></section></div>
    <div class="grid cols-2">
      <section class="card fill" id="day-card">
        <div class="card-head"><h2>Last 24 hours</h2><span class="muted small">both Pi-holes</span><div class="right"><a href="#history">History →</a></div></div>
        <p class="empty">Loading…</p>
      </section>
      <section id="ov-sync"></section>
    </div>`;
  const draw = async () => {
    const s = state.status;
    if (!s) return;
    const [m, sec] = s.piholes;
    const events = await api("/api/events?limit=25");
    if (!here()) return;
    patch(statusStrip(s));
    patch(alertsBanner(s));
    patch(piholeCard(m, sec));
    patch(piholeCard(sec, m));
    patch(syncCard(s, m, sec, events));
    // The 24-hour totals move every 10 minutes, so they're fetched less often than the status.
    if (Date.now() - dayAt > 60000) {
      const [hist, top] = await Promise.all([api("/api/history?range=24h"), api("/api/top?days=1&limit=5")]);
      if (!here()) return;
      dayAt = Date.now();
      dayCard($("#day-card"), hist, top);
    }
  };
  lookupSubmit($("#ov-lookup"));
  el.onclick = (e) => {
    const b = e.target.closest("[data-block]");
    if (b) { b.disabled = true; return setBlocking(b.dataset.block, "both"); }
    const mt = e.target.closest("[data-maint]");
    if (mt) { mt.disabled = true; return setMaintenance(mt.dataset.maint, mt.dataset.role); }
    const j = e.target.closest("[data-jump]");
    if (j) { e.preventDefault(); document.getElementById(j.dataset.jump)?.scrollIntoView({ behavior: "smooth" }); }
  };
  await draw();
  live(draw);
}

function dayStats(hist) {
  const byT = new Map();
  let total = 0, blocked = 0;
  for (const p of hist.piholes) {
    for (const x of p.points) {
      total += x.total;
      blocked += x.blocked;
      byT.set(x.t, (byT.get(x.t) || 0) + x.total);
    }
  }
  let peak = null;
  for (const [t, n] of byT) if (!peak || n > peak.n) peak = { t, n };
  const hourly = byT.size ? Math.round(total / (byT.size * hist.step / 3600)) : null;
  return `
      <div class="stat"><b>${fmt.num(total)}</b><span>queries</span></div>
      <div class="stat"><b>${fmt.num(blocked)}</b><span>blocked (${total ? fmt.pct((100 * blocked) / total) : "–"})</span></div>
      <div class="stat"><b>${fmt.num(hourly)}</b><span>per hour, average</span></div>
      <div class="stat"><b>${peak ? fmt.num(peak.n) : "–"}</b><span>peak 10 min${peak ? `, ${new Date(peak.t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}` : ""}</span></div>`;
}

function dayTops(top) {
  return `
    <h3 style="margin-top:16px">Yesterday's top <span class="muted small" style="text-transform:none;letter-spacing:0;font-weight:400">${esc(top.last_day)}</span></h3>
    <div class="grid cols-2">
      <div>${topTable(top.blocked, "Blocked domain")}</div>
      <div>${topTable(top.clients, "Client", true)}</div>
    </div>`;
}

// Draws the 24-hour card the first time, then only updates its numbers and chart data.
function dayCard(card, hist, top) {
  const chart = state.charts.find((c) => c.canvas && card.contains(c.canvas));
  if (chart) {
    $(".stats", card).innerHTML = dayStats(hist);
    const tops = dayTops(top);
    if (drawn.get("day-tops") !== tops) { $(".tops", card).innerHTML = tops; drawn.set("day-tops", tops); }
    chart.data.datasets = historyDatasets(hist, true);
    chart.options.scales.x = timeAxis(hist, true);
    chart.update("none");
    return;
  }
  const swatch = (color, dashed) => `<i class="swatch${dashed ? " dashed" : ""}" style="--c:${color}"></i>`;
  card.innerHTML = `
    <div class="card-head"><h2>Last 24 hours</h2><span class="muted small">both Pi-holes</span><div class="right"><a href="#history">History →</a></div></div>
    <div class="stats cols-4">${dayStats(hist)}</div>
    <div class="chart-box grow"><canvas></canvas></div>
    <div class="legend">
      ${hist.piholes.map((p) => `<span>${swatch(colorFor(p.id))}${esc(byId(p.id)?.name || p.name)}</span>`).join("")}
      <span class="muted">${swatch("var(--muted)")}all queries</span>
      <span class="muted">${swatch("var(--muted)", true)}blocked</span>
    </div>
    <div class="tops">${dayTops(top)}</div>`;
  drawn.set("day-tops", dayTops(top));
  historyChart($("canvas", card), hist, { compact: true });
}

function eventsList(events) {
  if (!events.length) return `<p class="empty">Nothing yet</p>`;
  const icon = { alert: "bad", recovered: "ok", sync: "warn", action: "unknown", info: "unknown" };
  return `<ul class="events">${events.map((e) => `
    <li><time>${fmt.dateTime(e.ts)}</time><span><span class="dot ${icon[e.kind] || "unknown"}"></span> ${esc(e.message)}${e.detail
      ? `<details><summary>${e.detail.split("\n").length} item${e.detail.split("\n").length > 1 ? "s" : ""}</summary><div class="small detail">${esc(e.detail).replace(/\n/g, "<br>")}</div></details>` : ""}</span></li>`).join("")}</ul>`;
}

// ---------- history ----------------------------------------------------------------

// The x axis both history charts share: ticks on whole local hours (24h) or local
// midnights (7d) instead of wherever the data happens to start.
function timeAxis(hist, compact = false) {
  const daily = hist.step >= 86400;
  const tickHours = hist.range === "24h" ? (compact ? 4 : 3) : hist.range === "7d" ? 24 : null;
  const now = Date.now();
  const bounds = hist.range === "24h" ? { min: now - 86400000, max: now } : {};
  const alignedTicks = (axis) => {
    const t = new Date(axis.min);
    t.setMinutes(0, 0, 0);
    if (tickHours === 24) t.setHours(0);
    else t.setHours(Math.ceil(t.getHours() / tickHours) * tickHours);
    const ticks = [];
    for (; t.getTime() <= axis.max; t.setHours(t.getHours() + tickHours)) if (t.getTime() >= axis.min) ticks.push({ value: t.getTime() });
    axis.ticks = ticks;
  };
  const tickFmt = (v) => {
    const d = new Date(v);
    return daily || hist.range === "30d" ? d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })
      : hist.range === "7d" ? d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric" })
      : d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  };
  return {
    type: "linear", ...bounds,
    ...(tickHours ? { afterBuildTicks: alignedTicks } : {}),
    ticks: { callback: tickFmt, color: css("--muted"), maxRotation: 0, ...(tickHours ? { autoSkip: false } : { maxTicksLimit: compact ? 6 : 10 }) },
    grid: { color: css("--line") },
  };
}

function bucketTitle(hist, x) {
  const d = new Date(x);
  if (hist.step >= 86400) return d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric" });
  const end = new Date(d.getTime() + hist.step * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  return `${d.toLocaleString("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}–${end}`;
}

function latencyChart(canvas, hist) {
  if (typeof Chart === "undefined") return;
  const datasets = [];
  for (const p of hist.piholes) {
    const color = colorFor(p.id);
    const name = byId(p.id)?.name || p.id;
    datasets.push({ label: `${name} – DNS check`, data: p.latency.map((x) => ({ x: x.t * 1000, y: x.dns_ms })), borderColor: color, borderWidth: 1.6, pointRadius: 0, tension: 0.25, spanGaps: false });
    datasets.push({ label: `${name} – new names`, data: p.latency.map((x) => ({ x: x.t * 1000, y: x.rec_ms })), borderColor: color, borderDash: [4, 3], borderWidth: 1.4, pointRadius: p.latency.length < 60 ? 2 : 0, tension: 0.25, spanGaps: true });
  }
  const grid = css("--line"), text = css("--muted");
  state.charts.push(new Chart(canvas, {
    type: "line",
    data: { datasets },
    options: {
      animation: false,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        x: timeAxis(hist),
        y: { beginAtZero: true, ticks: { color: text, maxTicksLimit: 6, callback: (v) => `${v} ms` }, grid: { color: grid } },
      },
      plugins: {
        legend: { labels: { color: text, boxWidth: 14 } },
        tooltip: { callbacks: { title: (items) => bucketTitle(hist, items[0].parsed.x), label: (item) => ` ${item.dataset.label}: ${item.parsed.y} ms` } },
      },
    },
  }));
}

function historyDatasets(hist, compact) {
  const datasets = [];
  for (const p of hist.piholes) {
    const color = colorFor(p.id);
    const name = byId(p.id)?.name || p.id;
    datasets.push({ label: `${name} – queries`, kind: "total", data: p.points.map((x) => ({ x: x.t * 1000, y: x.total })), borderColor: color, backgroundColor: color + "22", fill: !compact, borderWidth: 1.6, pointRadius: 0, tension: 0.25 });
    datasets.push({ label: `${name} – blocked`, kind: "blocked", data: p.points.map((x) => ({ x: x.t * 1000, y: x.blocked })), borderColor: color, borderDash: [4, 3], borderWidth: 1.4, pointRadius: 0, tension: 0.25 });
  }
  return datasets;
}

function historyChart(canvas, hist, { compact = false } = {}) {
  if (typeof Chart === "undefined") {
    canvas.parentElement.innerHTML = `<p class="empty">Chart library missing (static/vendor/chart.umd.min.js)</p>`;
    return;
  }
  const datasets = historyDatasets(hist, compact);
  const grid = css("--line"), text = css("--muted");
  const chart = new Chart(canvas, {
    type: "line",
    data: { datasets },
    options: {
      animation: false,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        x: timeAxis(hist, compact),
        y: { beginAtZero: true, ticks: { color: text, maxTicksLimit: compact ? 5 : 8, callback: (v) => fmt.num(v) }, grid: { color: grid } },
      },
      plugins: {
        legend: { display: !compact, labels: { color: text, boxWidth: 14 } },
        tooltip: {
          callbacks: {
            title: (items) => bucketTitle(hist, items[0].parsed.x),
            label: (item) => ` ${item.dataset.label}: ${fmt.num(item.parsed.y)}`,
            footer: (items) => {
              const sum = (kind) => items.filter((i) => i.dataset.kind === kind).reduce((a, i) => a + i.parsed.y, 0);
              const total = sum("total");
              return total ? `${fmt.pct((100 * sum("blocked")) / total)} blocked` : "";
            },
          },
        },
      },
    },
  });
  state.charts.push(chart);
}

function seg(name, options, current) {
  return `<div class="seg" data-seg="${name}">${options.map(([v, l]) => `<button data-v="${esc(v)}" class="${String(v) === String(current) ? "active" : ""}">${esc(l)}</button>`).join("")}</div>`;
}

function lookupLink(domain, text = domain) {
  return `<a href="#lookup?domain=${encodeURIComponent(domain)}" title="Why is this blocked or allowed?">${esc(text)}</a>`;
}

function topTable(rows, label, showLabel = false) {
  if (!rows.length) return `<p class="empty">No data yet</p>`;
  const max = rows[0].count || 1;
  return `<table><thead><tr><th>${label}</th><th class="num">Queries</th></tr></thead><tbody>${rows.map((r) => `
    <tr><td class="break">${showLabel ? esc(r.item) : lookupLink(r.item)}${showLabel && r.label ? ` <span class="muted">${esc(r.label)}</span>` : ""}
      <div style="height:3px;background:var(--accent);opacity:.35;border-radius:2px;margin-top:3px;width:${(100 * r.count) / max}%"></div></td>
    <td class="num">${fmt.num(r.count)}</td></tr>`).join("")}</tbody></table>`;
}

async function history(el) {
  const ranges = [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"], ["1y", "1 year"], ["all", "All"]];
  const pihOptions = [["", "Both"], ...piholes().map((p) => [p.id, p.name])];
  const [hist, top] = await Promise.all([
    api(`/api/history?range=${state.historyRange}`),
    api(`/api/top?days=${state.topDays}${state.topPihole ? `&pihole=${encodeURIComponent(state.topPihole)}` : ""}`),
  ]);
  el.innerHTML = `
    <section class="card">
      <div class="card-head"><h2>Queries and blocked</h2><div class="right">${seg("range", ranges, state.historyRange)}</div></div>
      <div class="chart-box"><canvas id="hist"></canvas></div>
      <p class="small muted" style="margin:8px 0 0">Solid lines are all queries, dashed lines are blocked queries, in ${hist.step >= 86400 ? "daily" : hist.step >= 3600 ? `${hist.step / 3600}-hour` : "10-minute"} totals.</p>
    </section>
    <section class="card">
      <div class="card-head"><h2>DNS reply time</h2></div>
      ${hist.piholes.some((p) => p.latency.length) ? `<div class="chart-box"><canvas id="latency"></canvas></div>
      <p class="small muted" style="margin:8px 0 0">Average reply time of twinhole's own checks. Solid lines are the regular DNS check (usually answered from cache), dashed lines are lookups of new names, which go through the resolver behind each Pi-hole.</p>`
      : `<p class="empty">No checks recorded yet. Reply times appear here once twinhole has been running a while.</p>`}
    </section>
    <section class="card">
      <div class="card-head"><h2>Top lists</h2>
        <span class="muted small">${esc(top.first_day)} to ${esc(top.last_day)}</span>
        <div class="right">${seg("topPihole", pihOptions, state.topPihole)} ${seg("topDays", [[1, "Yesterday"], [7, "7 days"], [30, "30 days"], [365, "1 year"]], state.topDays)}</div>
      </div>
      <div class="grid cols-3">
        <div><h3>Domains</h3>${topTable(top.domains, "Domain")}</div>
        <div><h3>Blocked domains</h3>${topTable(top.blocked, "Domain")}</div>
        <div><h3>Clients</h3>${topTable(top.clients, "Client", true)}</div>
      </div>
    </section>`;
  historyChart($("#hist"), hist);
  if ($("#latency")) latencyChart($("#latency"), hist);
  el.onclick = (e) => {
    const b = e.target.closest("[data-seg] button");
    if (!b) return;
    const name = b.closest("[data-seg]").dataset.seg;
    if (name === "range") state.historyRange = b.dataset.v;
    if (name === "topDays") state.topDays = Number(b.dataset.v);
    if (name === "topPihole") state.topPihole = b.dataset.v;
    go();
  };
  live(go, 60000);
}

// ---------- query log --------------------------------------------------------------

// #queries?client=ip1,ip2&name=Phone narrows the log to one device's addresses
function hashParams() {
  const h = location.hash;
  return new URLSearchParams(h.includes("?") ? h.slice(h.indexOf("?") + 1) : "");
}

async function queries(el) {
  const here = alive();
  const f = state.queryFilter;
  const params = hashParams();
  const clients = (params.get("client") || "").split(",").filter(Boolean);
  const device = params.get("name") || clients[0];
  el.innerHTML = `
    <section class="card">
      <div class="card-head"><h2>Query log</h2><span class="muted small" id="qcount"></span>
        <div class="right">
          ${clients.length ? `<span class="pill main" title="${esc(clients.join("\n"))}">Device: ${esc(device)} <a href="#queries" class="clear" title="Show all devices">×</a></span>` : ""}
          <input type="search" id="qtext" placeholder="Filter domain or client" value="${esc(f.text)}">
          <select id="qstatus"><option value="all">All</option><option value="blocked">Blocked</option><option value="allowed">Allowed</option></select>
          <select id="qpihole"><option value="">Both Pi-holes</option>${piholes().map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}</select>
          <button class="btn" id="qreload">Reload</button>
        </div>
      </div>
      <div id="qerrors"></div>
      <div class="table-wrap" id="qtable"><p class="empty">Loading…</p></div>
    </section>`;
  $("#qstatus").value = f.status;
  $("#qpihole").value = f.pihole;
  const load = async () => {
    const fresh = await api("/api/queries" + (clients.length ? "?" + clients.map((c) => `client=${encodeURIComponent(c)}`).join("&") : ""));
    if (!here()) return;
    state.queries = fresh;
    $("#qerrors").innerHTML = state.queries.errors.map((e) => `<div class="banner warn">${esc(e)}</div>`).join("");
    draw();
  };
  const draw = () => {
    const text = f.text.toLowerCase();
    let rows = (state.queries?.queries || []).filter((q) => {
      const blocked = BLOCKED.has(q.status);
      if (f.status === "blocked" && !blocked) return false;
      if (f.status === "allowed" && blocked) return false;
      if (f.pihole && q.pihole !== f.pihole) return false;
      return !text || (q.domain || "").toLowerCase().includes(text) || (q.client || "").includes(text) || (q.client_name || "").toLowerCase().includes(text);
    });
    $("#qcount").textContent = `${rows.length} of ${state.queries?.queries.length || 0} recent queries${clients.length ? ` from ${device}` : ""}`;
    if (!rows.length) { $("#qtable").innerHTML = `<p class="empty">No matching queries</p>`; return; }
    const more = rows.length - shown;
    rows = rows.slice(0, shown);
    const off = writesOff() ? "disabled title='Read-only mode'" : "";
    $("#qtable").innerHTML = `<table class="qlog"><thead><tr><th>Time</th><th>Pi-hole</th><th>Client</th><th>Domain</th><th>Type</th><th>Status</th><th class="num">Reply</th><th></th></tr></thead><tbody>${rows.map((q) => {
      const blocked = BLOCKED.has(q.status);
      return `<tr>
        <td class="mono q-time">${fmt.time(q.time)}</td><td class="q-pi">${chip(q.pihole)}</td>
        <td class="q-client">${esc(q.client_name || q.client)}${q.client_name ? `<div class="muted small mono">${esc(q.client)}</div>` : ""}</td>
        <td class="break q-domain">${esc(q.domain)}</td><td class="mono q-type">${esc(q.type)}</td>
        <td class="q-status"><span class="pill ${blocked ? "bad" : "ok"}">${esc((q.status || "").toLowerCase().replace(/_/g, " "))}</span></td>
        <td class="num mono q-reply">${q.reply_ms} ms</td>
        <td class="actions q-act"><a class="btn small" href="#lookup?domain=${encodeURIComponent(q.domain || "")}" title="Which rule blocks or allows this?">Why?</a> <button class="btn small" ${off} data-qact="${blocked ? "allow" : "deny"}" data-domain="${esc(q.domain)}">${blocked ? "Allow" : "Block"}</button></td>
      </tr>`;
    }).join("")}</tbody></table>${more > 0 ? `<p style="text-align:center"><button class="btn" id="qmore">Show ${Math.min(more, PAGE)} more</button></p>` : ""}`;
  };
  const PAGE = 100;
  let shown = PAGE;
  $("#qtext").oninput = (e) => { f.text = e.target.value; shown = PAGE; draw(); };
  $("#qstatus").onchange = (e) => { f.status = e.target.value; draw(); };
  $("#qpihole").onchange = (e) => { f.pihole = e.target.value; draw(); };
  $("#qreload").onclick = load;
  live(async () => {
    if ($("#qtable").matches(":hover")) return false;
    await load();
  });
  $("#qtable").onclick = async (e) => {
    if (e.target.id === "qmore") { shown += PAGE; return draw(); }
    const b = e.target.closest("[data-qact]");
    if (!b) return;
    const type = b.dataset.qact, domain = b.dataset.domain;
    if (!confirm(`${type === "deny" ? "Block" : "Allow"} ${domain} on both Pi-holes?`)) return;
    await edit({ resource: "domains", action: "add", key: [type, "exact", domain], comment: "Added from the twinhole query log" });
  };
  await load();
}

// ---------- lookup ------------------------------------------------------------------

// The "why is this blocked?" form, on the Overview (compact) and the Lookup page.
function lookupForm(id, value = "", compact = false) {
  return `<form class="${compact ? "card lookup-bar" : "inline lookup-form"}" id="${id}" autocomplete="off">
    ${compact ? `<label for="${id}-q">Why is a domain blocked?</label>` : ""}
    <input type="search" id="${id}-q" name="domain" required placeholder="ads.example.com or a web address" value="${esc(value)}">
    <button class="btn ${compact ? "" : "primary"}" type="submit">Look up</button>
  </form>`;
}
function lookupSubmit(form) {
  form.onsubmit = (e) => {
    e.preventDefault();
    const d = form.elements.domain.value.trim();
    if (d) location.hash = `lookup?domain=${encodeURIComponent(d)}`;
  };
}

const VERDICT = {
  blocked: ["bad", "Blocked"],
  allowed: ["ok", "Allowed by a rule"],
  not_blocked: ["ok", "Not blocked"],
  mixed: ["warn", "Depends on the device's group"],
};

function ruleSource(r) {
  if (r.source === "adlist") {
    return `${r.action === "block" ? "Blocklist" : "Allowlist"} <span class="mono break">${esc(r.list)}</span>${r.comment ? ` <span class="muted">(${esc(r.comment)})</span>` : ""}`;
  }
  return `${r.source === "regex" ? "Regex" : "Exact"} ${r.action} rule${r.comment ? ` <span class="muted">(${esc(r.comment)})</span>` : ""}`;
}

function ruleShort(r) {
  if (r.source === "adlist") {
    return `${r.action === "block" ? "blocklist" : "allowlist"} <span class="mono break">${esc(r.list)}</span>${r.entry.startsWith("||") ? ` (entry <span class="mono">${esc(r.entry)}</span>)` : ""}`;
  }
  return `${r.source} ${r.action} rule${r.source === "regex" ? ` <span class="mono break">${esc(r.entry)}</span>` : ""}`;
}

function verdictLine(v, rules) {
  if (v.status === "mixed") {
    const by = (g) => (g.by == null ? "no rule matches" : `by the ${ruleShort(rules[g.by])}`);
    return `<ul class="small verdict-groups">${v.groups.map((g) => `<li><b>${esc(g.group)}</b>: ${esc(VERDICT[g.status][1].toLowerCase())}, ${by(g)}</li>`).join("")}</ul>`;
  }
  if (v.by == null) return `<p class="small muted">No rule, regex or adlist entry matches it, so Pi-hole looks it up as normal.</p>`;
  return `<p class="small">Decided by the ${ruleShort(rules[v.by])}.</p>`;
}

function lookupCard(v) {
  if (v.error) return `<section class="card"><div class="card-head"><h2>${esc(v.name)}</h2></div><div class="banner bad">Couldn't read it: ${esc(v.error)}</div></section>`;
  const [level, label] = VERDICT[v.verdict.status];
  const p = byId(v.id);
  const decided = new Set(v.verdict.groups.map((g) => g.by).filter((b) => b != null));
  return `<section class="card pihole-card" style="--c:${p?.role === "secondary" ? "var(--c-sec)" : "var(--c-main)"}">
    <div class="title"><h2>${esc(v.name)}</h2><span class="pill ${level}" style="margin-left:auto"><span class="dot ${level}"></span>${label}</span></div>
    ${verdictLine(v.verdict, v.rules)}
    ${v.rules.length ? `<h3 style="margin-top:14px">Matching rules, in the order Pi-hole checks them</h3>
    <ol class="rules">${v.rules.map((r, i) => `<li class="${r.active ? "" : "inactive"}">
        <div>${decided.has(i) ? `<span class="pill ${r.action === "block" ? "bad" : "ok"}">decides</span> ` : ""}${ruleSource(r)}${r.active ? "" : ` <span class="pill">${r.enabled ? "group off" : "disabled"}</span>`}</div>
        <div class="small muted">Entry <span class="mono break">${esc(r.entry)}</span> · ${r.groups.length > 1 ? "groups" : "group"} ${esc(r.groups.join(", ") || "none")}</div>
      </li>`).join("")}</ol>` : ""}
  </section>`;
}

function lookupActions(r) {
  const views = r.piholes.filter((v) => v.verdict);
  if (!views.length) return "";
  const statuses = views.map((v) => v.verdict.status);
  const off = writesOff() ? "disabled title='Read-only mode: set ALLOW_WRITES=true'" : "";
  const canAllow = statuses.some((s) => s === "blocked" || s === "mixed");
  const canBlock = statuses.some((s) => s !== "blocked");
  const help = canAllow
    ? "Allow removes an exact block rule for this domain, and adds an exact allow rule if a list or regex would still block it."
    : "Block adds an exact block rule, in place of any exact allow rule.";
  return `<div class="lookup-actions">
    ${canAllow ? `<button class="btn primary" data-lact="allow" ${off}>Allow on both Pi-holes</button>` : ""}
    ${canBlock ? `<button class="btn ${canAllow ? "" : "danger"}" data-lact="block" ${off}>Block on both Pi-holes</button>` : ""}
    <span class="small muted">${help} New rules go in the Default group.</span>
  </div>`;
}

function lookupSummary(r) {
  const views = r.piholes.filter((v) => v.verdict);
  if (!views.length) return `<div class="banner bad">Neither Pi-hole could be read.</div>`;
  const name = `<b class="mono">${esc(r.domain)}</b>`;
  if (!r.agree) {
    const does = { blocked: "blocks it", allowed: "allows it by a rule", not_blocked: "doesn't block it", mixed: "blocks it for some groups" };
    return `<div class="banner warn">The Pi-holes don't agree on ${name}: ${views.map((v) => `${esc(v.name)} ${does[v.verdict.status]}`).join(", ")}. Sync copies ${esc(r.piholes[0].name)}'s rules to ${esc(r.piholes[1].name)}, so check <a href="#sync">Sync</a> if this stays.</div>`;
  }
  const st = views[0].verdict.status;
  const where = views.length === r.piholes.length ? "on both Pi-holes" : `on ${esc(views[0].name)}`;
  const text = { blocked: "is blocked", allowed: "is allowed by a rule", not_blocked: "isn't blocked", mixed: "is blocked for some groups and not others" }[st];
  return `<div class="banner ${st === "blocked" ? "bad" : st === "mixed" ? "warn" : "info"}">${name} ${text} ${where}.</div>`;
}

function recentTable(rows, domain) {
  if (!rows.length) return `<p class="empty">No recent queries for ${esc(domain)} on either Pi-hole. Pi-hole keeps the last 24 hours in memory.</p>`;
  return `<div class="table-wrap"><table class="qlog recent"><thead><tr><th>Time</th><th>Pi-hole</th><th>Client</th><th>Type</th><th>Status</th></tr></thead><tbody>${rows.map((q) => {
    const blocked = BLOCKED.has(q.status);
    return `<tr><td class="mono q-time">${fmt.dateTime(q.time)}</td><td class="q-pi">${chip(q.pihole)}</td>
      <td class="q-client">${esc(q.client_name || q.client)}${q.client_name ? `<div class="muted small mono">${esc(q.client)}</div>` : ""}</td>
      <td class="mono q-type">${esc(q.type)}</td>
      <td class="q-status"><span class="pill ${blocked ? "bad" : "ok"}">${esc((q.status || "").toLowerCase().replace(/_/g, " "))}</span></td></tr>`;
  }).join("")}</tbody></table></div>`;
}

async function lookup(el) {
  const here = alive();
  const domain = hashParams().get("domain") || "";
  el.innerHTML = `
    <section class="card">
      <div class="card-head"><h2>Look up a domain</h2></div>
      ${lookupForm("lk-form", domain)}
      <p class="small muted" style="margin:8px 0 0">Shows every allow or block rule, regex and adlist entry on each Pi-hole that matches the domain (adlist entries like <span class="mono">||example.com^</span> cover its subdomains too), which one wins, and the domain's recent queries.</p>
    </section>
    <div id="lk-result">${domain ? `<section class="card"><p class="empty">Looking up ${esc(domain)}…</p></section>` : ""}</div>`;
  lookupSubmit($("#lk-form"));
  if (!domain) { $("#lk-form-q").focus(); return; }
  const show = (r, notes = []) => {
    $("#lk-result").innerHTML = `
      ${notes.map((n) => `<div class="banner warn">${esc(n)}</div>`).join("")}
      ${lookupSummary(r)}
      ${lookupActions(r)}
      <div class="grid cols-2">${r.piholes.map(lookupCard).join("")}</div>
      <section class="card"><div class="card-head"><h2>Recent queries</h2>
        <div class="right"><a href="#queries">Query log →</a></div></div>${recentTable(r.recent, r.domain)}</section>`;
  };
  let result;
  try {
    result = await api(`/api/lookup?domain=${encodeURIComponent(domain)}`);
  } catch (e) {
    if (here()) $("#lk-result").innerHTML = `<div class="banner bad">${esc(e.message)}</div>`;
    return;
  }
  if (!here()) return;
  show(result);
  $("#lk-result").onclick = async (e) => {
    const b = e.target.closest("[data-lact]");
    if (!b) return;
    $$("[data-lact]").forEach((x) => (x.disabled = true));
    b.textContent = b.dataset.lact === "allow" ? "Allowing…" : "Blocking…";
    try {
      const r = await api("/api/lookup", { body: { domain: result.domain, action: b.dataset.lact } });
      const failed = r.changes.flatMap((c) => c.results.filter((x) => !x.ok).map((x) => `${x.name}: ${x.error}`));
      if (failed.length) toast(failed.join(" · "), true);
      else if (!r.changes.length) toast("Nothing needed changing");
      else {
        const done = r.changes.map((c) => `${c.action === "delete" ? "removed" : "added"} ${c.label}`).join(", then ");
        toast(`${done[0].toUpperCase()}${done.slice(1)} on both Pi-holes`);
      }
      if (!here()) return;
      result = r.lookup;
      show(result, r.notes);
    } catch (err) {
      toast(err.message, true);
      if (here()) show(result);
    }
  };
}

// ---------- devices ------------------------------------------------------------------

function deviceGroups(d) {
  const exact = d.clients.find((c) => c.exact);
  if (exact) return `${esc(exact.groups.join(", ") || "none")}<div class="muted small mono">${esc(exact.client)}</div>`;
  const subnet = d.clients.find((c) => !c.exact);
  if (subnet) return `${esc(subnet.groups.join(", "))}<div class="muted small">via ${esc(subnet.client)}</div>`;
  return `<span class="muted">Default</span>`;
}

function deviceEditor(d, groups, pis) {
  const exact = d.clients.find((c) => c.exact);
  const ids = exact ? [[exact.client, exact.client]] : [
    ...(d.mac ? [[d.mac, `MAC ${d.mac} (recommended)`]] : []),
    ...d.ips.filter((ip) => !ip.includes(":")).map((ip) => [ip, `IP ${ip}`]),
    ...d.ips.filter((ip) => ip.includes(":") && !ip.startsWith("fe80")).slice(0, 3).map((ip) => [ip, `IP ${ip}`]),
  ];
  const selected = exact ? exact.groups : ["Default"];
  const onlyDefault = groups.length <= 1;
  return `<tr class="editor"><td colspan="${6 + pis.length}">
    <form class="inline" data-device="${esc(d.id)}" data-existing="${exact ? esc(exact.client) : ""}">
      <label>Identify by<select name="ident" ${exact ? "disabled" : ""}>${ids.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("")}</select></label>
      <label class="grow">Comment<input type="text" name="comment" value="${esc(exact ? exact.comment : d.name || d.vendor || "")}"></label>
      <label>Groups${groupChecks(groups, selected)}</label>
      <button class="btn primary" type="submit">${exact ? "Save" : "Assign"}</button>
      ${exact ? `<button class="btn danger" type="button" data-remove>Remove entry</button>` : ""}
      <button class="btn" type="button" data-cancel>Cancel</button>
    </form>
    <p class="small muted" style="margin:8px 0 0">${onlyDefault
      ? `You only have the Default group, which every device is already in. Create a group on <a href="#manage" data-gotab="groups">Manage → Groups</a> first, then assign devices to it.`
      : `Saved to both Pi-holes. Pi-hole only recognises a device by MAC when it's on the same network segment; use an IP if it isn't.`}</p>
  </td></tr>`;
}

async function devices(el) {
  const here = alive();
  const f = state.deviceFilter;
  el.innerHTML = `<section class="card"><p class="empty">Reading both Pi-holes' device lists…</p></section>`;
  let data = await api("/api/devices");
  const pis = data.piholes;
  const piholeIps = new Set(pis.map((p) => p.id));
  let editing = null;

  const draw = () => {
    const text = f.text.toLowerCase();
    const rows = data.devices.filter((d) => {
      if (f.scope === "active" && !d.active) return false;
      if (!f.silent && d.silent) return false;
      if (f.unnamed && d.name) return false;
      if (f.oneOnly && !d.only_uses) return false;
      return !text || [d.name, d.vendor, d.mac, ...d.ips].some((v) => (v || "").toLowerCase().includes(text));
    });
    const active = data.devices.filter((d) => d.active);
    const silent = data.devices.filter((d) => d.silent).length;
    const off = writesOff() ? "disabled title='Read-only mode'" : "";
    const nameOf = (id) => pis.find((p) => p.id === id)?.name || id;
    el.innerHTML = `
      ${data.errors.map((e) => `<div class="banner warn">${esc(e)}</div>`).join("")}
      <section class="card">
        <div class="card-head"><h2>Devices</h2>
          <span class="muted small">${active.length} active in the last 7 days · ${data.devices.length - silent} ever seen · ${active.filter((d) => !d.name).length} active without a name · ${active.filter((d) => d.only_uses).length} using only one Pi-hole${silent ? ` · ${silent} on the network but never queried` : ""}</span>
          <div class="right">
            <input type="search" id="dtext" placeholder="Name, vendor, MAC or IP" value="${esc(f.text)}">
            ${seg("dscope", [["active", "Active (7 days)"], ["all", "All"]], f.scope)}
            <label class="small"><input type="checkbox" id="dunnamed" ${f.unnamed ? "checked" : ""}> No name</label>
            <label class="small"><input type="checkbox" id="doneonly" ${f.oneOnly ? "checked" : ""}> One Pi-hole only</label>
            <label class="small" title="Addresses the Pi-holes saw on the network (ARP/NDP) that never sent them a query, such as IPv6 link-local addresses"><input type="checkbox" id="dsilent" ${f.silent ? "checked" : ""}> Never queried</label>
          </div>
        </div>
        <p class="small muted" style="margin-top:-4px">Every device that has sent either Pi-hole a query, matched up by MAC address. Devices are in the Default group unless you assign them to others.</p>
        ${!rows.length ? `<p class="empty">No matching devices</p>` : `<div class="table-wrap"><table>
          <thead><tr><th>Device</th><th>Vendor</th><th>Address</th><th>Last query</th>
            ${pis.map((p) => `<th class="num">${chip(p.id)}</th>`).join("")}<th>Groups</th><th></th></tr></thead>
          <tbody>${rows.map((d) => {
            const isPihole = d.ips.some((ip) => piholeIps.has(ip));
            const more = d.ips.length > 1 ? ` <span class="muted small" title="${esc(d.ips.slice(1).join("\n"))}">+${d.ips.length - 1}</span>` : "";
            const row = `<tr>
              <td>${d.ips.length
                  ? `<a href="#queries?${new URLSearchParams({ client: d.ips.join(","), name: d.name || d.ips[0] })}" title="Show this device's queries">${d.name ? esc(d.name) : "(no name)"}</a>`
                  : d.name ? esc(d.name) : `<span class="muted">(no name)</span>`}
                ${isPihole ? ` <span class="pill">Pi-hole itself</span>` : ""}
                ${d.only_uses ? ` <span class="pill warn" title="Only ${esc(nameOf(d.only_uses))} has had queries from it in the last 7 days">only ${esc(nameOf(d.only_uses))}</span>` : ""}
                <div class="muted small mono">${esc(d.mac || d.id)}</div></td>
              <td class="small" style="max-width:140px">${esc(d.vendor || "")}</td>
              <td class="mono small" style="max-width:170px"><span style="${(d.ips[0] || "").includes(":") ? "word-break:break-all" : "white-space:nowrap"}">${esc(d.ips[0] || "")}</span>${more}</td>
              <td class="small">${d.last_query ? fmt.ago(d.last_query) : "never"}</td>
              ${pis.map((p) => `<td class="num">${d.queries[p.id] ? fmt.num(d.queries[p.id].count) : `<span class="muted">–</span>`}</td>`).join("")}
              <td class="small">${deviceGroups(d)}</td>
              <td class="actions"><button class="btn small" data-edit="${esc(d.id)}" ${off}>Groups…</button></td>
            </tr>`;
            return row + (editing === d.id ? deviceEditor(d, data.groups, pis) : "");
          }).join("")}</tbody></table></div>`}
      </section>`;
    $("#dtext").oninput = (e) => {
      f.text = e.target.value;
      const pos = e.target.selectionStart;
      draw();
      $("#dtext").focus();
      $("#dtext").setSelectionRange(pos, pos);
    };
    $("#dunnamed").onchange = (e) => { f.unnamed = e.target.checked; draw(); };
    $("#doneonly").onchange = (e) => { f.oneOnly = e.target.checked; draw(); };
    $("#dsilent").onchange = (e) => { f.silent = e.target.checked; draw(); };
    const form = $("form[data-device]");
    if (form) form.onsubmit = save;
  };

  const save = async (e) => {
    e.preventDefault();
    const form = e.target;
    const existing = form.dataset.existing;
    const groups = $$("input[name=groups]:checked", form).map((x) => x.value);
    const body = {
      resource: "clients",
      action: existing ? "update" : "add",
      key: [existing || form.elements.ident.value],
      comment: form.elements.comment.value.trim(),
      groups: groups.length ? groups : ["Default"],
    };
    await edit(body);
    go(); // reload either way: the main Pi-hole may have changed even if the secondary refused
  };

  el.onclick = async (e) => {
    const s = e.target.closest('[data-seg="dscope"] button');
    if (s) { f.scope = s.dataset.v; return draw(); }
    const b = e.target.closest("[data-edit]");
    if (b) { editing = editing === b.dataset.edit ? null : b.dataset.edit; return draw(); }
    if (e.target.closest("[data-cancel]")) { editing = null; return draw(); }
    if (e.target.closest("[data-gotab]")) { state.manageTab = "groups"; return; }
    if (e.target.closest("[data-remove]")) {
      const form = e.target.closest("form");
      if (!confirm(`Remove the client entry ${form.dataset.existing}? The device goes back to the Default group.`)) return;
      if (await edit({ resource: "clients", action: "delete", key: [form.dataset.existing] })) go();
    }
  };
  draw();
  live(async () => {
    if (editing || editingForm(el)) return false;
    const fresh = await api("/api/devices");
    if (!here() || editing || editingForm(el)) return false;
    data = fresh;
    draw();
  }, 60000);
}

// ---------- sync -------------------------------------------------------------------

function changeDiff(c) {
  if (c.action !== "update") return "";
  const fields = Object.keys(c.after).filter((k) => !["raw", "id"].includes(k) && JSON.stringify(c.after[k]) !== JSON.stringify(c.before[k]));
  const show = (v) => (Array.isArray(v) ? v.join(", ") || "none" : typeof v === "boolean" ? (v ? "on" : "off") : v === "" ? "(empty)" : v);
  return fields.map((k) => `<div class="diff">${esc(k)}: <del>${esc(show(c.before[k]))}</del> → <ins>${esc(show(c.after[k]))}</ins></div>`).join("");
}

function autoNote(auto) {
  if (auto?.cluster?.length) return `<div class="banner warn"><b>${auto.enabled ? "Auto-sync is paused because " : ""}${esc(auto.cluster.join(" and "))} ${auto.cluster.length > 1 ? "are" : "is"} in a Pi-hole cluster.</b> The cluster copies changes both ways by itself, usually within a minute. Applying changes here before it has could delete something you just added on ${esc(state.status.piholes[1].name)}.</div>`;
  if (!auto?.enabled) return "";
  if (auto.held) return `<div class="banner warn"><b>Auto-sync is waiting for you.</b> It held these changes back because ${esc(auto.held.reason)}. Check them, then press Apply if they're right.</div>`;
  return `<p class="small muted">Auto-sync is on: changes are applied after each background check, except ones that would delete more than ${auto.max_deletes} items, remove an adlist, or copy an empty ${esc(state.status.piholes[0].name)}. Those wait for you.</p>`;
}

function settingValue(v) {
  if (v == null) return `<span class="muted">not set</span>`;
  if (typeof v === "boolean") return v ? "on" : "off";
  if (Array.isArray(v)) return v.length ? v.map((x) => `<div class="mono">${esc(x)}</div>`).join("") : `<span class="muted">none</span>`;
  if (v === "") return `<span class="muted">empty</span>`;
  return esc(typeof v === "object" ? JSON.stringify(v) : v);
}

function settingsCard(st, m, sec) {
  const rows = st.rows || [];
  const differ = rows.filter((r) => !r.same);
  const table = (list) => `<div class="table-wrap"><table class="settings"><thead><tr><th>Setting</th><th>${esc(m.name)}</th><th>${esc(sec.name)}</th></tr></thead><tbody>
    ${list.map((r) => `<tr class="${r.same ? "" : "differs"}"><td>${esc(r.label)}<div class="muted small mono">${esc(r.path)}</div></td><td>${settingValue(r.main)}</td><td>${settingValue(r.secondary)}</td></tr>`).join("")}
  </tbody></table></div>`;
  return `<section class="card" id="settings-card">
    <div class="card-head"><h2>Settings</h2><span class="muted small">${st.checked ? `checked ${fmt.ago(st.checked)}` : "not checked yet"}</span></div>
    <p class="small muted" style="margin-top:-4px">Sync doesn't copy Pi-hole's settings, so twinhole compares the ones that should match (upstream servers, DNSSEC, conditional forwarding, cache, blocking mode and more) and alerts when they've differed for over an hour. It never changes them: fix a difference in that Pi-hole's own Settings page. To leave a setting out, add its name to <span class="mono">SETTINGS_IGNORE</span> in .env.</p>
    ${st.error ? `<div class="banner bad">Couldn't compare settings: ${esc(st.error)}</div>` : ""}
    ${!rows.length ? (st.error ? "" : `<p class="empty">Not compared yet.</p>`)
      : differ.length ? `<p><b>${differ.length} of ${rows.length} settings differ</b></p>${table(differ)}`
      : `<p class="empty"><span class="dot ok"></span> All ${rows.length} compared settings match.</p>`}
    ${rows.length ? `<details style="margin-top:10px"><summary class="small muted" style="cursor:pointer">Every compared setting</summary>${table(rows)}</details>` : ""}
  </section>`;
}

async function sync(el) {
  const here = alive();
  const s = state.status;
  const [m, sec] = s.piholes;
  el.innerHTML = `<section class="card"><p class="empty">Comparing ${esc(m.name)} and ${esc(sec.name)}…</p></section>`;
  let preview, settings;
  const checkSettings = () => api("/api/settings/check", { body: {} }).catch((e) => ({ checked: null, rows: [], error: e.message }));
  const settingsCheck = checkSettings();
  try {
    preview = await api("/api/sync/preview", { body: {} });
  } catch (e) {
    preview = { ...(await api("/api/sync")), error: e.message };
  }
  settings = await settingsCheck;
  refreshStatus();
  let result = null;
  const draw = () => {
    const changes = preview.changes || [];
    const deletes = changes.filter((c) => c.action === "delete").length;
    const results = result ? `
      <div class="banner ${result.results.every((r) => r.ok) ? "info" : "bad"}">
        <b>Applied ${result.results.filter((r) => r.ok).length} of ${result.results.length} changes.</b>
        ${result.gravity_started ? ` Gravity is rebuilding on ${esc(sec.name)} – follow it on <a href="#actions">Actions</a>.` : ""}
        ${result.results.filter((r) => !r.ok).length ? `<ul>${result.results.filter((r) => !r.ok).map((r) => `<li>${esc(NOUN[r.resource])} ${esc(r.label)}: ${esc(r.error)}</li>`).join("")}</ul>` : ""}
      </div>` : "";
    el.innerHTML = `
      ${results}
      <section class="card">
        <div class="card-head">
          <h2>${esc(m.name)} → ${esc(sec.name)}</h2>
          <span class="muted small">${preview.checked ? `checked ${fmt.ago(preview.checked)}` : "not checked yet"}</span>
          <div class="right">
            <button class="btn" id="check">Check now</button>
            <button class="btn primary" id="apply" ${!changes.length || writesOff() || preview.error ? "disabled" : ""} ${writesOff() ? "title='Read-only mode: set ALLOW_WRITES=true'" : ""}>Apply ${changes.length || ""} change${changes.length === 1 ? "" : "s"}</button>
          </div>
        </div>
        <p class="small muted" style="margin-top:-4px">One-way sync of groups, domains, adlists, clients, local DNS and CNAME records. ${esc(sec.name)} is made an exact mirror, so anything only it has is deleted.${writesOff() ? " <b>Read-only mode:</b> you can preview, but Apply is off until ALLOW_WRITES=true." : ""}</p>
        ${autoNote(preview.auto)}
        ${preview.error ? `<div class="banner bad">Couldn't compare: ${esc(preview.error)}</div>` : ""}
        ${!preview.checked ? `<p class="empty">Press “Check now” to compare the two Pi-holes.</p>`
          : !changes.length ? `<p class="empty"><span class="dot ok"></span> Both Pi-holes match.</p>`
          : `<p><b>${esc(preview.summary)}</b>${deletes ? ` <span class="pill bad">${deletes} deletion${deletes > 1 ? "s" : ""} on ${esc(sec.name)}</span>` : ""}</p>
            <div class="table-wrap"><table><thead><tr><th></th><th>What</th><th>Item</th></tr></thead><tbody>
            ${changes.map((c) => `<tr>
              <td class="change-${c.action}" style="font-weight:700;width:90px;white-space:nowrap">${{ add: "+ add", delete: "− delete", update: "~ change" }[c.action]}</td>
              <td style="width:130px">${esc(NOUN[c.resource])}</td>
              <td class="break">${esc(c.label)}${changeDiff(c)}</td></tr>`).join("")}
            </tbody></table></div>`}
      </section>
      ${settingsCard(settings, m, sec)}`;
    $("#check").onclick = async () => {
      $("#check").disabled = true;
      $("#check").textContent = "Checking…";
      const fresh = checkSettings();
      try { preview = await api("/api/sync/preview", { body: {} }); result = null; } catch (e) { toast(e.message, true); }
      settings = await fresh;
      await refreshStatus();
      draw();
    };
    $("#apply").onclick = async () => {
      const warn = deletes ? `\n\nThis deletes ${deletes} item${deletes > 1 ? "s" : ""} from ${sec.name}.` : "";
      if (!confirm(`Apply ${changes.length} change${changes.length > 1 ? "s" : ""} to ${sec.name}?${warn}`)) return;
      $("#apply").disabled = true;
      $("#apply").textContent = "Applying…";
      try {
        result = await api("/api/sync/apply", { body: { plan_id: preview.plan_id } });
        preview = result.after;
      } catch (e) {
        toast(e.message, true);
        try { preview = await api("/api/sync/preview", { body: {} }); } catch {}
      }
      await refreshStatus();
      draw();
    };
  };
  draw();
  live(async () => {
    const st = state.status.settings;
    const settingsNew = st && st.checked !== settings.checked;
    if (result || (state.status.sync.checked === preview.checked && !settingsNew)) return;
    const [fresh, freshSettings] = await Promise.all([api("/api/sync"), settingsNew ? api("/api/settings") : settings]);
    if (!here() || result) return;
    preview = fresh;
    settings = freshSettings;
    draw();
  });
}

// ---------- manage -----------------------------------------------------------------

const MANAGE_TABS = [["domains", "Domains"], ["lists", "Adlists"], ["hosts", "Local DNS"], ["cnames", "CNAMEs"], ["clients", "Clients"], ["groups", "Groups"]];

async function edit(body) {
  try {
    const r = await api("/api/manage", { body });
    const failed = r.results.filter((x) => !x.ok);
    if (failed.length) toast(failed.map((x) => `${x.name}: ${x.error}`).join(" · "), true);
    else toast(r.gravity_suggested ? "Saved on both Pi-holes. Run gravity (Actions) to download the list." : "Saved on both Pi-holes");
    return !failed.length;
  } catch (e) {
    toast(e.message, true);
    return false;
  }
}

function presence(r) {
  if (r.on_main && r.on_secondary) return r.same ? `<span class="pill ok">both</span>` : `<span class="pill warn" title="Settings differ – the next sync fixes this">differs</span>`;
  return r.on_main ? `<span class="pill warn">main only</span>` : `<span class="pill bad" title="The next sync deletes this">secondary only</span>`;
}

function groupChecks(available, selected = ["Default"]) {
  return `<div class="checks">${available.map((g) => `<label><input type="checkbox" name="groups" value="${esc(g)}" ${selected.includes(g) ? "checked" : ""}> ${esc(g)}</label>`).join("")}</div>`;
}

function manageForm(tab, groups) {
  const off = writesOff() ? "disabled" : "";
  const g = `<label>Groups${groupChecks(groups)}</label>`;
  const forms = {
    domains: `<label class="grow">Domain or regex<input type="text" name="domain" required placeholder="ads.example.com or (\\.|^)example\\.com$"></label>
      <label>Action<select name="type"><option value="deny">Block</option><option value="allow">Allow</option></select></label>
      <label>Kind<select name="kind"><option value="exact">Exact</option><option value="regex">Regex</option></select></label>
      <label>Comment<input type="text" name="comment"></label>${g}`,
    lists: `<label class="grow">List URL<input type="text" name="address" required placeholder="https://…/hosts.txt"></label>
      <label>Type<select name="type"><option value="block">Blocklist</option><option value="allow">Allowlist</option></select></label>
      <label>Comment<input type="text" name="comment"></label>${g}`,
    hosts: `<label>IP address<input type="text" name="ip" required placeholder="192.168.1.50"></label>
      <label class="grow">Host name(s)<input type="text" name="names" required placeholder="nas.lan nas"></label>`,
    cnames: `<label class="grow">Domain<input type="text" name="from" required placeholder="files.lan"></label>
      <label class="grow">Points to<input type="text" name="to" required placeholder="nas.lan"></label>`,
    clients: `<label class="grow">Client (IP, subnet, MAC or host name)<input type="text" name="client" required placeholder="192.168.1.42 or 192.168.1.0/24"></label>
      <label>Comment<input type="text" name="comment"></label>${g}`,
    groups: `<label class="grow">Group name<input type="text" name="name" required></label>
      <label class="grow">Comment<input type="text" name="comment"></label>`,
  };
  return `<form class="inline" id="addform"><fieldset ${off} style="display:contents">${forms[tab]}<button class="btn primary" type="submit">Add to both</button></fieldset></form>`;
}

function formToEdit(tab, form) {
  const v = (n) => (form.elements[n]?.value || "").trim();
  const groups = $$("input[name=groups]:checked", form).map((x) => x.value);
  const base = { resource: tab, action: "add", comment: v("comment"), groups: groups.length ? groups : ["Default"] };
  if (tab === "domains") return { ...base, key: [v("type"), v("kind"), v("domain")] };
  if (tab === "lists") return { ...base, key: [v("type"), v("address")] };
  if (tab === "hosts") return { ...base, key: [`${v("ip")} ${v("names")}`] };
  if (tab === "cnames") return { ...base, key: [`${v("from")},${v("to")}`] };
  if (tab === "clients") return { ...base, key: [v("client")] };
  return { ...base, key: [v("name")] };
}

function manageRows(tab, rows) {
  if (!rows.length) return `<p class="empty">Nothing here yet</p>`;
  const off = writesOff() ? "disabled" : "";
  const toggles = ["domains", "lists", "groups"].includes(tab);
  const head = { domains: "Domain", lists: "Address", hosts: "Record", cnames: "CNAME (domain → target)", clients: "Client", groups: "Group" }[tab];
  return `<div class="table-wrap"><table><thead><tr>
      <th>${head}</th>${tab === "domains" || tab === "lists" ? "<th>Type</th>" : ""}
      ${["hosts", "cnames"].includes(tab) ? "" : "<th>Comment</th>"}${["domains", "lists", "clients"].includes(tab) ? "<th>Groups</th>" : ""}
      ${toggles ? "<th>Enabled</th>" : ""}<th>On</th><th></th></tr></thead><tbody>
    ${rows.map((r, i) => {
      const k = r.key;
      const item = tab === "domains" ? k[2] : tab === "lists" ? k[1] : tab === "cnames" ? k[0].replace(",", " → ") : k[0];
      const type = tab === "domains" ? `<span class="pill ${k[0] === "deny" ? "bad" : "ok"}">${k[0] === "deny" ? "block" : "allow"}</span> <span class="pill">${k[1]}</span>`
        : tab === "lists" ? `<span class="pill ${k[0] === "block" ? "bad" : "ok"}">${k[0]}</span>` : "";
      const isDefault = tab === "groups" && k[0] === "Default";
      return `<tr>
        <td class="break ${tab === "domains" && k[1] === "regex" ? "mono" : ""}">${esc(item)}</td>
        ${type ? `<td>${type}</td>` : ""}
        ${["hosts", "cnames"].includes(tab) ? "" : `<td>${esc(r.comment)}</td>`}
        ${["domains", "lists", "clients"].includes(tab) ? `<td class="small">${esc((r.groups || []).join(", "))}</td>` : ""}
        ${toggles ? `<td><label class="switch"><input type="checkbox" data-toggle="${i}" ${r.enabled ? "checked" : ""} ${off}><span></span></label></td>` : ""}
        <td>${presence(r)}</td>
        <td class="actions">${isDefault ? "" : `<button class="btn small danger" data-del="${i}" ${off}>Delete</button>`}</td>
      </tr>`;
    }).join("")}</tbody></table></div>`;
}

async function manage(el) {
  const tab = state.manageTab;
  el.innerHTML = `<div class="subnav">${seg("mtab", MANAGE_TABS, tab)}</div><section class="card"><p class="empty">Loading…</p></section>`;
  try {
    state.manage = await api("/api/manage");
  } catch (e) {
    el.innerHTML = `<div class="banner bad">Couldn't read the Pi-holes: ${esc(e.message)}</div>`;
    return;
  }
  const rows = state.manage[tab];
  const label = MANAGE_TABS.find(([t]) => t === tab)[1];
  el.innerHTML = `
    <div class="subnav">${seg("mtab", MANAGE_TABS.map(([t, l]) => [t, `${l} (${state.manage[t].length})`]), tab)}</div>
    ${writesOff() ? `<div class="banner info">Read-only mode: editing is off until you set <code>ALLOW_WRITES=true</code> in <code>.env</code> and restart twinhole.</div>` : ""}
    <section class="card"><h2>Add ${esc(NOUN[tab])}</h2>${manageForm(tab, state.manage.groups_available)}
      <p class="small muted" style="margin:10px 0 0">Changes go to the main Pi-hole first, then the same change is made on the secondary.${["hosts", "cnames"].includes(tab) ? " Each local DNS change briefly restarts Pi-hole's DNS (about a second)." : ""}</p></section>
    <section class="card"><div class="card-head"><h2>${esc(label)}</h2><div class="right"><button class="btn" id="mreload">Reload</button></div></div>${manageRows(tab, rows)}</section>`;

  el.onclick = async (e) => {
    const t = e.target.closest('[data-seg="mtab"] button');
    if (t) { state.manageTab = t.dataset.v; return go(); }
    if (e.target.id === "mreload") return go();
    const del = e.target.closest("[data-del]");
    if (del) {
      const r = rows[Number(del.dataset.del)];
      if (!confirm(`Delete ${NOUN[tab]} ${r.label} from both Pi-holes?`)) return;
      del.disabled = true;
      if (await edit({ resource: tab, action: "delete", key: r.key })) go(); else del.disabled = false;
    }
  };
  el.onchange = async (e) => {
    const tg = e.target.closest("[data-toggle]");
    if (!tg) return;
    const r = rows[Number(tg.dataset.toggle)];
    tg.disabled = true;
    const ok = await edit({ resource: tab, action: "update", key: r.key, comment: r.comment || "", groups: r.groups || ["Default"], enabled: tg.checked });
    if (!ok) tg.checked = !tg.checked;
    go();
  };
  $("#addform").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("#addform button[type=submit]");
    btn.disabled = true;
    if (await edit(formToEdit(tab, e.target))) go(); else btn.disabled = false;
  };
  const here = alive();
  live(async () => {
    if (editingForm(el)) return false;
    const fresh = await api("/api/manage");
    if (!here() || editingForm(el)) return false;
    if (JSON.stringify(fresh) !== JSON.stringify(state.manage)) go(); // redraw only on a change
  }, 60000);
}

// ---------- actions ----------------------------------------------------------------

async function actions(el) {
  const here = alive();
  const off = writesOff() ? "disabled" : "";
  const targets = [["both", "Both"], ...piholes().map((p) => [p.role, p.name])];
  const draw = async () => {
    const grav = await api("/api/actions/gravity");
    if (!here()) return false;
    const status = state.status;
    el.innerHTML = `
      ${writesOff() ? `<div class="banner info">Read-only mode: actions are off until you set <code>ALLOW_WRITES=true</code> in <code>.env</code> and restart twinhole.</div>` : ""}
      <div style="margin-bottom:14px;display:flex;gap:10px;align-items:center">Apply to ${seg("target", targets, state.target)}</div>
      <div class="grid cols-2">
        <section class="card">
          <h2>Blocking</h2>
          <dl class="kv" style="margin-top:0">${status.piholes.map((p) => `<dt>${esc(p.name)}</dt><dd>${blockingCell(p)}</dd>`).join("")}</dl>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">
            <button class="btn" data-block="5" ${off}>Pause 5 min</button>
            <button class="btn" data-block="30" ${off}>Pause 30 min</button>
            <button class="btn" data-block="60" ${off}>Pause 1 hour</button>
            <button class="btn danger" data-block="off" ${off}>Disable</button>
            <button class="btn primary" data-block="on" ${off}>Enable</button>
          </div>
          <p class="small muted">Pauses shorter than 10 minutes don't send an alert.</p>
        </section>
        <section class="card">
          <div class="card-head"><h2>Gravity</h2><div class="right"><button class="btn primary" id="gravrun" ${off}>Update gravity</button></div></div>
          <p class="small muted" style="margin-top:-4px">Downloads all adlists again and rebuilds the block database. It takes a minute or two.</p>
          ${status.piholes.map((p) => {
            const run = grav[p.id];
            const head = !run ? `<span class="muted">Not run from twinhole yet</span>`
              : run.running ? `<span class="pill warn">running</span> since ${fmt.time(run.started)}`
              : run.ok ? `<span class="pill ok">finished</span> ${fmt.dateTime(run.finished)}`
              : `<span class="pill bad">failed</span> ${esc(run.error || "")}`;
            return `<h3 style="margin-top:14px">${esc(p.name)}</h3><div class="small" style="margin-bottom:6px">${head}</div>
              ${run ? `<pre class="log" id="log-${esc(p.id)}">${esc(run.log.join("\n"))}</pre>` : ""}`;
          }).join("")}
        </section>
      </div>`;
    $$(".log").forEach((l) => (l.scrollTop = l.scrollHeight));
    return Object.values(grav).some((r) => r.running);
  };
  const running = await draw();
  el.onclick = async (e) => {
    const t = e.target.closest('[data-seg="target"] button');
    if (t) { state.target = t.dataset.v; return draw(); }
    const b = e.target.closest("[data-block]");
    if (b) await setBlocking(b.dataset.block, state.target);
    if (e.target.id === "gravrun") {
      try {
        await api("/api/actions/gravity", { body: { target: state.target } });
        toast("Gravity started");
      } catch (err) { toast(err.message, true); }
      poll();
    }
  };
  let polling = null;
  const poll = () => {
    if (polling) return;
    polling = setInterval(async () => {
      if (state.page !== "actions") return;
      if (!(await draw())) { clearInterval(polling); polling = null; refreshStatus(); }
    }, 1500);
    state.timers.push(polling);
  };
  if (running) poll();
  live(async () => { if (await draw()) poll(); });
}

// ---------- start --------------------------------------------------------------------

(async () => {
  await refreshStatus();
  setInterval(tick, TICK);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) forceTick(); });
  await go();
})();

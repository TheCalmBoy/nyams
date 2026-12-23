/* Nyams dashboard — Preact + htm, no build step. Embedded in Rust binary via include_str!.
   Every button calls the real API (see crates/nyams/src/dashboard_api.rs):
   POST /api/action {kind, service?, enabled?, confirm?, file?} -> 202 job,
   GET /api/logs?service=, GET|POST /api/config, POST /logout.
   CSRF goes in the X-CSRF-Token header (never in the /api/config body,
   where an unknown "csrf" key would be rejected). Toasts report only
   what the server actually answered: 202 = queued, result in Activity;
   errors show the server's own error message. There is no demo data:
   if /api/state fails, the UI says so and offers retry. */
const CSRF = '{{CSRF}}';
const { h, render } = preact;
const { useState, useEffect, useRef } = preactHooks;
const html = htm.bind(h);

async function api(path, options = {}) {
  let r;
  try {
    r = await fetch(path, {
      ...options,
      headers: { Accept: "application/json", "X-CSRF-Token": CSRF, ...(options.headers || {}) },
    });
  } catch (e) {
    throw new Error(`Cannot reach the Nyams dashboard API (${e.message || e}). Is nyams still running?`);
  }
  if (r.status === 401) {
    location.href = `/login?next=${encodeURIComponent(location.pathname + location.hash)}`;
    throw new Error("Signed out — redirecting to sign in.");
  }
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { /* non-JSON error body */ }
  if (!r.ok) {
    throw new Error((data && data.error) || `HTTP ${r.status}${text ? `: ${text.slice(0, 300)}` : ""}`);
  }
  return data;
}
const postAction = payload =>
  api("/api/action", { method: "POST", headers: { "Content-Type": "application/json" },
                       body: JSON.stringify(payload) });

/* Fill only structural defaults so a partial/error state payload
   renders honestly instead of crashing; never invent health data. */
function normalizeState(s) {
  const services = Array.isArray(s.services) ? s.services : [];
  return {
    ...s,
    version: s.version || "—",
    mediaDirectory: s.mediaDirectory || "—",
    services,
    attention: Array.isArray(s.attention) ? s.attention : [],
    jobs: Array.isArray(s.jobs) ? s.jobs : [],
    doctor: Array.isArray(s.doctor) ? s.doctor : [],
    summary: s.summary || {
      total: services.length,
      running: services.filter(x => x.state === "running").length,
      stopped: services.filter(x => x.state === "stopped").length,
      external: services.filter(x => x.mode === "external").length,
    },
    resources: s.resources || {},
  };
}

const fmtBytes = n => n == null ? "—" : new Intl.NumberFormat(undefined, { style: "unit", unit: n >= 1e9 ? "gigabyte" : "megabyte", maximumFractionDigits: 1 }).format(n / (n >= 1e9 ? 1e9 : 1e6));
const routes = [["overview", "Overview"], ["services", "Services"], ["activity", "Activity"], ["settings", "Settings"]];

function useRoute() {
  const get = () => {
    const r = location.hash.replace(/^#\/?/, "");
    if (routes.some(([k]) => k === r)) return r;
    /* /configure serves this same SPA; land on Settings there. */
    return location.pathname === "/configure" ? "settings" : "overview";
  };
  const [route, setRoute] = useState(get);
  useEffect(() => { const f = () => { setRoute(get()); }; addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  useEffect(() => {
    document.title = `Nyams · ${routes.find(([k]) => k === route)[1]}`;
    document.querySelector("main h1")?.focus({ preventScroll: true });
  }, [route]);
  return route;
}

function Pill({ s }) {
  const label = !s.enabled ? "Disabled" : s.mode === "external" ? "External" : s.state === "running" ? "Running" : s.state === "stopped" ? "Stopped" : s.state;
  const cls = !s.enabled ? "disabled" : s.mode === "external" ? "external" : s.state;
  return html`<span class="pill"><span class="dot ${cls}" aria-hidden="true"></span>${label}</span>`;
}

const COLORS = { jellyfin: "#7b5cd6", sonarr: "#2e9be6", radarr: "#e6b93d", lidarr: "#3fae6a", prowlarr: "#d65c5c", qbittorrent: "#4a7dd6", bazarr: "#c65cd6", seerr: "#5c8ad6", flaresolverr: "#d67b3d" };
const ICONS = { overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', services: 'M4 6h16M4 12h16M4 18h16', activity: 'M3 12h4l3-8 4 16 3-8h4', settings: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2' };
function ServiceCard({ s, act }) {
  const ramPct = s.memoryBytes ? Math.min(100, s.memoryBytes / 4e8 * 100) : 0;
  return html`<article class="svc">
    <div class="svc-id"><span class="mono" style=${`background:${COLORS[s.name] || "#3b6fe0"}`} aria-hidden="true">${s.title.slice(0, 1)}</span>
      <div style="min-width:0"><h3 title=${s.title}>${s.title}</h3><p title=${s.description}>${s.description}</p></div></div>
    <span><${Pill} s=${s}/></span>
    <span class="num">${s.mode === "external" ? "External" : s.port ? `:${s.port}` : "—"}</span>
    <span class="ram"><span class="num">${s.memoryBytes ? fmtBytes(s.memoryBytes) + " RAM" : "—"}${s.cpuPercent != null ? ` · ${s.cpuPercent}%` : ""}</span>
      <span class="meter" role="img" aria-label=${`${s.title} memory`}><i style=${`width:${ramPct}%`}></i></span></span>
    <span class="svc-actions">
      ${s.url && html`<a class="btn small primary" href=${s.url} target="_blank" rel="noopener noreferrer">Open</a>`}
      <button class="btn small ghost" onClick=${() => act("manage", s)}>Manage</button>
      <button class="btn small ghost" onClick=${() => act("logs", s)}>Logs</button>
      <button class="switch" role="switch" aria-checked=${s.enabled} aria-label=${`${s.enabled ? "Disable" : "Enable"} ${s.title}`}
        onClick=${() => act("toggle", s)}></button>
    </span></article>`;
}
function ServiceTable({ list, act }) {
  return html`<div><div class="svc-head" aria-hidden="true"><span>Service</span><span>Status</span><span>Port</span><span>Memory · CPU</span><span></span></div>
  ${list.map(s => html`<${ServiceCard} key=${s.name} s=${s} act=${act}/>` )}</div>`;
}

function Hero({ d, act, score, verdict }) {
  const r = d.resources;
  return html`<section class="hero" aria-label="Stack health">
    <div class="ring" style=${`--p:${score}`} role="img" aria-label=${`Health score ${score} of 100`}>
      <div class="ring-in"><b>${score}</b><span>health</span></div></div>
    <div><h2>${verdict}</h2>
      <p>${d.attention.length ? `${d.attention.length} item${d.attention.length > 1 ? "s" : ""} in the fix queue on the right. Wiring (download client, mappings, indexers) reconciles itself on start.` : "Podman connected, wiring reconciled, nothing needs you."}</p>
      <div class="chips">
        <span class="chip"><span class="dot running"></span>${d.summary.running} running</span>
        <span class="chip"><span class="dot stopped"></span>${d.summary.stopped} stopped</span>
        <span class="chip"><span class="dot external"></span>${d.summary.external} external</span>
        <span class="chip">Disk ${r.diskUsedPercent != null ? `${r.diskUsedPercent}% · ${fmtBytes(r.diskFreeBytes)} free` : "—"}</span>
        <span class="chip">RAM ${fmtBytes(r.memoryBytes)} / ${fmtBytes(r.hostMemoryBytes)}</span>
      </div></div>
    <div class="hero-actions">
      <button class="btn primary" onClick=${() => act("start")}>Start stack</button>
      <button class="btn" onClick=${() => act("restart")}>Restart</button>
      <button class="btn" onClick=${() => act("update")}>Update stack</button>
      <button class="btn" onClick=${() => act("backup")}>Back up now</button>
    </div></section>`;
}

function Overview({ d, act }) {
  const bad = d.attention.filter(a => a.sev === "bad").length;
  const score = Math.max(5, 100 - d.attention.length * 7 - (d.summary.stopped * 4));
  const verdict = bad ? "Needs a fix" : d.attention.length ? "Running, with warnings" : "All healthy";
  return html`<div class="overview"><h1 tabindex="-1">Overview</h1><p class="sub">Health, fixes, services and this machine — one screen, nothing buried.</p>
  <${Hero} d=${d} act=${act} score=${score} verdict=${verdict}/>
  <div class="cols">
    <section class="panel" aria-label="Services"><h2>Services <span class="badge">${d.services.length}</span></h2>
      ${d.services.length ? html`<${ServiceTable} list=${d.services} act=${act}/>` : html`<p class="desc">No services reported yet.</p>`}</section>
    <${Rail} d=${d} act=${act}/>
  </div></div>`;
}

function FixQueue({ d, act }) {
  return html`<section class="panel" aria-label="Needs attention"><h2>Fix queue ${d.attention.length > 0 && html`<span class="badge warn">${d.attention.length}</span>`}</h2>
        ${d.attention.length ? html`<ol class="queue">${d.attention.map((a, i) => html`<li key=${a.title}>
          <span class="qn ${a.sev}">${i + 1}</span><div><strong>${a.title}</strong><p>${a.detail}</p>
          <button class="btn small ${a.sev === "bad" ? "primary" : ""}" onClick=${() => act("fix", a)}>${a.fix}</button></div></li>`)}</ol>`
        : html`<p class="desc">Nothing needs attention.</p>`}</section>`;
}
function Machine({ d }) {
  const r = d.resources;
  const ramPct = r.memoryBytes != null && r.hostMemoryBytes ? Math.min(100, r.memoryBytes / r.hostMemoryBytes * 100) : 0;
  return html`<section class="panel" aria-label="This machine"><h2>This machine</h2>
        <div class="gauge"><span class="lbl">CPU</span><span class="meter" role="img" aria-label=${`CPU ${r.cpuPercent ?? "unknown"} percent`}><i style=${`width:${Math.min(100, r.cpuPercent || 0)}%`}></i></span><b>${r.cpuPercent != null ? `${r.cpuPercent}%` : "—"}</b></div>
        <div class="gauge"><span class="lbl">RAM</span><span class="meter" role="img" aria-label="RAM usage"><i style=${`width:${ramPct}%`}></i></span><b>${fmtBytes(r.memoryBytes)}</b></div>
        <div class="gauge"><span class="lbl">Disk</span><span class="meter" role="img" aria-label=${`Disk ${r.diskUsedPercent ?? "unknown"} percent full`}><i class=${r.diskUsedPercent >= 85 ? "hot" : ""} style=${`width:${r.diskUsedPercent || 0}%`}></i></span><b>${r.diskUsedPercent != null ? `${r.diskUsedPercent}%` : "—"}</b></div>
        <p class="path">Media folder<br/><strong style="color:var(--text)">${d.mediaDirectory}</strong><br/>${fmtBytes(r.diskFreeBytes)} free</p></section>`;
}
function Feed({ d }) {
  return html`<section class="panel" aria-label="Recent activity"><h2>Recent activity</h2>
        ${d.jobs.length ? html`<ul class="feed">${d.jobs.map(j => html`<li key=${j.id}><span class="dot ${j.status === "succeeded" ? "running" : "stopped"}" style="margin-top:7px"></span>
          <div><strong>${j.label}</strong><p>${trunc(j.detail, 160)}</p></div><span class="when">${j.when}</span></li>`)}</ul>`
        : html`<p class="desc">No operations yet. Actions you run will appear here with their real result.</p>`}
        <p style="margin:14px 0 0"><a href="#/activity">All activity →</a></p></section>`;
}
function Rail({ d, act }) {
  return html`<div class="rail"><${FixQueue} d=${d} act=${act}/> <${Machine} d=${d}/> <${Feed} d=${d}/></div>`;
}

function Services({ d, act }) {
  const [q, setQ] = useState(""); const [f, setF] = useState("all");
  const list = d.services.filter(s => (f === "all" || (f === "attention" ? s.state !== "running" && s.mode !== "external" : s.state === f || s.mode === f))
    && (s.title + s.description).toLowerCase().includes(q.toLowerCase()));
  return html`<h1 tabindex="-1">Services</h1>
  <p class="sub">Open, restart, read logs, or disable any app. Wiring between apps is reconciled automatically — no manual Sonarr/Radarr edits.</p>
  <div class="toolbar">
    <div class="field"><label for="q">Search services</label>
      <input id="q" name="q" type="search" autocomplete="off" placeholder="e.g. sonarr…" value=${q} onInput=${e => setQ(e.target.value)}/></div>
    <div class="field"><label for="f">Show</label>
      <select id="f" name="f" value=${f} onChange=${e => setF(e.target.value)}>
        <option value="all">All ${d.services.length}</option><option value="running">Running</option>
        <option value="attention">Needs attention</option><option value="external">External</option></select></div>
    <a class="btn primary" href="/configure#/settings">Edit configuration</a>
  </div>
  ${list.length ? html`<section class="panel"><${ServiceTable} list=${list} act=${act}/></section>`
    : html`<p class="empty">No services match. <button class="btn small" onClick=${() => { setQ(""); setF("all"); }}>Clear search and filter</button></p>`}`;
}

const trunc = (s, n) => { s = String(s || ""); return s.length > n ? s.slice(0, n) + "…" : s; };
function Activity({ d }) {
  return html`<h1 tabindex="-1">Activity</h1>
  <p class="sub">Every operation Nyams ran, with the actual error and the fix — never a bare “HTTPError”.</p>
  ${d.jobs.length ? html`<div class="panel activity"><div class="act-head" aria-hidden="true"><span>When</span><span>Operation</span><span>Result</span><span>Detail</span></div>
  ${d.jobs.map(j => html`<article class="act-row" key=${j.id}>
    <span class="act-when">${j.when}</span>
    <strong class="act-op">${j.label}</strong>
    <span><span class="sev ${j.status === "succeeded" ? "ok" : "bad"}">${j.status}</span></span>
    <div class="act-detail">${String(j.detail || "").length > 280
      ? html`<p>${trunc(j.detail, 280)}</p><details><summary>Full detail</summary><pre>${j.detail}</pre></details>`
      : html`<p>${j.detail}</p>`}</div>
  </article>`)}</div>`
  : html`<p class="empty">No operations yet.</p>`}`;
}

/* Settings form: reads GET /api/config, saves POST /api/config.
   Secrets are never returned by the server (only *_SET booleans);
   password fields are blank = keep current. The qBittorrent
   password is ONE canonical field (QBITTORRENT_PASSWORD, both
   local and external mode) — there is no external-password field. */
function Settings({ d, act, say, reload }) {
  const [cfg, setCfg] = useState(null);
  const [cfgErr, setCfgErr] = useState("");
  const [form, setForm] = useState(null);
  const [saving, setSaving] = useState(false);
  const loadCfg = () => {
    setCfgErr("");
    api("/api/config").then(c => {
      if (c && c.error) throw new Error(c.error);
      setCfg(c);
      setForm({
        MEDIA_DIRECTORY: c.MEDIA_DIRECTORY ?? "",
        MEDIA_SERVICE: c.MEDIA_SERVICE ?? "jellyfin",
        TZ: c.TZ ?? "",
        PUID: c.PUID ?? "",
        PGID: c.PGID ?? "",
        NYAMS_DASHBOARD_HOST: c.NYAMS_DASHBOARD_HOST ?? "",
        NYAMS_DASHBOARD_PORT: c.NYAMS_DASHBOARD_PORT ?? "",
        USE_VPN: !!c.USE_VPN,
        NYAMS_ADMIN_PASSWORD: "",
        QBITTORRENT_PASSWORD: "",
      });
    }).catch(e => setCfgErr(e.message));
  };
  useEffect(loadCfg, []);
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));
  const save = async apply => {
    if (!form || saving) return;
    const payload = { ...form };
    for (const k of ["PUID", "PGID", "NYAMS_DASHBOARD_PORT"]) {
      const n = Number(payload[k]);
      if (!Number.isInteger(n) || n < 0) return say(`${k} must be a whole number — nothing was saved.`, true);
      payload[k] = n;
    }
    if (!payload.NYAMS_ADMIN_PASSWORD) delete payload.NYAMS_ADMIN_PASSWORD; // blank = keep
    if (!payload.QBITTORRENT_PASSWORD) delete payload.QBITTORRENT_PASSWORD; // blank = keep
    setSaving(true);
    try {
      const saved = await api("/api/config", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      setCfg(saved);
      setForm(f => ({ ...f, NYAMS_ADMIN_PASSWORD: "", QBITTORRENT_PASSWORD: "" }));
      say(saved._note || "Configuration saved.");
      reload();
      if (apply) await act("apply");
    } catch (e) {
      say(`Save failed: ${e.message}`, true);
    } finally { setSaving(false); }
  };
  const mediaOptions = ["jellyfin", "silo", "plex"];
  if (form && !mediaOptions.includes(form.MEDIA_SERVICE)) mediaOptions.push(form.MEDIA_SERVICE);
  return html`<h1 tabindex="-1">Settings</h1>
  <p class="sub">Configuration, health checks, and the dangerous stuff — clearly separated.</p>
  <h2>Configuration</h2>
  <div class="card">
    ${cfgErr && html`<p class="err-banner" role="alert">Could not load configuration: ${cfgErr}
      <button class="btn small" onClick=${loadCfg}>Retry</button></p>`}
    ${!cfg && !cfgErr && html`<p class="desc" role="status">Loading configuration…</p>`}
    ${cfg && form && html`<div>
      <dl class="kv">
        <dt>Dashboard</dt><dd>http://${cfg.NYAMS_DASHBOARD_HOST}:${cfg.NYAMS_DASHBOARD_PORT}/ · password-only sign-in${cfg.NYAMS_ADMIN_PASSWORD_SET ? " · password set" : " · no password set"}</dd>
        <dt>Updates</dt><dd>Manual — “Update stack” pulls and recreates; nothing auto-updates in the background</dd>
        <dt>Version</dt><dd>Nyams ${d.version}</dd>
      </dl>
      ${[...new Set(cfg._warnings || [])].length > 0 && html`<ul class="queue doctor-list" style="margin-top:12px">
        ${[...new Set(cfg._warnings || [])].map(w => html`<li key=${w}><span class="sev warn">Warn</span><div class="what"><strong>${w}</strong></div></li>`)}</ul>`}
      <div class="form-grid">
        <div class="field"><label for="cfg-media">Media folder</label>
          <input id="cfg-media" type="text" value=${form.MEDIA_DIRECTORY} onInput=${e => set("MEDIA_DIRECTORY", e.target.value)}/></div>
        <div class="field"><label for="cfg-service">Media server</label>
          <select id="cfg-service" value=${form.MEDIA_SERVICE} onChange=${e => set("MEDIA_SERVICE", e.target.value)}>
            ${mediaOptions.map(o => html`<option key=${o} value=${o}>${o}</option>`)}</select></div>
        <div class="field"><label for="cfg-tz">Timezone</label>
          <input id="cfg-tz" type="text" value=${form.TZ} onInput=${e => set("TZ", e.target.value)}/></div>
        <div class="field"><label for="cfg-puid">PUID</label>
          <input id="cfg-puid" type="number" min="1" value=${form.PUID} onInput=${e => set("PUID", e.target.value)}/></div>
        <div class="field"><label for="cfg-pgid">PGID</label>
          <input id="cfg-pgid" type="number" min="1" value=${form.PGID} onInput=${e => set("PGID", e.target.value)}/></div>
        <div class="field"><label for="cfg-host">Dashboard host</label>
          <input id="cfg-host" type="text" value=${form.NYAMS_DASHBOARD_HOST} onInput=${e => set("NYAMS_DASHBOARD_HOST", e.target.value)}/></div>
        <div class="field"><label for="cfg-port">Dashboard port</label>
          <input id="cfg-port" type="number" min="1" max="65535" value=${form.NYAMS_DASHBOARD_PORT} onInput=${e => set("NYAMS_DASHBOARD_PORT", e.target.value)}/></div>
        <div class="field"><label for="cfg-password">New admin password (blank = keep current)</label>
          <input id="cfg-password" type="password" autocomplete="new-password" value=${form.NYAMS_ADMIN_PASSWORD} onInput=${e => set("NYAMS_ADMIN_PASSWORD", e.target.value)}/></div>
        <div class="field"><label for="cfg-qbit-password">qBittorrent password (${cfg.QBITTORRENT_PASSWORD_SET ? "set; blank = keep current" : "not set"})</label>
          <input id="cfg-qbit-password" type="password" autocomplete="new-password" value=${form.QBITTORRENT_PASSWORD} onInput=${e => set("QBITTORRENT_PASSWORD", e.target.value)}/></div>
        <label class="check"><input type="checkbox" checked=${form.USE_VPN} onChange=${e => set("USE_VPN", e.target.checked)}/> Route downloads through VPN (gluetun)</label>
      </div>
      <div class="actions" style="margin-top:14px">
        <button class="btn primary" disabled=${saving} onClick=${() => save(true)}>${saving ? "Saving…" : "Save and apply"}</button>
        <button class="btn" disabled=${saving} onClick=${() => save(false)}>Save only</button>
        <button class="btn" onClick=${() => act("backup")}>Back up now</button>
        <button class="btn" onClick=${() => act("restore")}>Restore backup…</button>
      </div>
      <p class="desc">“Save and apply” saves, then queues a stack start so the new configuration, wiring and containers take effect. Dashboard host/port and password changes take effect on dashboard restart.</p>
    </div>`}
  </div>
  <h2 style="margin-top:26px">Health checks (doctor)</h2>
  ${d.doctor.length ? html`<ul class="queue doctor-list">${[...new Map(d.doctor.map(c => [c.id + c.label, c])).values()].map(c => html`<li key=${c.label}>
    <span class="sev ${c.sev}">${c.sev === "ok" ? "Pass" : c.sev === "bad" ? "Fail" : c.sev === "skip" ? "Skip" : "Check"}</span><div class="what"><strong>${c.label}</strong></div></li>`)}</ul>`
  : html`<p class="desc">No health checks reported.</p>`}
  <h2 style="margin-top:26px">Danger zone</h2>
  <div class="card"><p class="desc">Stop removes containers but keeps all data. Destroy deletes configuration and container data — media files are never touched, and you must type the stack name.</p>
    <div class="actions"><button class="btn" onClick=${() => act("stop")}>Stop stack</button>
    <button class="btn danger" onClick=${() => act("destroy")}>Destroy stack…</button></div></div>`;
}

function Sidebar({ d, route, warn, theme, act }) {
  return html`<aside class="side">
    <div class="brand"><span class="mark" aria-hidden="true">N</span>NYAMS<small>media stack manager</small></div>
    <nav aria-label="Main">${routes.map(([k, label]) => html`
      <a key=${k} href=${`#/${k}`} aria-current=${route === k ? "page" : null}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${ICONS[k]}/></svg>${label}
      ${k === "overview" && warn > 0 && html`<span class="badge warn" aria-label=${`${warn} need attention`}>${warn}</span>`}
      ${k === "services" && html`<span class="badge">${d.services.length}</span>`}</a>`)}</nav>
    <div class="side-foot">
      <div class="side-status"><strong>${d.summary.running} of ${d.summary.total} running</strong>
        ${location.host}<br/>Nyams ${d.version}</div>
      <div class="side-actions">
        <button class="btn small" onClick=${theme} aria-label="Toggle light or dark theme">Theme</button>
        <button class="btn small" onClick=${() => act("signout")}>Sign out</button>
      </div>
    </div>
  </aside>`;
}

function App() {
  const route = useRoute();
  const [d, setD] = useState(null);
  const [loadErr, setLoadErr] = useState("");
  const [lastOk, setLastOk] = useState("");
  const [toast, setToast] = useState(null);
  const [manage, setManage] = useState(null);
  const [logs, setLogs] = useState(null);
  const dlg = useRef(null);
  const logsDlg = useRef(null);
  const busy = useRef(false);
  const toastTimer = useRef(null);

  const say = (msg, bad = false) => {
    setToast({ msg, bad });
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), bad ? 9000 : 5000);
  };

  const load = async () => {
    try {
      const s = await api("/api/state");
      setD(normalizeState(s));
      setLoadErr("");
      setLastOk(new Date().toLocaleTimeString());
    } catch (e) {
      /* Honest error state: keep last real data if we have it
         (labelled stale below), otherwise show the error + retry.
         Never substitute invented/demo data. */
      setLoadErr(e.message);
    }
  };
  useEffect(() => {
    load();
    const t = setInterval(() => { if (!document.hidden) load(); }, 10000);
    return () => clearInterval(t);
  }, []);
  const refreshSoon = () => { setTimeout(load, 1500); setTimeout(load, 4500); };
  useEffect(() => { if (manage && dlg.current && !dlg.current.open) dlg.current.showModal(); }, [manage]);
  /* logs updates loading -> loaded while open; showModal on an open dialog throws. */
  useEffect(() => { if (logs && logsDlg.current && !logsDlg.current.open) logsDlg.current.showModal(); }, [logs]);

  const queued = label => { say(`${label} queued — the real result lands in Activity.`); refreshSoon(); };

  const act = async (kind, obj) => {
    if (kind === "manage") return setManage(obj);
    if (kind === "configure") { location.href = "/configure#/settings"; return; }
    if (busy.current) return say("Still sending the previous action — wait for its answer first.", true);
    busy.current = true;
    try {
      const svc = obj && obj.name ? obj.name : undefined;
      const target = obj && obj.title ? obj.title : "stack";
      switch (kind) {
        case "start": case "restart": case "stop": case "update":
          await postAction({ kind, service: svc });
          queued(`${kind[0].toUpperCase() + kind.slice(1)} ${target}`);
          break;
        case "apply": /* saved configuration: regenerate + up + reconcile */
          await postAction({ kind: "configure" });
          queued("Apply configuration");
          break;
        case "backup":
          await postAction({ kind: "backup" });
          queued("Backup");
          break;
        case "toggle":
          await postAction({ kind: "toggle", service: svc, enabled: !obj.enabled });
          queued(`${obj.enabled ? "Disable" : "Enable"} ${target}`);
          break;
        case "logs": {
          setManage(null);
          setLogs({ title: target, output: null, error: "" });
          try {
            const r = await api(`/api/logs?service=${encodeURIComponent(svc)}&tail=200`);
            setLogs({ title: target, output: r.output || "(no log output)", error: "" });
          } catch (e) {
            setLogs({ title: target, output: null, error: e.message });
          }
          break;
        }
        case "destroy": {
          const expected = svc || "nyams";
          const typed = prompt(
            `Destroy ${svc ? `${target}'s stored configuration and container data` : "the stack configuration and container data"}? ` +
            `Media files are never deleted. Type ${expected} to confirm:`);
          if (typed === null) return;
          await postAction({ kind: "destroy", service: svc, confirm: typed });
          setManage(null);
          queued(`Destroy ${target}`);
          break;
        }
        case "restore": {
          const file = prompt(
            "Restore which backup? Enter the backup filename from the backups folder " +
            "(e.g. nyams-backup-….tar.gz, as shown in Activity after a backup). " +
            "Backups stored elsewhere: use `nyams restore <path>` in a terminal.");
          if (!file) return;
          const typed = prompt(
            `Restoring ${file.trim()} overwrites the current install configuration and container data. ` +
            "Media files are never deleted. Type restore to confirm:");
          if (typed === null) return;
          await postAction({ kind: "restore", file: file.trim(), confirm: typed });
          queued(`Restore ${file.trim()}`);
          break;
        }
        case "fix": {
          const fix = (obj && obj.fix) || "";
          if (fix === "Disable Watchtower") {
            await postAction({ kind: "toggle", service: "watchtower", enabled: false });
            queued("Disable Watchtower");
          } else if (fix === "Re-save configuration") {
            const saved = await api("/api/config", {
              method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
            });
            await postAction({ kind: "configure" });
            say(`${saved._note ? saved._note + " " : "Configuration re-saved. "}Applying it — result in Activity.`);
            refreshSoon();
          } else if (fix === "Edit configuration") {
            location.href = "/configure#/settings";
          } else if (fix === "Sync indexers") {
            await postAction({ kind: "configure" });
            queued("Indexer sync (reconcile on apply)");
          } else if (fix === "Review storage") {
            location.hash = "#/settings";
            say("Media folder is in Settings — free space or move it, then Save and apply.");
          } else if (fix === "Run nyams doctor") {
            location.hash = "#/settings";
            say("Doctor results are under Health checks in Settings; `nyams doctor` in a terminal re-runs them.");
          } else {
            say(`No automated fix is wired for “${fix || obj?.title || "this item"}” — follow the detail text, or run \`nyams doctor\`.`, true);
          }
          break;
        }
        case "signout": {
          const r = await fetch("/logout", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": CSRF },
            body: `csrf=${encodeURIComponent(CSRF)}`,
          });
          if (!r.ok) {
            const t = await r.text();
            let msg = `HTTP ${r.status}`;
            try { msg = JSON.parse(t).error || msg; } catch (_) { /* keep status */ }
            throw new Error(`Sign out failed: ${msg}`);
          }
          location.href = "/login";
          break;
        }
        default:
          say(`Unknown action “${kind}” — nothing was sent.`, true);
      }
    } catch (e) {
      say(e.message, true);
    } finally {
      busy.current = false;
    }
  };

  const theme = () => {
    const el = document.documentElement;
    const next = el.dataset.theme === "dark" ? "light" : "dark";
    el.dataset.theme = next;
    try { localStorage.setItem("nyams-theme", next); } catch (_) { /* private mode */ }
  };

  if (!d) {
    return html`<main id="main">
      ${loadErr
        ? html`<div class="card" role="alert"><h1 tabindex="-1">Cannot load your stack</h1>
            <p class="desc">${loadErr}</p>
            <p class="desc">No data is being shown because the Nyams API did not answer — this is not a healthy-stack view. Check that nyams is running, then retry.</p>
            <div class="actions"><button class="btn primary" onClick=${load}>Retry</button>
            <button class="btn" onClick=${() => act("signout")}>Sign out</button></div></div>`
        : html`<p role="status">Loading your stack…</p>`}
      <div role="status" aria-live="polite">${toast && html`<div class="toast ${toast.bad ? "bad" : ""}">${toast.msg}</div>`}</div>
    </main>`;
  }
  const warn = d.attention.length;
  return html`<div class="shell"><a class="skip" href="#main">Skip to content</a>
  <${Sidebar} d=${d} route=${route} warn=${warn} theme=${theme} act=${act}/>
  <main id="main">
    ${loadErr && html`<p class="err-banner" role="alert">Could not refresh: ${loadErr}
      Showing the last data received${lastOk ? ` at ${lastOk}` : ""} — it may be stale.
      <button class="btn small" onClick=${load}>Retry</button></p>`}
    ${d.error && html`<p class="err-banner" role="alert">${d.error}</p>`}
    ${route === "overview" && html`<${Overview} d=${d} act=${act}/>`}
    ${route === "services" && html`<${Services} d=${d} act=${act}/>`}
    ${route === "activity" && html`<${Activity} d=${d}/>`}
    ${route === "settings" && html`<${Settings} d=${d} act=${act} say=${say} reload=${load}/>`}
  <div role="status" aria-live="polite">${toast && html`<div class="toast ${toast.bad ? "bad" : ""}">${toast.msg}</div>`}</div>
  ${manage && html`<dialog ref=${dlg} aria-labelledby="manage-title" onClose=${() => setManage(null)}>
    <h2 id="manage-title">Manage ${manage.title}</h2>
    <dl class="kv"><dt>Status</dt><dd>${manage.mode === "external" ? "External" : manage.state}</dd>
    <dt>Address</dt><dd>${manage.url || "—"}</dd>
    <dt>Memory</dt><dd>${fmtBytes(manage.memoryBytes)}</dd>
    <dt>Wiring</dt><dd>Reconciled automatically on start — download client, mappings, indexers.</dd></dl>
    <div class="actions" style="margin-top:16px">
      <button class="btn" onClick=${() => act("restart", manage)}>Restart</button>
      <button class="btn" onClick=${() => act("update", manage)}>Update</button>
      <button class="btn" onClick=${() => act("logs", manage)}>Logs</button>
      <button class="btn danger" onClick=${() => act("destroy", manage)}>Destroy…</button>
      <span style="flex:1"></span>
      <button class="btn primary" onClick=${() => dlg.current.close()}>Done</button>
    </div></dialog>`}
  ${logs && html`<dialog ref=${logsDlg} aria-labelledby="logs-title" onClose=${() => setLogs(null)}>
    <h2 id="logs-title">${logs.title} logs</h2>
    ${logs.error && html`<p class="err-banner" role="alert">${logs.error}</p>`}
    ${!logs.error && logs.output === null && html`<p role="status">Loading logs…</p>`}
    ${logs.output !== null && html`<pre class="logs">${logs.output}</pre>`}
    <div class="actions" style="margin-top:16px">
      <span style="flex:1"></span>
      <button class="btn primary" onClick=${() => logsDlg.current.close()}>Done</button>
    </div></dialog>`}</main></div>`;
}
render(html`<${App}/>`, document.getElementById("app"));

/* Nyams dashboard — Preact + htm, no build step. Embedded in Rust binary via include_str!.
   Every button calls the real API (see crates/nyams/src/dashboard_api.rs):
   POST /api/action {kind, service?, enabled?, confirm?, file?} -> 202 job,
   GET /api/logs?service=, GET|POST /api/config, POST /logout.
   CSRF goes in the X-CSRF-Token header (never in the /api/config body,
   where an unknown "csrf" key would be rejected). 0.2.8 wire
   contract: attention action:"podman-migrate" + confirm/confirmBody
   opens a typed-confirm dialog before POSTing; detail is truncated
   (240) with detailFull/expandable for Expand; top-level
   generatedAt (unix s) + cacheAgeMs drive the freshness label;
   resources/machine stats are null when unknown (rendered "—").
   Toasts report only
   what the server actually answered: 202 = queued, result in Activity;
   errors show the server's own error message. There is no demo data:
   if /api/state fails, the UI says so and offers retry. */
const CSRF = '{{CSRF}}';
const { h, render } = preact;
const { useState, useEffect, useRef } = preactHooks;
const html = htm.bind(h);

/* 0.2.8 overflow guardrails. Long unbroken strings — podman errors,
   filesystem paths, URLs, container ids — must wrap inside their card,
   never widen it or push controls off-screen. Every surface that can
   carry server text is covered: fix queue, doctor rows, activity feed
   and rows, hero, service rows, machine gauges, settings cards/forms,
   dialogs, toasts and error banners. The rules ride in app.js (injected
   before first render; CSP allows inline styles) so the single-file
   dist rebuild always ships them with the markup that needs them.
   Coordinator: this block can move verbatim into styles.css. */
const guard = document.createElement("style");
guard.textContent = `
.queue-text,.feed-text,.hero-text,.queue .what,.act-detail,.svc-status,.svc-port,
.ram,.panel,.card,.hero,.rail,.cols>*,.side-status,.brand{min-width:0}
.queue strong,.queue p,.feed strong,.feed p,.act-op,.act-detail p,.act-detail pre,
.hero h2,.hero p,.desc,.err-banner,.toast span,.path,.kv dd,.doc-fix,dialog h2,
.side-host,.empty,.sub,h1,h2,details summary{overflow-wrap:anywhere}
.btn{max-width:100%;white-space:normal;overflow-wrap:anywhere}
.queue .btn{text-align:left}
.chip{max-width:100%;min-width:0;overflow-wrap:anywhere}
.toast{max-width:min(92vw,560px)}
.toast span{min-width:0;flex:1 1 auto}
.toast-x{flex:none}
.err-banner{min-width:0}
.err-banner .btn{flex:none}
.feed li{grid-template-columns:10px minmax(0,1fr) minmax(0,auto)}
.feed .when{white-space:normal;text-align:right;overflow-wrap:anywhere}
.act-when{white-space:normal;overflow-wrap:anywhere}
.act-row .sev,.pill{white-space:normal;overflow-wrap:anywhere;text-align:center}
.ram .num{overflow-wrap:anywhere}
.gauge b{min-width:0;text-align:right;overflow-wrap:anywhere}
.kv{grid-template-columns:minmax(0,auto) minmax(0,1fr)}
.kv dd{min-width:0}
.toolbar .field{min-width:0}
.form-grid{grid-template-columns:repeat(auto-fit,minmax(min(220px,100%),1fr))}
.field input,.field select{min-width:0;max-width:100%}
pre.logs{max-width:100%}
nav a{min-width:0}
.queue-detail{max-width:100%;overflow-wrap:anywhere}
.queue-detail{white-space:pre-wrap}
dialog .desc{white-space:pre-wrap;overflow-wrap:anywhere}
.queue-detail.collapsed{display:-webkit-box;-webkit-line-clamp:3;line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.queue-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center;min-width:0;max-width:100%}
.freshness{overflow-wrap:anywhere;min-width:0}
.freshness .btn{flex:none}
`;
document.head.appendChild(guard);

async function api(path, options = {}) {
  let r;
  try {
    r = await fetch(path, {
      /* Never serve API data from the browser HTTP cache: a cached
         /api/state is how a pre-reboot Podman error outlives the
         reboot. Callers may still override explicitly. */
      cache: "no-store",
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
function postAction(payload) {
  return api("/api/action", { method: "POST", headers: { "Content-Type": "application/json" },
                       body: JSON.stringify(payload) });
}

/* An attention item that is the engine (Podman) failure itself, as
   opposed to an unrelated warning that merely mentions Podman
   (Watchtower holding the socket stays). When a fresh probe says
   engineError is gone, such an item is stale by definition — e.g.
   the pre-reboot pause-process error still sitting in a cached
   payload — and must clear from the fix queue, hero count and
   sidebar badge alike, so the filter lives in normalizeState. */
function isEngineAttention(a) {
  if (!a || typeof a !== "object") return false;
  if (a.action === "podman-migrate" || a.kind === "engine" || a.kind === "podman") return true;
  const title = String(a.title || "");
  const detail = String(a.detail || "");
  return /podman (is not responding|pause process)/i.test(title)
    || /podman ps\b[^\n]*\bfailed\b/i.test(detail)
    || /unable to create a new pause process/i.test(detail)
    || /invalid internal status/i.test(detail)
    || /service states (below may be stale or unknown|are unknown)/i.test(detail);
}

/* ---- state freshness: stale/cached/age labelling ----
   Backend contract (0.2.8): top-level generatedAt (unix seconds,
   when the body was probed) + cacheAgeMs (age of the cached body
   at serve time, 0 on a fresh probe). cacheAgeMs is a server-side
   duration, so it is authoritative for age — immune to browser/
   server clock skew, unlike now-minus-generatedAt — and it keeps
   growing from receipt while the payload sits on screen.
   generatedAt is the last-checked wall time. Older/alternate
   spellings (checkedAt, ageSeconds, nested freshness/cache/meta)
   are still read so a mixed-version payload is labelled too.
   No fields at all -> no banner (the load-error banner already
   labels retained data with its receipt time). */
const FRESH_CONTAINERS = [null, "freshness", "cache", "meta", "stateMeta"];
const freshSources = d => FRESH_CONTAINERS
  .map(k => (k === null ? d : d && d[k]))
  .filter(x => x && typeof x === "object");
const pickField = (sources, names) => {
  for (const src of sources)
    for (const name of names)
      if (src[name] !== undefined && src[name] !== null && src[name] !== "") return src[name];
  return undefined;
};
const truthyField = v => v === true || v === 1 || v === "true" || v === "yes";
function parseCheckedAt(v) {
  if (v === undefined) return null;
  if (typeof v === "number" || /^\d+(\.\d+)?$/.test(String(v).trim())) {
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) return null;
    return n > 1e12 ? n : n * 1000; /* epoch ms vs epoch s */
  }
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? t : null;
}
function parseAgeSeconds(sources) {
  const ms = pickField(sources, ["cacheAgeMs", "ageMs", "stateAgeMs", "ageMillis"]);
  if (ms !== undefined && Number.isFinite(Number(ms))) return Math.max(0, Number(ms) / 1000);
  const sec = pickField(sources, ["ageSeconds", "ageSecs", "cacheAgeSeconds",
    "stateAgeSeconds", "cachedAgeSeconds", "age"]);
  if (sec === undefined) return null;
  if (Number.isFinite(Number(sec))) return Math.max(0, Number(sec));
  const m = String(sec).trim().match(/^(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|m|min|mins|h|hr|hrs)?$/i);
  if (!m) return null;
  const mult = { ms: 0.001, s: 1, sec: 1, secs: 1, m: 60, min: 60, mins: 60, h: 3600, hr: 3600, hrs: 3600 };
  return Math.max(0, Number(m[1]) * (mult[(m[2] || "s").toLowerCase()] ?? 1));
}
const formatAge = sec => {
  sec = Math.max(0, Math.round(sec));
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m${sec % 60 ? ` ${sec % 60}s` : ""}`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h${Math.floor(sec % 3600 / 60) ? ` ${Math.floor(sec % 3600 / 60)}m` : ""}`;
  return `${Math.floor(sec / 86400)}d${Math.floor(sec % 86400 / 3600) ? ` ${Math.floor(sec % 86400 / 3600)}h` : ""}`;
};
/* -> null when the payload carries no freshness signal, else
   {stale, cached, ageSeconds|null, checkedAt|null(ms), label}.
   stale/cached true, or an age past the poll+server-cache window
   (10s poll + 5s backend cache), means "not current". A bare fresh
   checkedAt still shows last-checked + age, neutrally. */
function stateFreshness(d, nowMs = Date.now()) {
  if (!d || typeof d !== "object") return null;
  const sources = freshSources(d);
  const statusWord = String(pickField(sources,
    ["freshnessStatus", "cacheStatus", "stateStatus"]) || "").toLowerCase();
  const staleFlag = truthyField(pickField(sources, ["stale", "isStale", "stateStale"]))
    || statusWord === "stale";
  /* Contract: cacheAgeMs > 0 means this body was served from the
     backend's 5s state cache. Sub-second ages are just a waiter
     reusing a just-built body, not worth a "cached" alarm. */
  const cacheAgeRaw = pickField(sources, ["cacheAgeMs"]);
  const cacheAgeMs = cacheAgeRaw !== undefined && Number.isFinite(Number(cacheAgeRaw))
    ? Math.max(0, Number(cacheAgeRaw)) : null;
  const cachedFlag = truthyField(pickField(sources,
    ["cached", "isCached", "fromCache", "cacheHit"]))
    || statusWord === "cached" || statusWord === "hit"
    || (cacheAgeMs !== null && cacheAgeMs >= 1000);
  const checkedAt = parseCheckedAt(pickField(sources, ["generatedAt", "checkedAt",
    "lastCheckedAt", "lastChecked", "engineCheckedAt", "stateCheckedAt", "fetchedAt",
    "updatedAt", "cachedAt", "asOf", "timestamp"]));
  const ageAtReceipt = parseAgeSeconds(sources);
  let age = ageAtReceipt;
  if (age !== null && Number.isFinite(d._receivedAt))
    age += Math.max(0, (nowMs - d._receivedAt) / 1000); /* age was at receipt */
  /* Only derive age from the wall clock when no explicit age was
     sent: cacheAgeMs wins over generatedAt under clock skew. */
  if (age === null && checkedAt !== null) age = Math.max(0, (nowMs - checkedAt) / 1000);
  if (!staleFlag && !cachedFlag && checkedAt === null && age === null) return null;
  const stale = staleFlag || (age !== null && age > 15);
  /* Last-checked wall time consistent with the age shown: with an
     explicit age it is receipt-minus-age (local clock); otherwise
     the server's generatedAt/checkedAt. */
  const whenMs = ageAtReceipt !== null
    ? (Number.isFinite(d._receivedAt) ? d._receivedAt : nowMs) - ageAtReceipt * 1000
    : checkedAt;
  const when = whenMs !== null ? new Date(whenMs).toLocaleTimeString() : null;
  const ageText = age !== null ? `${formatAge(age)} ago` : "age unknown";
  const checkedText = when ? `last checked ${when} (${ageText})`
    : `last checked time unknown (${ageText})`;
  const label = stale
    ? `Stale state — ${checkedText}. This is not current; re-checking automatically.`
    : cachedFlag
      ? `Cached state — ${checkedText}. This may not be current; re-checking automatically.`
      : `State ${checkedText}.`;
  return { stale, cached: cachedFlag, ageSeconds: age, checkedAt, cacheAgeMs, label };
}
function FreshnessBanner({ d, now }) {
  const f = stateFreshness(d, now);
  if (!f) return "";
  return html`<p class="freshness ${f.stale || f.cached ? "err-banner" : "desc"}"
    role=${f.stale || f.cached ? "alert" : "status"}>${f.label}</p>`;
}

/* Fresh state probe: cache-busting query (fresh=1 is the contract
   the backend should honour by bypassing its 5s state cache; the
   timestamp defeats any intermediary) + cache:"no-store" at the
   call site. Used on page load, on visibilitychange back to
   visible, and on the poll interval — so returning to the tab
   after a reboot re-probes Podman instead of showing the old
   error as current. */
function freshStateUrl(nowMs = Date.now()) { return `/api/state?fresh=1&_=${nowMs}`; }
function shouldReprobeOnVisibility(visibilityState) { return visibilityState === "visible"; }
/* Latest-wins loader: overlapping probes (interval + visibility +
   retry) can resolve out of order; an older response landing last
   must not resurrect a cleared engine error over fresher data. */
function createLatestLoader(fetchState, onState, onError) {
  let seq = 0;
  return async () => {
    const mine = ++seq;
    try {
      const s = await fetchState();
      if (mine === seq) onState(s);
    } catch (e) {
      if (mine === seq) onError(e);
    }
  };
}

/* Fill only structural defaults so a partial/error state payload
   renders honestly instead of crashing; never invent health data. */
function normalizeState(s) {
  const services = Array.isArray(s.services) ? s.services : [];
  const attention = Array.isArray(s.attention) ? s.attention : [];
  return {
    ...s,
    _receivedAt: Date.now(),
    version: s.version || "—",
    mediaDirectory: s.mediaDirectory || "—",
    services,
    /* Engine recovered -> its fix-queue item is stale; clear it
       even if the payload still carries it. Other items stay. */
    attention: s.engineError ? attention : attention.filter(a => !isEngineAttention(a)),
    jobs: Array.isArray(s.jobs) ? s.jobs : [],
    doctor: Array.isArray(s.doctor) ? s.doctor : [],
    summary: s.summary || {
      total: services.length,
      running: services.filter(x => x.state === "running").length,
      stopped: services.filter(x => x.state === "stopped").length,
      external: services.filter(x => x.mode === "external").length,
    },
    resources: s.resources || {},
    machine: s.machine || null,
    engineError: s.engineError || null,
  };
}

const fmtBytes = n => (n == null || !Number.isFinite(n) || n < 0) ? "—" : new Intl.NumberFormat(undefined, { style: "unit", unit: n >= 1e9 ? "gigabyte" : "megabyte", maximumFractionDigits: 1 }).format(n / (n >= 1e9 ? 1e9 : 1e6));

/* Aggregate CPU/RAM/disk honesty. Backend contract (0.2.8): when
   podman ps/stats did not answer, resources.cpuPercent /
   memoryBytes (and the machine.cpu.percent / machine.ram.usedBytes
   mirrors) are null — unknown, never 0. Nulls render "—", never
   0% / 0 MB; a real sampled/idle zero still renders as zero.
   Belt and braces for older payloads that sent 0 / 0 sums on
   failure: engineError, resources.available === false, or a
   running local service with null stats (aggregate would
   understate) also gate the numbers to unknown. An explicit null
   in resources is never overridden by the machine mirror; the
   mirror only fills fields resources does not carry at all.
   Host facts (host RAM, disk) stay real even when stats are null,
   and are themselves null -> "—" when the backend cannot read
   them. */
function resourceView(d) {
  const r = (d && d.resources) || {};
  const m = (d && d.machine) || {};
  const pick = (rv, mv) => (rv !== undefined ? rv : mv);
  const cpuRaw = pick(r.cpuPercent, m.cpu && m.cpu.percent);
  const memRaw = pick(r.memoryBytes, m.ram && m.ram.usedBytes);
  const hostRaw = pick(r.hostMemoryBytes, m.ram && m.ram.hostBytes);
  const diskPctRaw = pick(r.diskUsedPercent, m.disk && m.disk.usedPercent);
  const diskFreeRaw = pick(r.diskFreeBytes, m.disk && m.disk.freeBytes);
  const statsMissing = ((d && d.services) || []).some(s =>
    s.enabled && s.mode !== "external" && s.state === "running" &&
    (s.cpuPercent == null || s.memoryBytes == null));
  const gated = !!(d && d.engineError) || r.available === false || statsMissing;
  const cpu = !gated && Number.isFinite(cpuRaw) ? cpuRaw : null;
  const mem = !gated && Number.isFinite(memRaw) && memRaw >= 0 ? memRaw : null;
  return {
    unknown: cpu === null || mem === null,
    cpu,
    mem,
    hostMem: Number.isFinite(hostRaw) && hostRaw > 0 ? hostRaw : null,
    diskUsedPercent: Number.isFinite(diskPctRaw) ? diskPctRaw : null,
    diskFreeBytes: Number.isFinite(diskFreeRaw) && diskFreeRaw >= 0 ? diskFreeRaw : null,
  };
}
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
  useEffect(() => { document.title = `Nyams · ${routes.find(([k]) => k === route)[1]}`; }, [route]);
  return route;
}

function Pill({ s }) {
  const label = !s.enabled ? "Disabled" : s.mode === "external" ? "External" : s.state === "running" ? "Running" : s.state === "stopped" ? "Stopped" : s.state;
  const cls = !s.enabled ? "disabled" : s.mode === "external" ? "external" : s.state;
  return html`<span class="pill"><span class="dot ${cls}" aria-hidden="true"></span>${label}</span>`;
}

const normText = t => String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
function dedupeAttention(list) {
  return [...new Map(list.map(a =>
    [`${a.title}|${a.detail}|${a.action || ""}|${a.detailFull || ""}`, a])).values()];
}
const jobSev = st => st === "succeeded" ? "ok" : (st === "failed" || st === "error") ? "bad"
  : (st === "running" || st === "queued" || st === "pending") ? "warn" : "skip";
/* Monogram letter must stay legible on light brand colours (radarr amber etc). */
const monoText = hex => {
  const n = parseInt(hex.slice(1), 16), [r, g, b] = [n >> 16 & 255, n >> 8 & 255, n & 255]
    .map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
  return (.2126 * r + .7152 * g + .0722 * b) > .32 ? "#14100a" : "#fff";
};
const COLORS = { jellyfin: "#7b5cd6", sonarr: "#2e9be6", radarr: "#e6b93d", lidarr: "#3fae6a", prowlarr: "#d65c5c", qbittorrent: "#4a7dd6", bazarr: "#c65cd6", seerr: "#5c8ad6", flaresolverr: "#d67b3d" };
const ICONS = { overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', services: 'M4 6h16M4 12h16M4 18h16', activity: 'M3 12h4l3-8 4 16 3-8h4', settings: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2' };
function ServiceCard({ s, act, busy, hostBytes, engineDown }) {
  /* No sample, no number: engine down / state unknown / not running
     renders "—", even if a payload carries 0s. A sampled 0% CPU on a
     running service is real and still shows. */
  const sampled = !engineDown && s.state === "running";
  /* Null stats are unknown ("—"); a sampled 0 is a real zero. */
  const mem = sampled && Number.isFinite(s.memoryBytes) && s.memoryBytes >= 0 ? s.memoryBytes : null;
  const cpu = sampled && Number.isFinite(s.cpuPercent) ? s.cpuPercent : null;
  const ramPct = mem != null && hostBytes ? Math.min(100, mem / hostBytes * 100) : 0;
  const bg = COLORS[s.name] || "#3b6fe0";
  return html`<article class="svc">
    <div class="svc-id"><span class="mono" style=${`background:${bg};color:${monoText(bg)}`} aria-hidden="true">${s.title.slice(0, 1)}</span>
      <div style="min-width:0"><h3 title=${s.title}>${s.title}</h3><p>${s.description}</p></div></div>
    <span class="svc-status"><${Pill} s=${s}/></span>
    <span class="num svc-port">${s.mode === "external" ? "External" : s.port ? `:${s.port}` : "—"}</span>
    <span class="ram"><span class="num">${mem != null ? fmtBytes(mem) + " RAM" : "—"}${cpu != null ? ` · ${cpu}% CPU` : ""}</span>
      ${hostBytes && mem != null ? html`<span class="meter" role="img" aria-label=${`${s.title} memory ${fmtBytes(mem)} of ${fmtBytes(hostBytes)} host RAM`}><i style=${`width:${ramPct}%`}></i></span>` : ""}</span>
    <span class="svc-actions">
      ${s.url && html`<a class="btn small primary" href=${s.url} target="_blank" rel="noopener noreferrer" aria-label=${`Open ${s.title} (opens in a new tab)`}>Open</a>`}
      <button class="btn small ghost" disabled=${busy} aria-label=${`Manage ${s.title}`} onClick=${() => act("manage", s)}>Manage</button>
      <button class="btn small ghost" disabled=${busy} aria-label=${`Logs for ${s.title}`} onClick=${() => act("logs", s)}>Logs</button>
      <button class="switch" role="switch" disabled=${busy} aria-checked=${s.enabled} aria-label=${`${s.enabled ? "Disable" : "Enable"} ${s.title}`}
        onClick=${() => act("toggle", s)}></button>
    </span></article>`;
}
function ServiceTable({ list, act, busy, hostBytes, engineDown }) {
  return html`<div><div class="svc-head" aria-hidden="true"><span>Service</span><span>Status</span><span>Port</span><span>Memory · CPU</span><span></span></div>
  ${list.map(s => html`<${ServiceCard} key=${s.name} s=${s} act=${act} busy=${busy} hostBytes=${hostBytes} engineDown=${engineDown}/>` )}</div>`;
}

function Hero({ d, act, busy, score, verdict, level, doc, stoppedEnabled }) {
  const res = resourceView(d);
  const attn = dedupeAttention(d.attention);
  const ringPct = score != null ? score : (d.summary.total ? d.summary.running / d.summary.total * 100 : 0);
  const ringMain = score != null ? score : `${d.summary.running}/${d.summary.total}`;
  const ringLabel = score != null ? "doctor" : "running";
  const detail = attn.length
    ? `${attn.length} item${attn.length > 1 ? "s" : ""} in the fix queue below.`
    : stoppedEnabled ? `${stoppedEnabled} enabled service${stoppedEnabled > 1 ? "s are" : " is"} stopped. Start the stack, or disable ${stoppedEnabled > 1 ? "them" : "it"} if that is intentional.`
    : doc.scored ? `Latest doctor checks: ${doc.pass} pass, ${doc.warn} warn, ${doc.fail} fail${doc.skip ? `, ${doc.skip} skipped` : ""}.`
    : "No warnings reported. Doctor results appear in Settings once checks run.";
  return html`<section class="hero" aria-label="Stack health">
    <div class="ring ${level}" style=${`--p:${ringPct}`} role="img"
      aria-label=${score != null ? `Doctor score ${score} of 100 (${doc.pass} pass, ${doc.warn} warn, ${doc.fail} fail) — ${verdict}` : `${d.summary.running} of ${d.summary.total} services running — ${verdict}`}>
      <div class="ring-in"><b>${ringMain}</b><span>${ringLabel}</span></div></div>
    <div class="hero-text"><h2>${verdict}</h2>
      <p>${detail}</p>
      <div class="chips">
        <span class="chip"><span class="dot running"></span>${d.summary.running} running</span>
        <span class="chip"><span class="dot stopped"></span>${d.summary.stopped} stopped</span>
        <span class="chip"><span class="dot external"></span>${d.summary.external} external</span>
        <span class="chip">Disk ${res.diskUsedPercent != null ? `${res.diskUsedPercent}% · ${fmtBytes(res.diskFreeBytes)} free` : "—"}</span>
        <span class="chip" title=${res.mem === null ? "Unknown — Podman did not report container stats" : null}>RAM ${fmtBytes(res.mem)} / ${fmtBytes(res.hostMem)}</span>
        ${doc.scored ? html`<span class="chip">Doctor ${doc.pass} pass · ${doc.warn} warn · ${doc.fail} fail</span>` : ""}
      </div></div>
    <div class="hero-actions">
      <button class="btn primary" disabled=${busy} onClick=${() => act("start")}>Start stack</button>
      <button class="btn" disabled=${busy} onClick=${() => act("restart")}>Restart stack</button>
      <button class="btn" disabled=${busy} onClick=${() => act("update")}>Update stack</button>
      <button class="btn" disabled=${busy} onClick=${() => act("backup")}>Back up now</button>
    </div></section>`;
}

function doctorCounts(doctor) {
  const c = { pass: 0, warn: 0, fail: 0, skip: 0 };
  for (const x of doctor) c[x.sev === "ok" ? "pass" : x.sev === "bad" ? "fail" : x.sev === "warn" ? "warn" : "skip"]++;
  c.scored = c.pass + c.warn + c.fail;
  return c;
}
function Overview({ d, act, busy }) {
  const attn = dedupeAttention(d.attention);
  const doc = doctorCounts(d.doctor);
  /* Score is the doctor pass rate (warn = half), never invented weights.
     No doctor data -> no score; the ring shows running/total instead. */
  const score = doc.scored ? Math.round((doc.pass + doc.warn * 0.5) / doc.scored * 100) : null;
  const stoppedEnabled = d.services.filter(s => s.enabled && s.mode !== "external" && s.state === "stopped").length;
  const level = (attn.some(a => a.sev === "bad") || doc.fail) ? "bad"
    : (attn.length || doc.warn || stoppedEnabled) ? "warn" : d.services.length ? "ok" : "neutral";
  const verdict = level === "bad" ? "Needs a fix"
    : (attn.length || doc.warn) ? "Running, with warnings"
    : stoppedEnabled ? "Some services are stopped"
    : d.services.length ? "All healthy" : "No services yet";
  return html`<div class="overview"><h1 tabindex="-1">Overview</h1><p class="sub">Health, fixes, services and this machine — one screen, nothing buried.</p>
  <${Hero} d=${d} act=${act} busy=${busy} score=${score} verdict=${verdict} level=${level} doc=${doc} stoppedEnabled=${stoppedEnabled}/>
  <div class="cols">
    <section class="panel" aria-label="Services"><h2>Services <span class="badge" aria-hidden="true">${d.services.length}</span></h2>
      ${d.services.length ? html`<${ServiceTable} list=${d.services} act=${act} busy=${busy} hostBytes=${resourceView(d).hostMem} engineDown=${!!d.engineError}/>` : html`<p class="desc">No services reported yet.</p>`}</section>
    <${Rail} d=${d} act=${act} busy=${busy}/>
  </div></div>`;
}

/* Long fix-queue errors (the 463-char pause-process Podman error is
   the regression fixture) collapse to ~3 lines, wrapping anywhere
   so unbroken paths/ids stay inside the card. Backend contract
   (0.2.8): detail is already truncated to 240 chars, the full text
   rides in detailFull with expandable:true — collapsed shows
   detail verbatim, Expand shows detailFull verbatim, Collapse
   returns to detail. Older payloads without detailFull get the
   client-side 180-char cap instead, expanding to the whole detail.
   Short details render whole with no toggle. Accepts an attention/
   doctor item or a bare detail string. */
const QUEUE_DETAIL_CAP = 180;
function queueDetailView(item, expanded) {
  const a = typeof item === "string" ? { detail: item } : (item || {});
  const detail = String(a.detail || "");
  const full = typeof a.detailFull === "string" && a.detailFull ? a.detailFull : detail;
  if (full !== detail)
    return { full, truncated: true, expandable: true, text: expanded ? full : detail };
  const truncated = full.length > QUEUE_DETAIL_CAP;
  if (!truncated || expanded)
    return { full, truncated, expandable: truncated, text: full };
  let cut = full.slice(0, QUEUE_DETAIL_CAP);
  const lastSpace = cut.lastIndexOf(" ");
  if (lastSpace > QUEUE_DETAIL_CAP * 0.6) cut = cut.slice(0, lastSpace);
  return { full, truncated, expandable: true, text: `${cut.trimEnd()}…` };
}

/* Podman pause-process recovery (attention action
   "podman-migrate"): the fix-queue button never POSTs directly.
   It opens the shared typed-confirm dialog showing the backend's
   confirmBody verbatim (accurate consequences: migrate stops ALL
   rootless containers, deletes nothing), the user must type the
   confirm word ("migrate"), and only then does submitConfirm POST
   {kind:"podman-migrate", confirm:"migrate"} via api()/postAction
   — toast + job polling exactly like every other action. The
   backend re-checks confirm + failure class; its error stays in
   the dialog. Returns null for any other attention item. */
const MIGRATE_CONFIRM_FALLBACK =
  "This runs `podman system migrate`: it stops ALL of your rootless " +
  "containers (not just nyams) and the pause process, and does not " +
  "restart them; it does not delete containers, images, volumes or " +
  "media. After it succeeds, Nyams starts the stack again; any other " +
  "containers stay stopped until you start them. If migrate itself " +
  "fails, reboot the machine yourself, then run `nyams start`.";
function migrateConfirm(item) {
  if (!item || item.action !== "podman-migrate") return null;
  return {
    kind: "podman-migrate",
    expected: typeof item.confirm === "string" && item.confirm ? item.confirm : "migrate",
    title: "Repair Podman?",
    body: typeof item.confirmBody === "string" && item.confirmBody
      ? item.confirmBody : MIGRATE_CONFIRM_FALLBACK,
    confirmLabel: item.fix || "Repair Podman",
  };
}
/* Exact POST /api/action payload for a typed-confirm dialog.
   podman-migrate is unscoped: no service/file keys, ever. */
function confirmPayload(confirm, text, file) {
  if (!confirm) return null;
  if (confirm.kind === "destroy")
    return { kind: "destroy", service: confirm.service, confirm: text };
  if (confirm.kind === "restore")
    return { kind: "restore", file, confirm: text };
  if (confirm.kind === "podman-migrate")
    return { kind: "podman-migrate", confirm: text };
  return null;
}
function FixQueue({ d, act, busy }) {
  const attn = dedupeAttention(d.attention);
  const [expandedKeys, setExpandedKeys] = useState([]);
  const toggle = key => setExpandedKeys(keys =>
    keys.includes(key) ? keys.filter(k => k !== key) : [...keys, key]);
  return html`<section class="panel" aria-label="Needs attention"><h2>Fix queue ${attn.length > 0 && html`<span class="badge warn" aria-hidden="true">${attn.length}</span>`}</h2>
        ${attn.length ? html`<ul class="queue">${attn.map((a, i) => {
          /* Identity without embedding the (possibly huge) detail:
             a changed detail/detailFull re-collapses instead of
             staying open over new text. */
          const detail = String(a.detailFull || a.detail || "");
          let hash = 5381;
          for (let c = 0; c < detail.length; c++) hash = ((hash << 5) + hash + detail.charCodeAt(c)) | 0;
          const key = `${a.title}|${a.action || ""}|${detail.length}|${hash}|${i}`;
          const expanded = expandedKeys.includes(key);
          const view = queueDetailView(a, expanded);
          const detailId = `queue-detail-${i}`;
          const fixLabel = a.fix || (a.action === "podman-migrate" ? "Repair Podman" : "Fix");
          return html`<li key=${key}>
          <span class="qn ${a.sev}" aria-hidden="true">!</span><div class="queue-text"><strong><span class="sr-only">${a.sev === "bad" ? "Problem: " : "Warning: "}</span>${a.title}</strong>
          <p id=${detailId} class="queue-detail ${view.truncated && !expanded ? "collapsed" : ""}">${view.text}</p>
          <div class="queue-actions">
          ${view.expandable && html`<button class="btn small ghost" aria-expanded=${expanded} aria-controls=${detailId}
            aria-label=${`${expanded ? "Collapse" : "Expand"} full error — ${a.title}`}
            onClick=${() => toggle(key)}>${expanded ? "Collapse" : "Expand"}</button>`}
          <button class="btn small ${a.sev === "bad" ? "primary" : ""}" disabled=${busy} aria-label=${`${fixLabel} — ${a.title}`} onClick=${() => act("fix", a)}>${fixLabel}</button>
          </div></div></li>`;
        })}</ul>`
        : html`<p class="desc">Nothing needs attention.</p>`}</section>`;
}
function Machine({ d }) {
  const res = resourceView(d);
  const ramPct = res.mem != null && res.hostMem ? Math.min(100, res.mem / res.hostMem * 100) : 0;
  return html`<section class="panel" aria-label="This machine"><h2>This machine</h2>
        <div class="gauge"><span class="lbl">CPU</span><span class="meter" role="img" aria-label=${res.cpu != null ? `CPU ${res.cpu} percent` : "CPU unknown — Podman did not report container stats"}><i style=${`width:${Math.min(100, res.cpu || 0)}%`}></i></span><b title=${res.cpu === null ? "Unknown — Podman did not report container stats" : null}>${res.cpu != null ? `${res.cpu}%` : "—"}</b></div>
        <div class="gauge"><span class="lbl">RAM</span><span class="meter" role="img" aria-label=${res.mem != null ? `RAM ${fmtBytes(res.mem)} of ${fmtBytes(res.hostMem)}${res.hostMem ? `, ${Math.round(ramPct)} percent` : ""}` : "RAM unknown — Podman did not report container stats"}><i style=${`width:${ramPct}%`}></i></span><b title=${res.mem === null ? "Unknown — Podman did not report container stats" : null}>${fmtBytes(res.mem)}</b></div>
        <div class="gauge"><span class="lbl">Disk</span><span class="meter" role="img" aria-label=${`Disk ${res.diskUsedPercent ?? "unknown"} percent full`}><i class=${res.diskUsedPercent >= 85 ? "hot" : ""} style=${`width:${res.diskUsedPercent || 0}%`}></i></span><b>${res.diskUsedPercent != null ? `${res.diskUsedPercent}%` : "—"}</b></div>
        <p class="path">Media folder<br/><strong style="color:var(--text)">${d.mediaDirectory}</strong><br/>${fmtBytes(res.diskFreeBytes)} free</p></section>`;
}
function Feed({ d }) {
  return html`<section class="panel" aria-label="Recent activity"><h2>Recent activity</h2>
        ${d.jobs.length ? html`<ul class="feed">${d.jobs.map(j => html`<li key=${j.id}><span class="dot ${{ ok: "running", bad: "stopped", warn: "warn", skip: "" }[jobSev(j.status)]}" style="margin-top:7px" aria-hidden="true"></span>
          <div class="feed-text"><strong>${j.label}</strong> <span class="sev ${jobSev(j.status)}">${j.status}</span>
          ${String(j.detail || "").length > 160
            ? html`<p>${trunc(j.detail, 160)}</p><details><summary>Full detail</summary><p>${j.detail}</p></details>`
            : html`<p>${j.detail}</p>`}</div><span class="when">${j.when}</span></li>`)}</ul>`
        : html`<p class="desc">No operations yet. Actions you run will appear here with their real result.</p>`}
        <p style="margin:14px 0 0"><a href="#/activity">All activity →</a></p></section>`;
}
function Rail({ d, act, busy }) {
  return html`<div class="rail"><${FixQueue} d=${d} act=${act} busy=${busy}/> <${Machine} d=${d}/> <${Feed} d=${d}/></div>`;
}

function Services({ d, act, busy }) {
  const [q, setQ] = useState(""); const [f, setF] = useState("all");
  const needsAttention = s => s.enabled && s.mode !== "external" && s.state !== "running";
  const counts = { running: d.services.filter(s => s.state === "running").length,
    attention: d.services.filter(needsAttention).length,
    external: d.services.filter(s => s.mode === "external").length };
  const list = d.services.filter(s => (f === "all" || (f === "attention" ? needsAttention(s) : s.state === f || s.mode === f))
    && `${s.title} ${s.name} ${s.description} ${s.port || ""} ${s.state} ${s.mode}`.toLowerCase().includes(q.toLowerCase()));
  return html`<h1 tabindex="-1">Services</h1>
  <p class="sub">Open, restart, read logs, or disable any app. Wiring between apps is reconciled automatically — no manual Sonarr/Radarr edits.</p>
  <div class="toolbar">
    <div class="field"><label for="q">Search services</label>
      <input id="q" name="q" type="search" autocomplete="off" placeholder="e.g. sonarr…" value=${q} onInput=${e => setQ(e.target.value)}/></div>
    <div class="field"><label for="f">Show</label>
      <select id="f" name="f" value=${f} onChange=${e => setF(e.target.value)}>
        <option value="all">All ${d.services.length}</option><option value="running">Running ${counts.running}</option>
        <option value="attention">Needs attention ${counts.attention}</option><option value="external">External ${counts.external}</option></select></div>
    <a class="btn primary" href="/configure#/settings">Edit configuration</a>
  </div>
  ${list.length ? html`<section class="panel"><${ServiceTable} list=${list} act=${act} busy=${busy} hostBytes=${resourceView(d).hostMem} engineDown=${!!d.engineError}/></section>`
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
    <span><span class="sev ${jobSev(j.status)}">${j.status}</span></span>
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
function Settings({ d, act, say, reload, busy }) {
  const [cfg, setCfg] = useState(null);
  const [cfgErr, setCfgErr] = useState("");
  const [form, setForm] = useState(null);
  const [baseline, setBaseline] = useState(null);
  const [saving, setSaving] = useState(false);
  const loadCfg = () => {
    setCfgErr("");
    api("/api/config").then(c => {
      if (c && c.error) throw new Error(c.error);
      setCfg(c);
      const f = {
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
      };
      setForm(f);
      setBaseline(JSON.stringify(f));
    }).catch(e => setCfgErr(e.message));
  };
  useEffect(loadCfg, []);
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));
  const save = async apply => {
    if (!form || saving) return;
    const payload = { ...form };
    for (const k of ["PUID", "PGID", "NYAMS_DASHBOARD_PORT"]) {
      const raw = String(payload[k] ?? "").trim();
      const n = Number(raw);
      const [lo, hi] = k === "NYAMS_DASHBOARD_PORT" ? [1, 65535] : [0, 4294967295];
      if (!raw || !Number.isInteger(n) || n < lo || n > hi)
        return say(`${k} must be a whole number between ${lo} and ${hi} — nothing was saved.`, true);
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
      const clean = { ...form, NYAMS_ADMIN_PASSWORD: "", QBITTORRENT_PASSWORD: "" };
      setForm(clean);
      setBaseline(JSON.stringify(clean));
      say(saved._note || "Configuration saved.");
      reload();
      if (apply) await act("apply");
    } catch (e) {
      say(`Save failed: ${e.message}`, true);
    } finally { setSaving(false); }
  };
  const mediaOptions = ["jellyfin", "silo", "plex"];
  if (form && !mediaOptions.includes(form.MEDIA_SERVICE)) mediaOptions.push(form.MEDIA_SERVICE);
  const mediaLabel = o => o[0].toUpperCase() + o.slice(1);
  const dirty = !!(form && baseline && JSON.stringify(form) !== baseline);
  /* Cross-surface dedupe: a config warning already announced in the fix
     queue or as a doctor row (same page, below) is not repeated here. */
  const announced = [...dedupeAttention(d.attention).flatMap(a => [a.title, a.detail, a.detailFull]),
    ...d.doctor.flatMap(c => [c.detail || c.label, c.detailFull, c.fix])].map(normText).filter(t => t.length > 12);
  const allWarnings = [...new Set(cfg?._warnings || [])];
  const warnings = allWarnings.filter(w => {
    const n = normText(w);
    return !announced.some(t => t.includes(n) || n.includes(t));
  });
  const suppressedWarnings = allWarnings.length - warnings.length;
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
      ${warnings.length > 0 && html`<ul class="queue doctor-list" style="margin-top:12px">
        ${warnings.map(w => html`<li key=${w}><span class="sev warn">Warn</span><div class="what"><strong>${w}</strong></div></li>`)}</ul>`}
      ${suppressedWarnings > 0 && html`<p class="desc">${suppressedWarnings} configuration warning${suppressedWarnings > 1 ? "s are" : " is"} already shown in the fix queue / doctor checks — not repeated here.</p>`}
      <div class="form-grid">
        <div class="field"><label for="cfg-media">Media folder</label>
          <input id="cfg-media" type="text" value=${form.MEDIA_DIRECTORY} onInput=${e => set("MEDIA_DIRECTORY", e.target.value)}/></div>
        <div class="field"><label for="cfg-service">Media server</label>
          <select id="cfg-service" value=${form.MEDIA_SERVICE} onChange=${e => set("MEDIA_SERVICE", e.target.value)}>
            ${mediaOptions.map(o => html`<option key=${o} value=${o}>${mediaLabel(o)}</option>`)}</select></div>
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
        <button class="btn primary" disabled=${saving || busy} onClick=${() => save(true)}>${saving ? "Saving…" : "Save and apply"}</button>
        <button class="btn" disabled=${saving || busy} onClick=${() => save(false)}>Save only</button>
        <button class="btn" disabled=${busy} onClick=${() => act("backup")}>Back up now</button>
        <button class="btn" disabled=${busy} onClick=${() => act("restore")}>Restore backup…</button>
        ${dirty && html`<span class="chip dirty" role="status">Unsaved changes</span>`}
      </div>
      <p class="desc">“Save and apply” saves, then queues a stack start so the new configuration, wiring and containers take effect. Dashboard host/port and password changes take effect on dashboard restart.</p>
    </div>`}
  </div>
  <h2 style="margin-top:26px">Health checks (doctor)</h2>
  ${d.doctor.length ? html`<${DoctorList} doctor=${d.doctor}/>` : html`<p class="desc">No health checks reported.</p>`}
  <h2 style="margin-top:26px">Danger zone</h2>
  <div class="card"><p class="desc">Stop removes containers but keeps all data. Destroy deletes configuration and container data — media files are never touched, and you must type the stack name.</p>
    <div class="actions"><button class="btn" disabled=${busy} onClick=${() => act("stop")}>Stop stack</button>
    <button class="btn danger" disabled=${busy} onClick=${() => act("destroy")}>Destroy stack…</button></div></div>`;
}

const SEV_LABEL = { ok: "Pass", warn: "Warn", bad: "Fail", skip: "Skip" };
function DoctorList({ doctor }) {
  const rows = [...new Map(doctor.map(c => [`${c.id}|${c.label}`, c])).values()];
  const counts = doctorCounts(rows);
  const problems = rows.filter(c => c.sev !== "ok");
  const passes = rows.filter(c => c.sev === "ok");
  const sections = [...new Set(problems.map(c => c.section || "Checks"))];
  const [expandedKeys, setExpandedKeys] = useState([]);
  const toggle = key => setExpandedKeys(keys =>
    keys.includes(key) ? keys.filter(k => k !== key) : [...keys, key]);
  /* Backend contract: label is the 240-char truncated row text,
     detail/detailFull carry the full text with expandable:true —
     collapsed shows label, Expand shows detailFull verbatim.
     Legacy rows (no detailFull) keep detail as the row text,
     client-capped when long. */
  const row = (c, i, { idPrefix = "", showSection = false, showFix = true } = {}) => {
    const key = `${idPrefix}${c.id}|${c.label}|${i}`;
    const expanded = expandedKeys.includes(key);
    const view = queueDetailView(
      c.expandable || c.detailFull
        ? { detail: c.label || c.detail, detailFull: c.detailFull }
        : { detail: c.detail || c.label },
      expanded);
    const detailId = `doctor-detail-${idPrefix}${i}`;
    return html`<li key=${key}>
    <span class="sev ${c.sev}">${SEV_LABEL[c.sev] || "Warn"}</span>
    <div class="what"><strong id=${detailId} class="queue-detail">${showSection && c.section ? `${c.section}: ` : ""}${view.text}</strong>
    ${showFix && c.fix && html`<p class="doc-fix">Fix: ${c.fix}</p>`}
    ${view.expandable && html`<div class="queue-actions"><button class="btn small ghost"
      aria-expanded=${expanded} aria-controls=${detailId}
      aria-label=${`${expanded ? "Collapse" : "Expand"} full detail — ${c.label || c.id}`}
      onClick=${() => toggle(key)}>${expanded ? "Collapse" : "Expand"}</button></div>`}</div></li>`;
  };
  return html`<div>
    <p class="desc" role="status">${counts.pass} pass · ${counts.warn} warn · ${counts.fail} fail${counts.skip ? ` · ${counts.skip} skipped` : ""}</p>
    ${problems.length
      ? sections.map(sec => html`<div key=${sec}><h3 class="doc-section">${sec}</h3>
          <ul class="queue doctor-list">${problems.filter(c => (c.section || "Checks") === sec).map((c, i) => row(c, i, { idPrefix: `${sections.indexOf(sec)}-` }))}</ul></div>`)
      : html`<p class="desc">Every check passed.</p>`}
    ${passes.length > 0 && html`<details class="doc-passes"><summary>Passing checks (${passes.length})</summary>
      <ul class="queue doctor-list">${passes.map((c, i) => row(c, i, { idPrefix: "pass-", showSection: true, showFix: false }))}</ul></details>`}
  </div>`;
}

function Sidebar({ d, route, warn, theme, themeName, act, busy }) {
  const navLabel = k => k === "overview" && warn > 0 ? `Overview, ${warn} need${warn > 1 ? "" : "s"} attention`
    : k === "services" ? `Services, ${d.services.length} total` : null;
  return html`<aside class="side">
    <div class="brand"><span class="mark" aria-hidden="true">N</span>Nyams<small>media stack manager</small></div>
    <nav aria-label="Main">${routes.map(([k, label]) => html`
      <a key=${k} href=${`#/${k}`} aria-current=${route === k ? "page" : null} aria-label=${navLabel(k)}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${ICONS[k]}/></svg>${label}
      ${k === "overview" && warn > 0 && html`<span class="badge warn" aria-hidden="true">${warn}</span>`}
      ${k === "services" && html`<span class="badge" aria-hidden="true">${d.services.length}</span>`}</a>`)}</nav>
    <div class="side-foot">
      <div class="side-status"><strong>${d.summary.running} of ${d.summary.total} running</strong>
        <span class="side-host">${location.host}<br/>Nyams ${d.version}</span></div>
      <div class="side-actions">
        <button class="btn small" onClick=${theme} aria-pressed=${themeName === "dark"}
          aria-label=${`Switch to ${themeName === "dark" ? "light" : "dark"} theme`}>${themeName === "dark" ? "Dark" : "Light"} theme</button>
        <button class="btn small" disabled=${busy} onClick=${() => act("signout")}>Sign out</button>
      </div>
    </div>
  </aside>`;
}

function Toast({ toast, close }) {
  const ref = useRef(null);
  useEffect(() => {
    const el = ref.current;
    if (!el || !el.showPopover) return;
    try {
      /* Re-show on every toast so it re-tops above any dialog opened since. */
      if (toast) { if (el.matches(":popover-open")) el.hidePopover(); el.showPopover(); }
      if (!toast && el.matches(":popover-open")) el.hidePopover();
    } catch (_) { /* popover unsupported: fixed-position fallback still shows */ }
  }, [toast]);
  return html`<div ref=${ref} popover="manual" class="toast-wrap"
    role=${toast && toast.bad ? "alert" : "status"} aria-live=${toast && toast.bad ? "assertive" : "polite"}>
    ${toast && html`<div class="toast ${toast.bad ? "bad" : ""}"><span>${toast.msg}</span>
      <button class="toast-x" aria-label="Dismiss notification" onClick=${close}>×</button></div>`}
  </div>`;
}

function App() {
  const route = useRoute();
  const [d, setD] = useState(null);
  const [loadErr, setLoadErr] = useState("");
  const [lastOk, setLastOk] = useState("");
  const [toast, setToast] = useState(null);
  const [manage, setManage] = useState(null);
  const [logs, setLogs] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(null);
  const [confirmText, setConfirmText] = useState("");
  const [confirmFile, setConfirmFile] = useState("");
  const [confirmErr, setConfirmErr] = useState("");
  const [themeName, setThemeName] = useState(() =>
    document.documentElement.dataset.theme === "light" ? "light" : "dark");
  const dlg = useRef(null);
  const logsDlg = useRef(null);
  const confirmDlg = useRef(null);
  const toastTimer = useRef(null);
  const prevRoute = useRef(null);

  const say = (msg, bad = false) => {
    setToast({ msg, bad });
    clearTimeout(toastTimer.current);
    /* Errors stay until dismissed; successes auto-expire. */
    if (!bad) toastTimer.current = setTimeout(() => setToast(null), 5000);
  };

  /* Auto-reprobe, always bypassing caches: on page load, when the
     tab becomes visible again (the post-reboot return), and every
     10s while visible. A fresh payload with engineError gone clears
     the stale fix-queue item via normalizeState. */
  const loadRef = useRef(null);
  if (!loadRef.current) {
    loadRef.current = createLatestLoader(
      async () => normalizeState(await api(freshStateUrl(), { cache: "no-store" })),
      s => {
        setD(s);
        setLoadErr("");
        setLastOk(new Date().toLocaleTimeString());
      },
      e => {
        /* Honest error state: keep last real data if we have it
           (labelled stale below), otherwise show the error + retry.
           Never substitute invented/demo data. */
        setLoadErr(e.message);
      });
  }
  const load = () => loadRef.current();
  useEffect(() => {
    load();
    const t = setInterval(() => { if (!document.hidden) load(); }, 10000);
    const onVisibility = () => {
      if (shouldReprobeOnVisibility(document.visibilityState)) load();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);
  const refreshSoon = () => { setTimeout(load, 1500); setTimeout(load, 4500); };
  useEffect(() => { if (manage && dlg.current && !dlg.current.open) dlg.current.showModal(); }, [manage]);
  useEffect(() => {
    if (confirm && confirmDlg.current && !confirmDlg.current.open) {
      confirmDlg.current.showModal();
      confirmDlg.current.querySelector("input")?.focus();
    }
  }, [confirm]);
  /* Focus the page heading on route change, once data exists (not on
     first load, and never via the skip link's hash). */
  useEffect(() => {
    if (!d) return;
    if (prevRoute.current === null) { prevRoute.current = route; return; }
    if (prevRoute.current !== route) {
      prevRoute.current = route;
      document.querySelector("main h1")?.focus({ preventScroll: true });
    }
  }, [route, d]);
  /* logs updates loading -> loaded while open; showModal on an open dialog throws. */
  useEffect(() => { if (logs && logsDlg.current && !logsDlg.current.open) logsDlg.current.showModal(); }, [logs]);

  const queued = label => { say(`${label} queued — the real result lands in Activity.`); refreshSoon(); };

  const backupSuggestions = () => [...new Set((d?.jobs || [])
    .flatMap(j => `${j.label || ""} ${j.detail || ""}`.match(/[\w.-]+\.tar\.gz/g) || []))];

  const act = async (kind, obj) => {
    if (kind === "manage") return setManage(obj);
    if (kind === "configure") { location.href = "/configure#/settings"; return; }
    /* Fix-queue "Repair Podman": open the typed-confirm dialog
       (confirmBody + type "migrate"); never POST from the button. */
    if (kind === "fix" && obj && obj.action === "podman-migrate") {
      setManage(null);
      setConfirmText("");
      setConfirmErr("");
      setConfirmFile("");
      setConfirm(migrateConfirm(obj));
      return;
    }
    if (kind === "destroy" || kind === "restore") {
      setManage(null);
      setConfirmText("");
      setConfirmErr("");
      setConfirmFile(kind === "restore" ? (backupSuggestions()[0] || "") : "");
      setConfirm(kind === "destroy"
        ? { kind, service: obj?.name, expected: obj?.name || "nyams",
            title: obj ? `Destroy ${obj.title}?` : "Destroy the stack?",
            body: `This deletes ${obj ? `${obj.title}'s` : "the stack's"} stored configuration and container data. Media files are never deleted.`,
            confirmLabel: "Destroy" }
        : { kind, expected: "restore", title: "Restore a backup?",
            body: "Restoring overwrites the current install configuration and container data. Media files are never deleted. Backups stored elsewhere: use `nyams restore <path>` in a terminal.",
            confirmLabel: "Restore" });
      return;
    }
    if (busy) return say("Still sending the previous action — wait for its answer first.", true);
    setBusy(true);
    try {
      const svc = obj && obj.name ? obj.name : undefined;
      const target = obj && obj.title ? obj.title : "stack";
      switch (kind) {
        case "start": case "restart": case "stop": case "update":
          await postAction({ kind, service: svc });
          setManage(null); /* close dialog so the result is visible, not stale */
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
      setBusy(false);
    }
  };

  const submitConfirm = async () => {
    if (!confirm || busy) return;
    const file = confirmFile.trim();
    if (confirm.kind === "restore" && (!file || /[/\\]/.test(file)))
      return setConfirmErr("Enter a bare backup filename from the backups folder (no path), e.g. nyams-backup-….tar.gz.");
    if (confirmText.trim() !== confirm.expected)
      return setConfirmErr(`Type ${confirm.expected} exactly to confirm — nothing was sent.`);
    setBusy(true);
    setConfirmErr("");
    try {
      await postAction(confirmPayload(confirm, confirmText.trim(), file));
      const label = confirm.kind === "destroy"
        ? `Destroy ${confirm.service || "stack"}`
        : confirm.kind === "podman-migrate"
          ? "Repair Podman (podman system migrate + start stack)"
          : `Restore ${file}`;
      setConfirm(null);
      queued(label); /* toast + refreshSoon job polling, as usual */
    } catch (e) {
      setConfirmErr(e.message); /* stay open with the server's own error */
    } finally { setBusy(false); }
  };

  const theme = () => {
    const next = themeName === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    setThemeName(next);
    try { localStorage.setItem("nyams-theme", next); } catch (_) { /* private mode */ }
  };
  const skipToContent = e => {
    e.preventDefault(); /* never touch location.hash: routing owns it */
    const target = document.querySelector("main h1") || document.getElementById("main");
    target?.focus({ preventScroll: false });
    target?.scrollIntoView();
  };

  if (!d) {
    return html`<main id="main" tabindex="-1">
      ${loadErr
        ? html`<div class="card" role="alert"><h1 tabindex="-1">Cannot load your stack</h1>
            <p class="desc">${loadErr}</p>
            <p class="desc">No data is being shown because the Nyams API did not answer — this is not a healthy-stack view. Check that nyams is running, then retry.</p>
            <div class="actions"><button class="btn primary" onClick=${load}>Retry</button>
            <button class="btn" onClick=${() => act("signout")}>Sign out</button></div></div>`
        : html`<p role="status">Loading your stack…</p>`}
      <${Toast} toast=${toast} close=${() => setToast(null)}/>
    </main>`;
  }
  const warn = dedupeAttention(d.attention).length;
  const manageSvc = manage ? (d.services.find(x => x.name === manage.name) || manage) : null;
  return html`<div class="shell" aria-busy=${busy}><a class="skip" href="#main" onClick=${skipToContent}>Skip to content</a>
  <${Sidebar} d=${d} route=${route} warn=${warn} theme=${theme} themeName=${themeName} act=${act} busy=${busy}/>
  <main id="main" tabindex="-1">
    ${loadErr && html`<p class="err-banner" role="alert">Could not refresh: ${loadErr}
      Showing the last data received${lastOk ? ` at ${lastOk}` : ""} — it may be stale.
      <button class="btn small" onClick=${load}>Retry</button></p>`}
    ${d.error && html`<p class="err-banner" role="alert">${d.error}</p>`}
    <${FreshnessBanner} d=${d}/>
    ${route === "overview" && html`<${Overview} d=${d} act=${act} busy=${busy}/>`}
    ${route === "services" && html`<${Services} d=${d} act=${act} busy=${busy}/>`}
    ${route === "activity" && html`<${Activity} d=${d}/>`}
    ${route === "settings" && html`<${Settings} d=${d} act=${act} say=${say} reload=${load} busy=${busy}/>`}
  <${Toast} toast=${toast} close=${() => setToast(null)}/>
  ${manageSvc && html`<dialog ref=${dlg} aria-labelledby="manage-title" onClose=${() => setManage(null)}>
    <h2 id="manage-title">Manage ${manageSvc.title}</h2>
    <dl class="kv"><dt>Status</dt><dd>${manageSvc.mode === "external" ? "External" : manageSvc.state}</dd>
    <dt>Address</dt><dd>${manageSvc.url || "—"}</dd>
    <dt>Memory</dt><dd>${!d.engineError && manageSvc.state === "running" && Number.isFinite(manageSvc.memoryBytes) ? fmtBytes(manageSvc.memoryBytes) : "—"}</dd>
    <dt>Wiring</dt><dd>Reconciled automatically on start — download client, mappings, indexers.</dd></dl>
    <div class="actions" style="margin-top:16px">
      <button class="btn" disabled=${busy} onClick=${() => act("restart", manageSvc)}>Restart ${manageSvc.title}</button>
      <button class="btn" disabled=${busy} onClick=${() => act("update", manageSvc)}>Update ${manageSvc.title}</button>
      <button class="btn" disabled=${busy} onClick=${() => act("logs", manageSvc)}>Logs</button>
      <button class="btn danger" disabled=${busy} onClick=${() => act("destroy", manageSvc)}>Destroy…</button>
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
    </div></dialog>`}
  ${confirm && html`<dialog ref=${confirmDlg} aria-labelledby="confirm-title" onClose=${() => setConfirm(null)}>
    <h2 id="confirm-title">${confirm.title}</h2>
    <p class="desc">${confirm.body}</p>
    ${confirm.kind === "restore" && html`<div class="field confirm-field">
      <label for="confirm-file">Backup filename (in the backups folder)</label>
      <input id="confirm-file" type="text" list="backup-suggestions" autocomplete="off"
        placeholder="nyams-backup-….tar.gz" value=${confirmFile}
        onInput=${e => setConfirmFile(e.target.value)}/>
      <datalist id="backup-suggestions">${backupSuggestions().map(f => html`<option key=${f} value=${f}></option>`)}</datalist>
      ${backupSuggestions().length
        ? html`<p class="desc">Suggestions come from backup jobs in Activity; the most recent is filled in.</p>`
        : html`<p class="desc">No backup job in Activity yet — type the filename from the backups folder.</p>`}
    </div>`}
    <div class="field confirm-field">
      <label for="confirm-text">Type <strong>${confirm.expected}</strong> to confirm</label>
      <input id="confirm-text" type="text" autocomplete="off" value=${confirmText}
        onInput=${e => setConfirmText(e.target.value)}
        onKeyDown=${e => { if (e.key === "Enter") submitConfirm(); }}/>
    </div>
    ${confirmErr && html`<p class="err-banner" role="alert">${confirmErr}</p>`}
    <div class="actions" style="margin-top:16px">
      <button class="btn" onClick=${() => confirmDlg.current.close()}>Cancel</button>
      <span style="flex:1"></span>
      <button class="btn danger" disabled=${busy || confirmText.trim() !== confirm.expected
          || (confirm.kind === "restore" && !confirmFile.trim())}
        onClick=${submitConfirm}>${busy ? "Sending…" : confirm.confirmLabel}</button>
    </div></dialog>`}</main></div>`;
}
render(html`<${App}/>`, document.getElementById("app"));

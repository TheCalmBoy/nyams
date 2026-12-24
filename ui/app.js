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
   Enabled-set catalog: GET /api/config carries the ONE canonical
   spelling — MEDIA_SERVERS_ENABLED (media set) +
   PRIMARY_MEDIA_SERVER (+ _primary_media_server effective
   primary); non-media services use their *_ENABLED booleans and
   the legacy ENABLED_SERVICES full set is never sent. Media
   servers toggle independently (no XOR), kind:"primary" chooses
   the one Seerr/Bazarr follow, kind:"lan" flips one service's
   LAN_SERVICES membership. /api/state service rows carry
   primary/lan booleans for badges (lan null = no LAN bind).
   Toasts report only
   what the server actually answered: 202 = queued, result in Activity;
   errors show the server's own error message. There is no demo data:
   if /api/state fails, the UI says so and offers retry.

   0.3.5 P0 surfaces (all defensive — a field the backend does not
   send yet renders an honest empty state, never invented data):
   - operations: state.operations[] {id,label,status,detail,when,
     position,service,attempt,cancellable,retryable,cancelAction,
     retryAction}. Cancel shows only for queued/pending, Retry only
     for failed/cancelled; an explicit *Action object is POSTed
     verbatim, else {kind:"cancel-operation"|"retry-operation",
     operationId}. Without operations[], jobs[] history is listed
     with no queue-control buttons (not reported = not offered).
   - settings: grouped nav + search, cards per topic, staged
     changes in a pending bar (Discard / Save only / Review &
     apply); the review shows the exact local config diff
     (baseline vs form, secrets masked) plus backend steps from
     state.plan|applyPlan|planPreview or GET /api/plan
     {steps|changes|actions:[{action,service,detail,
     destructive}]} when present.
   - connections: state.connections[] (or wiring, or per-service
     connections/dependencies) {dependent,provider,kind,status,
     detail}; grouped per dependent. Absent = honest empty state.
   - catalog grade/migration badges: grade / migrationStatus (or
     migration{status,label}) on services, arrStacks, catalog[]
     entries merged by name. Absent = no badge, never a guessed grade.
   - backups: state.backups[] {file,when,sizeBytes,includes,
     verified,dryRun,dryRunAction} and/or state.backupMatrix rows
     {service,config,data,media,note} render as plain rows;
     restore dry-run POSTs the explicit dryRunAction or
     {kind:"restore-dry-run",file}. Unreported facts say so.
   - update hold/undo: per-service updateHeld/held/pinned and
     updateUndo{available,from,to,when} (or state.updates[]).
     Hold POSTs {kind:"update-hold",service,enabled}; undo goes
     through the typed-confirm dialog, then
     {kind:"update-undo",service,confirm:"undo"} (or the explicit
     *Action object verbatim). */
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
.queue strong,.feed strong,.act-op,.hero h2,.hero p,.desc,.empty,.sub,
h1,h2,details summary{overflow-wrap:break-word}
.queue p,.feed p,.act-detail p,.act-detail pre,.err-banner,.toast span,.path,
.kv dd,.doc-fix,dialog h2,.side-host{overflow-wrap:anywhere}
.btn{max-width:100%;white-space:normal;overflow-wrap:break-word}
.queue .btn{text-align:left}
.chip{max-width:100%;min-width:0;overflow-wrap:break-word}
.toast{max-width:min(92vw,560px)}
.toast span{min-width:0;flex:1 1 auto}
.toast-x{flex:none}
.err-banner{min-width:0}
.err-banner .btn{flex:none}
.feed li{grid-template-columns:10px minmax(0,1fr) minmax(0,auto)}
.feed .when{white-space:normal;text-align:right;overflow-wrap:anywhere}
.act-when{white-space:normal;overflow-wrap:anywhere}
.act-row .sev,.pill{white-space:normal;overflow-wrap:normal;word-break:normal;text-align:center}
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
.op-row,.conn-row,.plan-step,.backup-row,.upd-row{min-width:0}
.op-main,.conn-main,.plan-main,.upd-main{min-width:0;overflow-wrap:break-word}
.op-label{overflow-wrap:break-word}
.op-detail,.conn-detail,.plan-detail,.backup-file,.upd-detail{overflow-wrap:anywhere}
.op-actions,.conn-actions,.backup-actions,.upd-actions{display:flex;flex-wrap:wrap;gap:8px;min-width:0;max-width:100%}
.badge.grade,.badge.migration{white-space:normal;overflow-wrap:normal;word-break:normal;max-width:100%}
.s-row,.s-grow,.pending-what{min-width:0}
.s-t,.s-d,.pending-what span{overflow-wrap:break-word}
.s-input{max-width:100%;min-width:0}
.diff-old,.diff-new{overflow-wrap:anywhere;min-width:0}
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
  /* Catalog metadata (grade/migration/…) may ride in state.catalog[]
     keyed by name instead of on the service row; merge it under the
     row (row fields win) so badges render either way. */
  const catalogByName = new Map(
    (Array.isArray(s.catalog) ? s.catalog : [])
      .filter(c => c && typeof c === "object" && (c.name || c.id))
      .map(c => [String(c.name || c.id).toLowerCase(), c]));
  const updatesByName = new Map(
    (Array.isArray(s.updates) ? s.updates : [])
      .filter(u => u && typeof u === "object" && (u.service || u.name || u.id))
      .map(u => [String(u.service || u.name || u.id).toLowerCase(), u]));
  const services = (Array.isArray(s.services) ? s.services : []).map(svc => {
    if (!svc || typeof svc !== "object") return svc;
    const key = String(svc.name || "").toLowerCase();
    return { ...(catalogByName.get(key) || {}), ...(updatesByName.get(key) || {}), ...svc };
  });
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
    arrStacks: Array.isArray(s.arrStacks) ? s.arrStacks : [],
    primaryArrStack: s.primaryArrStack || "arr",
    doctor: Array.isArray(s.doctor) ? s.doctor : [],
    summary: s.summary || {
      total: services.length,
      running: services.filter(x => x.state === "running").length,
      stopped: services.filter(x => x.state === "stopped").length,
      external: services.filter(x => x.mode === "external").length,
      enabled: services.filter(x => x.enabled).length,
      runningEnabled: services.filter(x => x.enabled && x.state === "running").length,
      disabled: services.filter(x => !x.enabled).length,
    },
    resources: s.resources || {},
    machine: s.machine || null,
    engineError: s.engineError || null,
  };
}

const fmtBytes = n => (n == null || !Number.isFinite(n) || n < 0) ? "—" : new Intl.NumberFormat(undefined, { style: "unit", unit: n >= 1e9 ? "gigabyte" : "megabyte", maximumFractionDigits: 1 }).format(n / (n >= 1e9 ? 1e9 : 1e6));

/* Human dates, never raw epochs. Backend timestamps arrive as epoch
   seconds/ms (number or numeric string), ISO strings, or already-
   human text ("2026-12-24 10:02 UTC", "queued"). Epoch/ISO values
   render via Intl in the viewer's locale/timezone; anything that is
   not a recognisable timestamp is shown verbatim, never guessed. */
function fmtWhen(v) {
  if (v === undefined || v === null || v === "") return "";
  let ms = null;
  if (typeof v === "number" || /^\d+(\.\d+)?$/.test(String(v).trim())) {
    const n = Number(v);
    /* Plausible epoch range only (2001..2286 in s, or ms): a small
       number is a count/version, not a date — leave it alone. */
    if (n >= 1e9 && n < 1e11) ms = n * 1000;
    else if (n >= 1e12 && n < 1e14) ms = n;
    else return String(v);
  } else {
    const t = Date.parse(String(v));
    if (!Number.isFinite(t)) return String(v);
    ms = t;
  }
  return new Intl.DateTimeFormat(undefined,
    { dateStyle: "medium", timeStyle: "short" }).format(new Date(ms));
}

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
const THEMES = [["blue", "Blue"], ["warm", "Warm"], ["light", "Light"]];
const normalizeTheme = t => t === "dark" ? "blue" : THEMES.some(([k]) => k === t) ? t : "blue";
const routes = [["overview", "Overview"], ["services", "Services"], ["connections", "Connections"], ["activity", "Activity"], ["settings", "Settings"]];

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

/* One status vocabulary everywhere (spec 3.7): desired state (the
   switch) is never conflated with observed state (this word).
   Unknown/stale is said out loud, never rendered as OK or blank. */
function statusView(s, engineDown) {
  if (!s.enabled) return { label: "Off (data kept)", cls: "off" };
  if (s.mode === "external") return { label: "External", cls: "external" };
  const st = normStatus(s.state);
  if (engineDown || st === "unknown" || !st)
    return { label: "Unknown — may be stale", cls: "unknown" };
  if (st === "running") return { label: "Running", cls: "running" };
  if (st === "degraded" || st === "warn" || st === "warning")
    return { label: "Degraded", cls: "warn" };
  if (st === "starting" || st === "restarting" || st === "created")
    return { label: "Starting", cls: "busy" };
  if (st === "stopped" || st === "exited" || st === "dead")
    return { label: "On, stopped", cls: "stopped" };
  if (st === "failed" || st === "error" || st === "unreachable")
    return { label: "Failed", cls: "error" };
  return { label: s.state, cls: st };
}
function Pill({ s, engineDown }) {
  const v = statusView(s, engineDown);
  return html`<span class="status-word ${v.cls}"><span class="dot ${v.cls}" aria-hidden="true"></span>${v.label}</span>`;
}
/* Display names + plain-language copy: ids and env-var syntax never
   reach the user as instructions (spec 3.1.6, 4.3). Backend detail
   strings that mention CONNECTIONS=... are rewritten to the choice
   the user actually has; the technical original stays out of the row. */
const DISPLAY_NAMES = { qbittorrent: "qBittorrent", holyarrs: "HolyArrs",
  flaresolverr: "FlareSolverr", sabnzbd: "SABnzbd", unpackerr: "Unpackerr",
  recyclarr: "Recyclarr", watchtower: "Watchtower", arr: "Original Arr" };
function displayName(name, services) {
  const raw = str(name);
  const svc = (services || []).find(x =>
    str(x.name).toLowerCase() === raw.toLowerCase() ||
    str(x.title).toLowerCase() === raw.toLowerCase());
  if (svc && svc.title) return svc.title;
  return DISPLAY_NAMES[raw.toLowerCase()] ||
    raw.replace(/[-_]+/g, " ").replace(/\b\w/g, c => c.toUpperCase());
}
const KIND_LABELS = { "download-client": "Download client",
  "media-server": "Media server", "arr-stack": "Arr stack",
  "indexer": "Indexer", "subtitle-source": "Subtitles",
  "metadata": "Metadata", "requests": "Requests", "connection": "Connection" };
function kindLabel(k) { return KIND_LABELS[normStatus(k)] ||
  str(k).replace(/[-_]+/g, " ").replace(/\b\w/g, c => c.toUpperCase()); }
function plainDetail(text) {
  return str(text)
    .replace(/\s*[—-]\s*pin it with CONNECTIONS=[^\s]+ to make the choice explicit/gi,
      " — it follows the fallback until the primary can be wired in")
    .replace(/pin one with CONNECTIONS=[^\s]+ or change the primary/gi,
      "choose a supported provider or change the primary in Services")
    .replace(/CONNECTIONS pins ([\w.-]+)=([\w-]+) but (\S+) is not enabled; the pin is kept for re-enable and the default is used meanwhile/gi,
      "Your saved choice for $1 is not enabled; it is kept for when you re-enable it, and the default is used meanwhile")
    .replace(/CONNECTIONS=[^\s]+/g, "your saved provider choice")
    .replace(/\bCONNECTIONS\b/g, "saved provider choices")
    .replace(/\bLAN_SERVICES\b/g, "LAN access setting")
    .replace(/\bNYAMS_IMAGE_OVERRIDES\b/g, "image override setting")
    .replace(/Original Arr/gi, "\u0001")
    .replace(/arr-stack/gi, "Arr stack")
    .replace(/\b(holyarrs|unarr|scryer|bazarr|prowlarr|unpackerr|recyclarr|sonarr|radarr|lidarr|seerr|jellyfin|ferrofin|qbittorrent|sabnzbd|flaresolverr)\b/gi,
      m => displayName(m))
    .replace(/\barr\b/gi, "Original Arr")
    .replace(/\u0001/g, "Original Arr")
    .replace(/^primary /, "Primary ");
}

const normText = t => String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
function dedupeAttention(list) {
  return [...new Map(list.map(a =>
    [`${a.title}|${a.detail}|${a.action || ""}|${a.detailFull || ""}`, a])).values()];
}
const jobSev = st => st === "succeeded" ? "ok" : (st === "failed" || st === "error") ? "bad"
  : (st === "running" || st === "queued" || st === "pending") ? "warn" : "skip";
/* Letter tiles are one neutral tile for every service (spec 3.2):
   identity comes from the name, not a 13-hue rainbow. */
const ICONS = { overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', services: 'M4 6h16M4 12h16M4 18h16', connections: 'M7 7h4v4H7zM13 13h4v4h-4zM11 9h4a2 2 0 0 1 2 2v2M7 15H5a2 2 0 0 1-2-2v-2', activity: 'M3 12h4l3-8 4 16 3-8h4', settings: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2' };
/* ---- media catalog: enabled set + primary + per-service LAN ----
   Media servers are a category, not a radio group: any subset may
   be enabled and run concurrently; exactly one enabled server is
   primary (Seerr/Bazarr follow it, badge below). RAM estimates are
   idle-ish, for the warning only — transcoding spikes well above
   them. Mirrored in dashboard_api.rs (media_ram_estimate_mb /
   media_ram_warning); keep thresholds in sync. */
const MEDIA_CATALOG = [
  { name: "jellyfin", title: "Jellyfin", port: 8096, ramMb: 700, description: "Watch movies and shows" },
  { name: "ferrofin", title: "Ferrofin", port: 8096, ramMb: 250, description: "Watch movies and shows (Rust Jellyfin)" },
  { name: "emby", title: "Emby", port: 8096, ramMb: 700, description: "Watch movies and shows" },
  { name: "plex", title: "Plex", port: 32400, ramMb: 900, description: "Watch movies and shows" },
  { name: "silo", title: "Silo", port: 8090, ramMb: 400, description: "Watch movies and shows" },
];
const MEDIA_NAMES = MEDIA_CATALOG.map(m => m.name);
const LAN_DEFAULT_SERVICES = [...MEDIA_NAMES, "seerr"];
function parseCsvSet(raw) {
  return new Set(String(raw ?? "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean));
}
/* Effective LAN set: empty LAN_SERVICES = defaults (enabled media
   + Seerr when enabled, as the backend resolves it — callers pass
   those defaults; the full catalog list is only the fallback for
   a bare call), "none" = loopback-only, else the explicit list. */
function lanSetFromRaw(raw, defaults) {
  const text = String(raw ?? "").trim().toLowerCase();
  if (!text) return new Set(defaults || LAN_DEFAULT_SERVICES);
  if (text === "none") return new Set();
  return parseCsvSet(text);
}
/* Enabled media names from a /api/config body, canonical spelling
   first: MEDIA_SERVERS_ENABLED (the media set) -> legacy
   ENABLED_SERVICES full set (old server, read-only fallback,
   never sent back) -> legacy MEDIA_SERVICE single selection. */
function enabledMediaFromCfg(cfg) {
  if (!cfg) return new Set();
  if (cfg.MEDIA_SERVERS_ENABLED != null && String(cfg.MEDIA_SERVERS_ENABLED).trim() !== "") {
    const raw = String(cfg.MEDIA_SERVERS_ENABLED).trim().toLowerCase();
    return raw === "none" ? new Set()
      : new Set([...parseCsvSet(raw)].filter(n => MEDIA_NAMES.includes(n)));
  }
  if (cfg.ENABLED_SERVICES != null)
    return new Set([...parseCsvSet(cfg.ENABLED_SERVICES)].filter(n => MEDIA_NAMES.includes(n)));
  return cfg.MEDIA_SERVER_ENABLED === false || !cfg.MEDIA_SERVICE
    ? new Set() : new Set([String(cfg.MEDIA_SERVICE).toLowerCase()]);
}
/* MEDIA_VAAPI knob: auto (default, /dev/dri only when the host
   has one) / on (force) / off (CPU). Boolean spellings from a
   hand-edited .env normalize like the config cast; anything
   else (missing key on an old server, junk) shows auto, the
   default the backend would resolve. */
function vaapiFromCfg(cfg) {
  const v = String(cfg?.MEDIA_VAAPI ?? "auto").trim().toLowerCase();
  if (["auto", "on", "off"].includes(v)) return v;
  if (["true", "yes", "1"].includes(v)) return "on";
  if (["false", "no", "0"].includes(v)) return "off";
  return "auto";
}
function primaryFromCfg(cfg, enabledMedia) {
  const enabled = enabledMedia || enabledMediaFromCfg(cfg);
  const declared = String(cfg?._primary_media_server || cfg?.PRIMARY_MEDIA_SERVER || "")
    .trim().toLowerCase();
  if (declared && enabled.has(declared)) return declared;
  return MEDIA_NAMES.find(n => enabled.has(n)) || null;
}
function mediaCatalogRows(cfg) {
  const enabled = enabledMediaFromCfg(cfg);
  const primary = primaryFromCfg(cfg, enabled);
  const lanDefaults = [...enabled, ...(cfg?.SEERR_ENABLED ? ["seerr"] : [])];
  const lan = lanSetFromRaw(cfg?.LAN_SERVICES, lanDefaults);
  return MEDIA_CATALOG.map(m => ({
    ...m, enabled: enabled.has(m.name), primary: primary === m.name,
    lan: lan.has(m.name),
  }));
}
/* Same rule as the backend: warn at 3+ media servers, or when
   idle estimates pass a quarter of host RAM. One/two servers on a
   roomy host stay quiet. */
function mediaRamWarning(rows, hostBytes) {
  const on = (rows || []).filter(r => r.enabled);
  if (on.length < 2) return null;
  const estMb = on.reduce((sum, r) => sum + r.ramMb, 0);
  const overShare = hostBytes > 0 && estMb * 1024 * 1024 * 4 > hostBytes;
  if (on.length < 3 && !overShare) return null;
  const hostNote = hostBytes > 0
    ? ` of ${fmtBytes(hostBytes)} host RAM (${Math.round(estMb * 1024 * 1024 / hostBytes * 100)}%)`
    : "";
  return `RAM warning: ${on.length} media servers enabled (${on.map(r => r.title).join(", ")}) ` +
    `idle at roughly ${estMb} MB combined${hostNote}, and transcoding spikes well above ` +
    `idle — on a small host, disable the ones you do not use.`;
}
function mediaPortWarning(rows) {
  const shared = (rows || []).filter(r => r.enabled && r.port === 8096);
  if (shared.length < 2) return null;
  return `${shared.map(r => r.title).join(" + ")} share container port 8096; Nyams assigns ` +
    `distinct host ports (the primary keeps 8096) — open each server from its own card, ` +
    `not 8096 for all of them.`;
}
/* Toggle one name in a comma-set string, preserving the rest
   and canonical media-first order for the names we know. */
function setWithToggle(raw, service, on) {
  const set = parseCsvSet(raw);
  if (on) set.add(service); else set.delete(service);
  const known = [...MEDIA_NAMES, "sonarr", "radarr", "lidarr", "bazarr", "prowlarr",
    "qbittorrent", "sabnzbd", "flaresolverr", "seerr", "unpackerr", "recyclarr"];
  return [...known.filter(n => set.has(n)),
          ...[...set].filter(n => !known.includes(n)).sort()].join(",");
}
const ROLE_LABEL = { primary: "Primary", trial: "Trial", fallback: "Fallback", secondary: "Secondary", off: "Off" };
function RoleBadge({ role }) {
  if (!role || role === "secondary") return null;
  return html`<span class="role-text" title=${{
    primary: "Primary — new wiring targets this one",
    trial: "Trial side-by-side — not taking over automation",
    fallback: "Fallback — data kept, switch back any time",
    off: "Off — config/data kept on disk",
  }[role] || role}>${ROLE_LABEL[role] || role}</span>`;
}
/* ---- 0.3.5 P0 surfaces: defensive normalizers + components ----
   Every helper below treats a missing/wrong-typed field as "not
   reported" (null/undefined), never as a guessed value. Buttons
   are offered only for states the backend actually reported. */
const asList = v => Array.isArray(v) ? v.filter(x => x && typeof x === "object") : null;
const str = v => v == null ? "" : String(v);
const firstOf = (o, names) => {
  for (const n of names) if (o && o[n] !== undefined && o[n] !== null && o[n] !== "") return o[n];
  return undefined;
};
const boolOf = v => v === true || v === "true" ? true : v === false || v === "false" ? false : undefined;
const normStatus = v => str(v).trim().toLowerCase().replace(/[\s_]+/g, "-");
/* An explicit backend action object is POSTed verbatim; anything
   malformed falls back to the documented default payload. */
const explicitAction = v =>
  v && typeof v === "object" && !Array.isArray(v) && typeof v.kind === "string" && v.kind
    ? v : null;

/* Catalog grade: letter, word, or score — rendered as reported,
   absent = no badge (never an invented grade). */
function gradeView(item) {
  const raw = item && typeof item === "object"
    ? firstOf(item, ["grade", "qualityGrade", "catalogGrade", "rating"]) : item;
  if (raw === undefined || raw === null || raw === "") return null;
  const note = item && typeof item === "object"
    ? str(firstOf(item, ["gradeNote", "gradeDetail", "gradeReason"])) : "";
  let cls = "grade-neutral";
  if (typeof raw === "number" && Number.isFinite(raw)) {
    const pct = raw > 5 ? raw : raw * 20;
    cls = pct >= 90 ? "grade-a" : pct >= 75 ? "grade-b" : pct >= 60 ? "grade-c"
      : pct >= 40 ? "grade-d" : "grade-f";
    return { label: `Grade ${raw}${raw > 5 ? "/100" : "/5"}`, cls,
             title: note || `Catalog grade ${raw}` };
  }
  const word = str(raw).trim();
  const letter = word.match(/^[a-fA-F][+-]?$/)?.[0].toLowerCase();
  const wordCls = { great: "grade-a", excellent: "grade-a", good: "grade-b",
    ok: "grade-c", fair: "grade-c", poor: "grade-d", bad: "grade-f", shit: "grade-f" };
  if (letter) cls = `grade-${letter[0]}`;
  else if (wordCls[word.toLowerCase()]) cls = wordCls[word.toLowerCase()];
  /* Backend may send the full phrase ("Grade 6 · checked …"):
     never render "Grade Grade 6". */
  return { label: /^grade\b/i.test(word) ? word : `Grade ${word}`, cls,
           title: note || `Catalog grade: ${word}` };
}
/* Migration state: what actually happens to config/data when this
   catalog entry is enabled or made primary. Absent = no badge. */
function migrationView(item) {
  if (!item || typeof item !== "object") return null;
  let raw = firstOf(item, ["migrationStatus", "migrationState", "dataMigration"]);
  if (raw === undefined && item.migration !== undefined) {
    raw = typeof item.migration === "object" && item.migration !== null
      ? firstOf(item.migration, ["status", "state", "label"]) : item.migration;
  }
  if (raw === undefined || raw === "") return null;
  if (raw === true) return { label: "Config/data migrated", cls: "migration-ok",
    title: "Config/data was migrated from the previous stack" };
  if (raw === false) return { label: "Not migrated", cls: "migration-warn",
    title: "Config/data was not migrated — this starts fresh" };
  const known = {
    "fresh": ["Fresh library — nothing copied", "migration-warn"],
    "fresh-library": ["Fresh library — nothing copied", "migration-warn"],
    "empty": ["Fresh library — nothing copied", "migration-warn"],
    "copied": ["Config/data migrated", "migration-ok"],
    "config-copied": ["Config/data migrated", "migration-ok"],
    "migrated": ["Config/data migrated", "migration-ok"],
    "complete": ["Config/data migrated", "migration-ok"],
    "not-migrated": ["Not migrated", "migration-warn"],
    "none": ["Not migrated", "migration-warn"],
    "partial": ["Partially migrated", "migration-warn"],
    "in-progress": ["Migration in progress", "migration-warn"],
    "manual": ["Manual migration", "migration-warn"],
    "unsupported": ["Migration unsupported", "migration-bad"],
  };
  const hit = known[normStatus(raw)];
  if (hit) return { label: hit[0], cls: hit[1], title: `Migration: ${str(raw)}` };
  return { label: `Migration: ${str(raw)}`, cls: "migration-neutral",
           title: `Migration: ${str(raw)}` };
}
function CatalogBadges({ item }) {
  const grade = gradeView(item);
  const migration = migrationView(item);
  if (!grade && !migration) return null;
  return html`<span class="catalog-badges">
    ${grade && html`<span class="badge grade ${grade.cls}" title=${grade.title}>${grade.label}</span>`}
    ${migration && html`<span class="badge migration ${migration.cls}" title=${migration.title}>${migration.label}</span>`}
  </span>`;
}
/* Merge grade/migration metadata from service/catalog rows into
   locally-built catalog rows (media catalog), by name. */
function mergeCatalogMeta(rows, meta) {
  const byName = new Map((meta || [])
    .filter(m => m && typeof m === "object" && (m.name || m.id))
    .map(m => [String(m.name || m.id).toLowerCase(), m]));
  return rows.map(r => byName.has(r.name) ? { ...byName.get(r.name), ...r,
    grade: r.grade ?? byName.get(r.name).grade,
    migrationStatus: r.migrationStatus ?? byName.get(r.name).migrationStatus,
    migration: r.migration ?? byName.get(r.name).migration } : r);
}

/* Operations queue. reported=false means the backend sent no
   operations field: history (jobs) may still list, but cancel /
   retry buttons are not offered for controls nobody reported. */
function operationActions(op) {
  const status = normStatus(op && op.status);
  const cancellable = boolOf(firstOf(op || {}, ["cancellable", "cancelable", "canCancel"]));
  const retryable = boolOf(firstOf(op || {}, ["retryable", "canRetry"]));
  return {
    canCancel: ["queued", "pending", "waiting"].includes(status) && cancellable !== false,
    canRetry: ["failed", "error", "cancelled", "canceled"].includes(status) && retryable !== false,
  };
}
function normalizeOperations(d) {
  let raw = d ? firstOf(d, ["operations", "operationQueue", "queue"]) : undefined;
  if (raw && typeof raw === "object" && !Array.isArray(raw))
    raw = firstOf(raw, ["items", "list", "queue", "operations"]);
  const reported = Array.isArray(raw);
  const source = reported ? raw : (Array.isArray(d?.jobs) ? d.jobs : []);
  const items = asList(source).map((op, i) => ({
    raw: op,
    id: str(firstOf(op, ["id", "operationId"]) ?? i),
    label: str(firstOf(op, ["label", "title", "kind"])) || "Operation",
    status: str(firstOf(op, ["status", "state"])) || "unknown",
    detail: str(op.detail),
    when: str(firstOf(op, ["when", "queuedAt", "startedAt", "finishedAt", "createdAt"])),
    position: Number.isFinite(Number(op.position)) && op.position != null ? Number(op.position) : null,
    service: str(op.service),
    attempt: Number.isFinite(Number(op.attempt)) && op.attempt != null ? Number(op.attempt) : null,
  }));
  return { reported, items };
}
function opActionPayload(op, verb) {
  const raw = (op && op.raw) || op || {};
  const explicit = explicitAction(verb === "cancel"
    ? (raw.cancelAction || raw.actions?.cancel)
    : (raw.retryAction || raw.actions?.retry));
  if (explicit) return explicit;
  return { kind: `${verb}-operation`,
           operationId: firstOf(raw, ["id", "operationId"]) ?? (op && op.id) };
}
function OperationsPanel({ d, act, busy }) {
  const { reported, items } = normalizeOperations(d);
  const queued = items.filter(o => normStatus(o.status) === "queued").length;
  const running = items.filter(o => normStatus(o.status) === "running").length;
  const failed = items.filter(o => ["failed", "error"].includes(normStatus(o.status))).length;
  const cancelled = items.filter(o => ["cancelled", "canceled"].includes(normStatus(o.status))).length;
  const completed = items.filter(o => ["completed", "succeeded", "success"].includes(normStatus(o.status))).length;
  return html`<section class="panel ops-panel" aria-label="Operations">
    <h2>Operations ${items.length > 0 && html`<span class="badge" aria-hidden="true">${running} running · ${queued} queued</span>`}</h2>
    ${!reported && items.length === 0 && html`<p class="desc">No operations yet. Actions you run will finish with their real result recorded in Activity.</p>`}
    ${!reported && items.length > 0 && html`<p class="desc" role="status">Cancel and retry are not available from this Nyams version. Past operations and their results:</p>`}
    ${reported && items.length === 0 && html`<p class="desc">Queue is empty — nothing running or waiting.</p>`}
    ${items.length > 0 && html`<p class="desc" role="status">${running} running · ${queued} queued · ${failed} failed · ${cancelled} cancelled · ${completed} completed.</p>`}
    ${items.length > 0 && html`<ul class="op-list">${items.map(op => {
      const { canCancel, canRetry } = reported ? operationActions(op.raw) : {};
      const st = normStatus(op.status);
      const word = { succeeded: "Completed", success: "Completed", completed: "Completed",
        failed: "Failed", error: "Failed", cancelled: "Cancelled", canceled: "Cancelled",
        queued: "Queued", pending: "Queued", waiting: "Queued", running: "Running",
        interrupted: "Interrupted" }[st] || displayName(op.status);
      const icon = word === "Completed" ? "✓" : word === "Failed" ? "×"
        : word === "Running" ? "…" : word === "Queued" ? "◐" : "–";
      const meta = [fmtWhen(op.when), op.service ? displayName(op.service) : "",
        op.position > 0 ? `position ${op.position} in queue` : "",
        op.attempt > 1 ? `attempt ${op.attempt}` : ""].filter(Boolean).join(" · ");
      return html`<li key=${op.id} class="op-row">
        <div class="op-main"><span class="op-icon ${jobSev(st)}" aria-hidden="true">${icon}</span>
          <strong class="op-label">${op.label}</strong>
          <span class="status-word ${jobSev(st)}">${word}</span>
          ${meta && html`<p class="op-meta">${meta}</p>`}
          ${word === "Queued" && op.position > 0 && html`<p class="op-meta">Waiting its turn — it runs automatically.</p>`}
          ${op.detail && (op.detail.length > 280
            ? html`<p class="op-detail">${trunc(op.detail, 280)}</p><details><summary>Full detail</summary><p class="op-detail">${op.detail}</p></details>`
            : html`<p class="op-detail">${op.detail}</p>`)}
        </div>
        ${(canCancel || canRetry) && html`<span class="op-actions">
          ${canCancel && html`<button class="btn small" disabled=${busy}
            aria-label=${`Cancel queued operation: ${op.label}`}
            onClick=${() => act("cancel-operation", op)}>Cancel queued</button>`}
          ${canRetry && html`<button class="btn small" disabled=${busy}
            aria-label=${`Retry operation: ${op.label}`}
            onClick=${() => act("retry-operation", op)}>Retry</button>`}
        </span>`}
      </li>`;
    })}</ul>`}
  </section>`;
}

/* Connections: per dependent, which provider it actually uses.
   Grouped by dependent so "what does Sonarr talk to" reads in one
   place. No wiring field = honest empty, no derived guesses. */
function normalizeConnections(d) {
  const sources = [];
  let reported = false;
  for (const key of ["connections", "wiring"]) {
    if (Array.isArray(d?.[key])) { reported = true; sources.push(...asList(d[key])); }
  }
  if (Array.isArray(d?.dependencyGraph?.edges)) {
    reported = true; sources.push(...asList(d.dependencyGraph.edges));
  }
  for (const svc of asList(d?.services) || []) {
    for (const key of ["connections", "dependencies"]) {
      if (Array.isArray(svc[key])) {
        reported = true;
        sources.push(...asList(svc[key]).map(c =>
          ({ dependent: svc.title || svc.name, ...c })));
      }
    }
  }
  const items = sources.map(c => ({
    dependent: str(firstOf(c, ["dependent", "from", "service", "consumer", "client"])) || "Unknown dependent",
    provider: str(firstOf(c, ["provider", "to", "target", "dependency", "server"])) || "Unknown provider",
    kind: str(firstOf(c, ["kind", "type", "role"])) || "connection",
    status: str(firstOf(c, ["status", "state"]))
      || (c.ok === true ? "connected" : c.ok === false ? "failed" : "unknown"),
    detail: str(firstOf(c, ["detail", "description", "error", "note"])),
    host: str(firstOf(c, ["host", "url", "address", "endpoint"])),
  }));
  return { reported, items };
}
function groupConnections(items) {
  const groups = new Map();
  for (const c of items || []) {
    if (!groups.has(c.dependent)) groups.set(c.dependent, []);
    groups.get(c.dependent).push(c);
  }
  return [...groups.entries()].map(([dependent, rows]) => ({ dependent, rows }));
}
function connectionSev(status) {
  const s = normStatus(status);
  if (["ok", "connected", "healthy", "ready", "up"].includes(s)) return "ok";
  if (["failed", "error", "broken", "missing", "unreachable", "down"].includes(s)) return "bad";
  if (["degraded", "warn", "warning", "stale", "unknown"].includes(s)) return "warn";
  return "skip";
}
function Connections({ d }) {
  const { reported, items } = normalizeConnections(d);
  const groups = groupConnections(items);
  const bad = items.filter(c => connectionSev(c.status) === "bad").length;
  const degraded = items.filter(c => connectionSev(c.status) === "warn").length;
  const ok = items.filter(c => connectionSev(c.status) === "ok").length;
  /* Status truth, kept separate: a "connected" wiring row is
     config resolution (the dependent is pointed at that provider),
     not a live reachability probe. When the engine is down nothing
     can be live, so the page must say so instead of implying
     17 working connections to stopped containers. */
  const engineDown = !!d?.engineError;
  const providerState = name => {
    const svc = (d?.services || []).find(x =>
      String(x.title || "").toLowerCase() === String(name).toLowerCase() ||
      String(x.name || "").toLowerCase() === String(name).toLowerCase());
    if (!svc) return "";
    return !svc.enabled ? "off"
      : svc.mode === "external" ? "external"
      : engineDown ? "unknown (Podman not responding)"
      : statusView(svc, engineDown).label.toLowerCase();
  };
  const statusLabel = c => connectionSev(c.status) === "ok"
    ? (engineDown ? "Wired (config only)" : "Wired")
    : connectionSev(c.status) === "warn" ? "Degraded"
    : connectionSev(c.status) === "bad" ? "Failed" : displayName(c.status);
  const row = (c, i) => html`<li key=${`${c.dependent}|${c.provider}|${c.kind}|${i}`}
      class="conn-row ${connectionSev(c.status) === "bad" ? "is-bad" : connectionSev(c.status) === "warn" ? "is-warn" : ""}">
    <div class="conn-main">
      <strong>${displayName(c.dependent, d?.services)}</strong>${" uses "}
      <strong>${displayName(c.provider, d?.services)}</strong>${` for ${kindLabel(c.kind).toLowerCase()}`}
      <span class="status-word ${connectionSev(c.status)}"><span class="dot ${connectionSev(c.status) === "ok" ? "running" : connectionSev(c.status) === "bad" ? "error" : "warn"}" aria-hidden="true"></span>${statusLabel(c)}</span>
      ${providerState(c.provider) && html`<p class="conn-detail">Provider right now: ${providerState(c.provider)}</p>`}
      ${c.detail && html`<p class="conn-detail">${plainDetail(c.detail)}</p>`}
      ${c.host && html`<p class="conn-detail conn-host">${c.host}</p>`}
    </div></li>`;
  const attention = items.filter(c => connectionSev(c.status) !== "ok");
  return html`<h1 tabindex="-1">Connections</h1>
  <p class="sub">Which provider each app uses. Changes are applied by Nyams — no manual Sonarr/Radarr edits.
    To change a primary, use Services; wiring follows it automatically.</p>
  ${!reported && html`<p class="empty">Nyams does not report connection wiring yet. Wiring is still reconciled automatically on start; Doctor in Settings reports wiring problems.</p>`}
  ${reported && items.length === 0 && html`<p class="empty">No connections reported. No app currently depends on another app's provider, or wiring has not run yet — start the stack to reconcile it.</p>`}
  ${items.length > 0 && html`<div>
    <p class="desc" role="status">${ok} wired in configuration · ${degraded} degraded · ${bad} failed, across ${groups.length} dependent app${groups.length === 1 ? "" : "s"}. “Wired” means the app is configured to use that provider.</p>
    ${engineDown
      ? html`<p class="ram-warn" role="alert">Podman is not responding, so nothing is proven working right now — live reachability is unknown. Start Podman and the stack, then check again.</p>`
      : html`<p class="desc" role="status">A wired connection to a stopped provider will not work until that provider is running.</p>`}
    ${attention.length > 0 && html`<section class="panel conn-group" aria-label="Connections needing attention">
      <h2>Needs attention <span class="badge warn" aria-hidden="true">${attention.length}</span></h2>
      <ul class="conn-list">${attention.map(row)}</ul></section>`}
    ${groups.map(g => html`<section key=${g.dependent} class="panel conn-group" aria-label=${`Connections for ${displayName(g.dependent, d?.services)}`}>
      <h2>${displayName(g.dependent, d?.services)} <span class="badge" aria-hidden="true">${g.rows.length}</span></h2>
      <ul class="conn-list">${g.rows.map(row)}</ul>
    </section>`)}
  </div>`}`;
}

/* Plan/diff preview before Apply. The local config diff is always
   exact (baseline vs form, secrets masked); backend container /
   wiring steps render only when the backend reports a plan. */
const SECRET_KEY = /PASSWORD|TOKEN|SECRET|PROXIES/;
function diffValue(key, v) {
  if (SECRET_KEY.test(key)) return v ? "(value hidden)" : "(unchanged — hidden)";
  if (v === true) return "On";
  if (v === false) return "Off";
  if (v === "" || v == null) return "(empty)";
  return String(v);
}
function configDiff(baselineJson, form) {
  if (!form || !baselineJson) return [];
  let base;
  try { base = JSON.parse(baselineJson); } catch (_) { return []; }
  const keys = [...new Set([...Object.keys(base || {}), ...Object.keys(form)])];
  return keys
    .filter(k => JSON.stringify(base?.[k] ?? "") !== JSON.stringify(form[k] ?? ""))
    .map(k => ({ key: k, secret: SECRET_KEY.test(k),
                 from: diffValue(k, base?.[k]), to: diffValue(k, form[k]) }));
}
function planSteps(plan) {
  const raw = Array.isArray(plan) ? plan
    : asList(firstOf(plan || {}, ["steps", "changes", "actions", "items"])) || [];
  return (raw || []).filter(s => s && typeof s === "object").map(s => {
    const action = str(firstOf(s, ["action", "kind", "op"])) || "change";
    return { action,
      target: str(firstOf(s, ["service", "target", "name"])),
      detail: str(firstOf(s, ["detail", "description", "summary"])),
      destructive: s.destructive === true || /remove|delete|destroy|recreate/i.test(action) };
  });
}
function planFromState(d, cfg) {
  return firstOf(d || {}, ["plan", "applyPlan", "planPreview"])
    ?? firstOf(cfg || {}, ["_plan", "plan"]);
}
/* Settings cards: one card per topic, one-line description, rows of
   label + what it does + control, and a footer stating what happens
   when the change is applied. */
function SettingCard({ title, desc, foot, danger, children }) {
  return html`<section class="s-card ${danger ? "danger" : ""}" aria-label=${title}>
    <header><h2>${title}</h2>${desc && html`<p>${desc}</p>`}</header>
    <div class="s-rows">${children}</div>
    ${foot && html`<footer>${foot}</footer>`}
  </section>`;
}
function SettingRow({ title, desc, id, children }) {
  return html`<div class="s-row"><div class="s-grow">
      ${id ? html`<label class="s-t" for=${id}>${title}</label>`
           : html`<div class="s-t">${title}</div>`}
      ${desc && html`<div class="s-d">${desc}</div>`}
    </div>${children}</div>`;
}
function Seg({ label, value, options, onChange, disabled }) {
  return html`<div class="seg" role="group" aria-label=${label}>
    ${options.map(([v, text]) => html`<button key=${v} type="button"
      aria-pressed=${value === v} disabled=${disabled}
      aria-label=${`${text} — ${label}`}
      onClick=${() => onChange(v)}>${text}</button>`)}
  </div>`;
}
function Switch({ label, checked, onChange, disabled }) {
  return html`<button type="button" class="switch" role="switch"
    aria-checked=${!!checked} aria-label=${label} disabled=${disabled}
    onClick=${() => onChange(!checked)}></button>`;
}

/* Plain-language diff for the pending bar: what will change, in the
   words the setting uses — never raw config keys or secret values. */
const CONFIG_LABELS = {
  MEDIA_DIRECTORY: "Media folder", MEDIA_VAAPI: "Hardware transcoding",
  TZ: "Timezone", PUID: "PUID", PGID: "PGID",
  NYAMS_DASHBOARD_HOST: "Dashboard host", NYAMS_DASHBOARD_PORT: "Dashboard port",
  USE_VPN: "Downloads through VPN", LAN_SERVICES: "LAN access",
  PROXIES: "Proxies", SERVICE_PROXIES: "Proxy assignments",
  HOLYARRS_METADATA_MODE: "HolyArrs metadata",
  HOLYARRS_TMDB_TOKEN: "HolyArrs TMDB token",
  SCRYER_SMG_ACK: "Scryer hosted metadata",
  NYAMS_ADMIN_PASSWORD: "Admin password",
  QBITTORRENT_PASSWORD: "qBittorrent password",
  MEDIA_SERVERS_ENABLED: "Media servers on/off",
  PRIMARY_MEDIA_SERVER: "Primary media server",
  HOLYARRS_ENABLED: "HolyArrs on/off", UNARR_ENABLED: "Unarr on/off",
  SCRYER_ENABLED: "Scryer on/off", PRIMARY_ARR_STACK: "Primary Arr stack",
};
const PANE_FOR_KEY = {
  MEDIA_DIRECTORY: "general", MEDIA_VAAPI: "general", TZ: "general",
  PUID: "general", PGID: "general", NYAMS_DASHBOARD_HOST: "general",
  NYAMS_DASHBOARD_PORT: "general", NYAMS_ADMIN_PASSWORD: "general",
  QBITTORRENT_PASSWORD: "general", USE_VPN: "general",
  LAN_SERVICES: "media", MEDIA_SERVERS_ENABLED: "media",
  PRIMARY_MEDIA_SERVER: "media",
  HOLYARRS_ENABLED: "arr", UNARR_ENABLED: "arr", SCRYER_ENABLED: "arr",
  PRIMARY_ARR_STACK: "arr", HOLYARRS_METADATA_MODE: "arr",
  HOLYARRS_TMDB_TOKEN: "arr", SCRYER_SMG_ACK: "arr",
  PROXIES: "proxies", SERVICE_PROXIES: "proxies",
};
const parseServiceProxies = raw => Object.fromEntries(String(raw || "").split(",")
  .map(e => e.trim().split("=")).filter(([k, v]) => k && v && v !== "none"));
function plainDiff(baselineJson, form, lanDefaults) {
  if (!form || !baselineJson) return [];
  let base;
  try { base = JSON.parse(baselineJson); } catch (_) { return []; }
  const out = [];
  for (const c of configDiff(baselineJson, form)) {
    const label = CONFIG_LABELS[c.key] || c.key;
    if (c.key === "LAN_SERVICES") {
      const before = lanSetFromRaw(base.LAN_SERVICES, lanDefaults);
      const after = lanSetFromRaw(form.LAN_SERVICES, lanDefaults);
      for (const svc of after) if (!before.has(svc))
        out.push(`${displayName(svc)} → On the LAN`);
      for (const svc of before) if (!after.has(svc))
        out.push(`${displayName(svc)} → Loopback`);
      if (!out.length) out.push("LAN access (same services as now)");
    } else if (c.key === "SERVICE_PROXIES") {
      const before = parseServiceProxies(base.SERVICE_PROXIES);
      const after = parseServiceProxies(form.SERVICE_PROXIES);
      for (const svc of new Set([...Object.keys(before), ...Object.keys(after)]))
        if (before[svc] !== after[svc])
          out.push(`${displayName(svc)} proxy → ${after[svc] || "Direct"}`);
    } else if (c.secret) {
      out.push(`${label} changed`);
    } else if (c.key === "USE_VPN") {
      out.push(`Downloads through VPN ${form.USE_VPN ? "on" : "off"}`);
    } else if (c.key === "SCRYER_SMG_ACK") {
      out.push(`Scryer hosted metadata ${form.SCRYER_SMG_ACK ? "accepted" : "not accepted"}`);
    } else if (c.key === "HOLYARRS_METADATA_MODE") {
      out.push(`HolyArrs metadata → ${form.HOLYARRS_METADATA_MODE === "full" ? "Hosted" : "Own TMDB key"}`);
    } else if (c.key === "MEDIA_VAAPI") {
      out.push(`Hardware transcoding → ${{ auto: "Auto", on: "On", off: "Off" }[form.MEDIA_VAAPI] || form.MEDIA_VAAPI}`);
    } else {
      out.push(`${label} → ${c.to}`);
    }
  }
  if (!out.length) out.push("Configuration changed");
  return out;
}
function PlanPreview({ diff, plan, planState, onPreview, onApply, onBack,
                       onDiscard, busy, saving }) {
  const steps = planSteps(plan);
  const planKnown = plan !== undefined && plan !== null;
  return html`<section class="s-card review-card" aria-label="Review changes">
    <header><h2>Review changes</h2>
      <p>Applying saves these changes, then recreates containers and reconciles wiring so they take effect.</p></header>
    <div class="s-rows">
    ${diff.length === 0 && html`<p class="desc" role="status">No unsaved changes.</p>`}
    ${diff.length > 0 && html`<ul class="diff-list">${diff.map(c => html`<li key=${c.key} class="diff-row">
        <span><strong>${CONFIG_LABELS[c.key] || c.key}</strong> <code>${c.key}</code></span>
        <span class="diff-old">${c.from}</span><span aria-hidden="true">→</span>
        <span class="diff-new">${c.to}</span>
      </li>`)}</ul>`}
    ${steps.length > 0 && html`<div><p class="desc">Containers and wiring will change like this:</p>
      <ul class="plan-list">${steps.map((s, i) => html`<li key=${i} class="plan-step">
        <div class="plan-main"><span class="badge ${s.destructive ? "warn" : ""}">${s.action}</span>
        ${s.target && html`<strong> ${s.target}</strong>`}
        ${s.destructive && html`<span class="badge warn">Recreates/removes</span>`}
        ${s.detail && html`<p class="plan-detail">${s.detail}</p>`}</div>
      </li>`)}</ul></div>`}
    ${planKnown && steps.length === 0 && html`<p class="desc" role="status">No container or wiring changes are needed for this apply.</p>`}
    ${!planKnown && planState?.status !== "unavailable" && html`<div class="actions">
      <button class="btn small" disabled=${busy || planState?.status === "loading"}
        onClick=${onPreview}>${planState?.status === "loading" ? "Loading plan…" : "Preview container & wiring plan"}</button>
      <span class="desc">The changes listed here are exact. The plan adds which containers get recreated.</span>
    </div>`}
    ${planState?.status === "unavailable" && html`<p class="desc" role="status">The container plan is not available from this Nyams version${planState.error ? ` (server said: ${planState.error})` : ""}. Applying still saves the changes listed here and reconciles wiring.</p>`}
    </div>
    <footer><span>Nothing has changed yet.</span><span class="s-sp"></span>
      <button class="btn" disabled=${busy || saving} onClick=${onDiscard}>Discard</button>
      <button class="btn" disabled=${busy || saving} onClick=${onBack}>Back</button>
      <button class="btn primary" disabled=${busy || saving || diff.length === 0}
        onClick=${onApply}>${saving ? "Applying…" : "Apply changes"}</button>
    </footer>
  </section>`;
}

function normalizeBackups(d) {
  const raw = firstOf(d || {}, ["backups", "backupArchives"])
    ?? (d?.backup && typeof d.backup === "object" ? d.backup.archives : undefined);
  if (!Array.isArray(raw)) return null;
  return asList(raw).map(b => {
    let includes = null;
    if (Array.isArray(b.includes)) includes = new Set(b.includes.map(x => str(x).toLowerCase()));
    else if (b.includes && typeof b.includes === "object")
      includes = new Set(Object.entries(b.includes).filter(([, v]) => v === true)
        .map(([k]) => k.toLowerCase()));
    else if (b.configOnly === true) includes = new Set(["config"]);
    return { raw: b,
      file: str(firstOf(b, ["file", "name", "archive"])),
      when: str(firstOf(b, ["when", "createdAt", "date"])),
      sizeBytes: Number.isFinite(Number(b.sizeBytes ?? b.size)) && (b.sizeBytes ?? b.size) != null
        ? Number(b.sizeBytes ?? b.size) : null,
      includes,
      verified: boolOf(firstOf(b, ["verified", "hashVerified", "sha256Verified"])),
      status: str(b.status),
      dryRun: (b.dryRun && typeof b.dryRun === "object") ? b.dryRun
        : (b.restoreDryRun && typeof b.restoreDryRun === "object") ? b.restoreDryRun : null };
  });
}
function backupMatrixRows(d) {
  let raw = firstOf(d || {}, ["backupMatrix"])
    ?? (d?.backup && typeof d.backup === "object" ? d.backup.matrix : undefined);
  if (raw && typeof raw === "object" && !Array.isArray(raw))
    raw = firstOf(raw, ["rows", "services", "items"]);
  if (!Array.isArray(raw)) return null;
  return asList(raw).map(r => ({
    service: str(firstOf(r, ["service", "name", "title"])) || "Unknown service",
    config: boolOf(firstOf(r, ["config", "configuration"])),
    data: boolOf(firstOf(r, ["data", "appdata", "database"])),
    media: boolOf(r.media),
    note: str(firstOf(r, ["note", "detail", "excludedReason", "reason"])),
  }));
}
function dryRunView(dry) {
  if (!dry || typeof dry !== "object") return null;
  const list = v => Array.isArray(v) ? v.map(str).filter(Boolean) : [];
  return { status: str(dry.status), detail: str(firstOf(dry, ["detail", "summary"])),
    wouldOverwrite: list(firstOf(dry, ["wouldOverwrite", "overwrites", "files"])),
    warnings: list(dry.warnings) };
}
/* Backups as readable rows: what the last backup is, what each
   archive contains in plain words, and a dry-run check per archive.
   Unreported facts say so — a guessed tick would be a lie about
   what a restore can bring back. */
const includedWord = v => v === true ? "included" : v === false ? "not included" : "not reported";
function backupIncludesText(r) {
  return [`Config ${includedWord(r.config)}`, `data ${includedWord(r.data)}`,
          `media ${includedWord(r.media)}`].join(" · ")
    + (r.note ? `. ${plainDetail(r.note)}` : "");
}
function archiveIncludesText(b) {
  if (!b.includes) return "Contents not reported";
  return `Config ${b.includes.has("config") ? "included" : "not included"} · media ${b.includes.has("media") ? "included" : "not included"}`;
}
const verifiedWord = b => b.verified === true ? "Verified"
  : b.verified === false ? "Verification failed" : (b.status || "Not verified yet");
function BackupsPanel({ d, act, busy }) {
  const backups = normalizeBackups(d);
  const included = backupMatrixRows(d);
  const lastDry = dryRunView(d?.restoreDryRun);
  const dryRow = (dry, key, title) => dry && html`<div key=${key} class="dry-run" role="status">
        <strong>${title}${dry.status ? `: ${dry.status}` : ""}</strong>
        ${dry.detail && html`<p class="desc">${dry.detail}</p>`}
        ${dry.wouldOverwrite.length > 0 && html`<p class="desc">Would overwrite: ${dry.wouldOverwrite.join(", ")}</p>`}
        ${dry.warnings.map(w => html`<p key=${w} class="ram-warn" role="alert">${w}</p>`)}
      </div>`;
  return html`<div>
  <${SettingCard} title="Config backup"
    desc="A backup saves your service configuration so you can restore it after a bad change or a dead disk."
    foot=${html`<span>Restoring overwrites the current configuration. Your media files are never touched.</span>`}>
    ${backups !== null && backups.length > 0
      ? html`<${SettingRow} title="Last backup"
          desc=${`${fmtWhen(backups[0].when) || "Date not reported"} · ${fmtBytes(backups[0].sizeBytes)} · ${verifiedWord(backups[0]).toLowerCase()}`}>
          <button class="btn" disabled=${busy} onClick=${() => act("backup")}>Back up now</button>
        </${SettingRow}>`
      : html`<${SettingRow} title="Last backup"
          desc=${backups === null
            ? "Nyams does not report existing backups yet. Backing up still works."
            : "No backup yet. The first one takes a minute."}>
          <button class="btn" disabled=${busy} onClick=${() => act("backup")}>Back up now</button>
        </${SettingRow}>`}
    <${SettingRow} title="Restore"
      desc="You type “restore” to confirm, then the saved configuration replaces the current one.">
      <button class="btn" disabled=${busy} onClick=${() => act("restore")}>Restore…</button>
    </${SettingRow}>
  </${SettingCard}>
  ${included !== null && html`<${SettingCard} title="What a backup includes"
    desc="Per service, in plain words. Anything not included has to be set up again after a restore."
    foot=${html`<span>Media files themselves are never part of a config backup unless a row says media is included.</span>`}>
    ${included.map(r => html`<${SettingRow} key=${r.service}
      title=${displayName(r.service, d?.services)} desc=${backupIncludesText(r)}/>`)}
  </${SettingCard}>`}
  ${backups !== null && backups.length > 0 && html`<${SettingCard} title="Backup archives"
    desc="Newest first. Check an archive before you restore it — the check changes nothing."
    foot=${html`<span>A dry-run counts what a restore would overwrite and flags unsafe entries. It touches nothing.</span>`}>
    ${backups.map(b => html`<${SettingRow} key=${b.file || b.when}
      title=${b.file || "Backup archive"}
      desc=${`${fmtWhen(b.when) || "Date not reported"} · ${fmtBytes(b.sizeBytes)} · ${verifiedWord(b)} · ${archiveIncludesText(b)}`}>
      <button class="btn small" disabled=${busy || !b.file}
        aria-label=${`Restore dry-run for ${b.file || "this backup"} — checks what would be overwritten, changes nothing`}
        onClick=${() => act("restore-dry-run", b)}>Restore dry-run</button>
    </${SettingRow}>`)}
    ${backups.map(b => dryRow(dryRunView(b.dryRun), `dry-${b.file}`,
      `Restore dry-run${b.file ? ` — ${b.file}` : ""}`))}
    ${dryRow(lastDry, "dry-latest", "Latest restore dry-run")}
  </${SettingCard}>`}
  ${backups !== null && backups.length === 0 && lastDry
    && html`<${SettingCard} title="Restore check" desc="The last dry-run result.">
      ${dryRow(lastDry, "dry-latest", "Latest restore dry-run")}</${SettingCard}>`}
  </div>`;
}

/* Update hold / undo, per service. Offered only when the backend
   reports hold/undo state for that service. */
function updateView(svc) {
  if (!svc || typeof svc !== "object") return { reported: false };
  const holdRaw = firstOf(svc, ["updateHeld", "held", "updateHold", "pinned", "holdUpdates"]);
  const held = boolOf(holdRaw && typeof holdRaw === "object" ? holdRaw.held : holdRaw);
  const undoRaw = firstOf(svc, ["updateUndo", "undoUpdate", "lastUpdate"]);
  const undoObj = undoRaw && typeof undoRaw === "object" ? undoRaw : null;
  const undoAvailable = undoRaw === true || undoObj?.available === true
    || svc.undoAvailable === true;
  const reported = held !== undefined || undoRaw !== undefined
    || svc.undoAvailable !== undefined;
  return { reported, held, undoAvailable,
    undoFrom: str(firstOf(undoObj || {}, ["from", "fromVersion", "previous"])),
    undoTo: str(firstOf(undoObj || {}, ["to", "toVersion", "current"])),
    undoWhen: str(firstOf(undoObj || {}, ["when", "updatedAt", "date"])) };
}
function normalizeUpdates(d) {
  const byName = new Map();
  for (const u of asList(d?.updates) || []) {
    const name = str(firstOf(u, ["service", "name", "id"])).toLowerCase();
    if (name) byName.set(name, u);
  }
  const rows = [];
  const seen = new Set();
  for (const svc of asList(d?.services) || []) {
    const merged = { ...(byName.get(str(svc.name).toLowerCase()) || {}), ...svc };
    const view = updateView(merged);
    if (view.reported) { rows.push({ svc: merged, view }); seen.add(str(svc.name).toLowerCase()); }
  }
  for (const [name, u] of byName) {
    if (seen.has(name)) continue;
    const svc = { name, title: str(firstOf(u, ["title", "label"])) || name, ...u };
    const view = updateView(svc);
    if (view.reported) rows.push({ svc, view });
  }
  return rows;
}
function UpdatesPanel({ d, act, busy }) {
  const rows = normalizeUpdates(d);
  return html`<${SettingCard} title="Service updates"
    desc="Updates pull the latest images and recreate containers. Nothing updates on its own."
    foot=${html`<span>Update stack updates everything that is not held.</span><span class="s-sp"></span>
      <button class="btn" disabled=${busy} onClick=${() => act("update")}>Update stack</button>`}>
    ${rows.length === 0 && html`<${SettingRow} title="Hold or undo one service"
      desc="Not available from this Nyams version yet — there is no per-service hold or undo to offer."/>`}
    ${rows.map(({ svc, view }) => html`<${SettingRow} key=${svc.name}
      title=${svc.title || svc.name}
      desc=${[view.held === true ? "Update held — Update stack skips it"
               : view.held === false ? "Not held — Update stack updates it" : "",
             view.undoAvailable ? "Undo available" : "",
             (view.undoFrom || view.undoTo || view.undoWhen)
               ? `Last update${view.undoFrom ? ` from ${view.undoFrom}` : ""}${view.undoTo ? ` to ${view.undoTo}` : ""}${view.undoWhen ? ` · ${fmtWhen(view.undoWhen)}` : ""}` : ""]
             .filter(Boolean).join(". ")}>
      <span class="s-actions">
        ${view.held !== undefined && html`<button class="btn small" disabled=${busy}
          aria-pressed=${view.held}
          aria-label=${`${view.held ? "Release hold" : "Hold updates"} — ${svc.title || svc.name}`}
          onClick=${() => act("update-hold", svc)}>${view.held ? "Release hold" : "Hold updates"}</button>`}
        ${view.undoAvailable && html`<button class="btn small" disabled=${busy}
          aria-label=${`Undo update… — ${svc.title || svc.name}`}
          onClick=${() => act("update-undo", svc)}>Undo update…</button>`}
      </span>
    </${SettingRow}>`)}
  </${SettingCard}>`;
}

/* Service row (spec 3.6): one line of facts — name + plain role,
   status word, port, memory — description/bind/one warning word on
   line two. Grade/migration/untested/held/undo dossier lives in
   Manage, never in every row. Open is quiet; secondary actions sit
   in the More menu; the switch shows desired state. */
function ServiceCard({ s, act, busy, hostBytes, engineDown }) {
  const sampled = !engineDown && s.state === "running";
  const mem = sampled && Number.isFinite(s.memoryBytes) && s.memoryBytes >= 0 ? s.memoryBytes : null;
  const cpu = sampled && Number.isFinite(s.cpuPercent) ? s.cpuPercent : null;
  const ramPct = mem != null && hostBytes ? Math.min(100, mem / hostBytes * 100) : 0;
  const isMedia = MEDIA_NAMES.includes(s.name);
  const isPrimary = isMedia && (s.primary === true || s.isPrimary === true);
  const highRam = mem != null && hostBytes > 0 && mem > hostBytes / 5;
  const mig = isMedia ? migrationView(s) : null;
  const warnWord = updateView(s).held === true ? "Update held"
    : highRam ? "High RAM"
    : (mig && (mig.cls === "migration-bad" || mig.label === "Not migrated"))
      ? mig.label : "";
  const role = isPrimary ? "Primary" : (s.role && s.role !== "secondary" ? (ROLE_LABEL[s.role] || "") : "");
  const bind = typeof s.lan === "boolean" ? (s.lan ? "LAN" : "Loopback") : "";
  const line2 = [s.description, bind].filter(Boolean).join(" · ");
  const status = statusView(s, engineDown);
  return html`<article class="svc ${status.cls === "warn" ? "is-warn" : status.cls === "error" || status.cls === "stopped" ? "is-bad" : ""}">
    <div class="svc-id"><span class="mono" aria-hidden="true">${s.title.slice(0, 1)}</span>
      <div style="min-width:0"><h3 title=${s.title}>${s.title}${role && html` <span class="role-text">${role}</span>`}</h3>
      <p title=${line2}>${line2}${warnWord && html` · <span class="warn-word">${warnWord}</span>`}</p></div></div>
    <span class="svc-status"><${Pill} s=${s} engineDown=${engineDown}/></span>
    <span class="num svc-port">${s.mode === "external" ? "External" : s.port ? `:${s.port}` : "—"}</span>
    <span class="ram"><span class="num">${mem != null ? fmtBytes(mem) + " RAM" : "—"}${cpu != null ? ` · ${cpu}% CPU` : ""}</span>
      ${hostBytes && mem != null ? html`<span class="meter" role="img" aria-label=${`${s.title} memory ${fmtBytes(mem)} of ${fmtBytes(hostBytes)} host RAM`}><i style=${`width:${ramPct}%`}></i></span>` : ""}</span>
    <span class="svc-actions">
      ${s.url && s.enabled && html`<a class="btn small" href=${s.url} target="_blank" rel="noopener noreferrer" aria-label=${`Open ${s.title} (opens in a new tab)`}>Open</a>`}
      <button class="btn small ghost" disabled=${busy} aria-label=${`Manage ${s.title}`} onClick=${() => act("manage", s)}>Manage</button>
      <details class="more-menu"><summary class="btn small ghost" aria-label=${`More actions for ${s.title}`}>More</summary>
        <span class="more-list">
          <button class="btn small ghost" disabled=${busy} aria-label=${`Logs for ${s.title}`} onClick=${() => act("logs", s)}>Logs</button>
          ${isMedia && s.enabled && !isPrimary && html`<button class="btn small ghost" disabled=${busy}
            aria-label=${`Make primary — ${s.title} (Seerr and Bazarr follow it)`} onClick=${() => act("primary", s)}>Make primary</button>`}
          ${typeof s.lan === "boolean" && html`<button class="btn small ghost" disabled=${busy} aria-pressed=${s.lan}
            aria-label=${`${s.lan ? "LAN on" : "LAN off"} — ${s.title}${s.lan ? " is reachable on the LAN; activate to restrict to loopback only" : " is loopback only; activate to allow on the LAN"}`}
            onClick=${() => act("lan", s)}>${s.lan ? "LAN on" : "LAN off"}</button>`}
        </span></details>
      <span class="switch-wrap"><span aria-hidden="true">${s.enabled ? "On" : "Off"}</span>
      <button class="switch" role="switch" disabled=${busy} aria-checked=${s.enabled} aria-label=${`${s.enabled ? "Disable" : "Enable"} ${s.title}`}
        onClick=${() => act("toggle", s)}></button></span>
    </span></article>`;
}
function ServiceTable({ list, act, busy, hostBytes, engineDown }) {
  return html`<div><div class="svc-head" aria-hidden="true"><span>Service</span><span>Status</span><span>Port</span><span>Memory · CPU</span><span></span></div>
  ${list.map(s => html`<${ServiceCard} key=${s.name} s=${s} act=${act} busy=${busy} hostBytes=${hostBytes} engineDown=${engineDown}/>` )}</div>`;
}
/* Grouped Services (spec 4.2): role groups with plain headers. */
const SERVICE_GROUPS = [
  ["Media servers", MEDIA_NAMES],
  ["Arr stacks", ["holyarrs", "unarr", "scryer"]],
  ["TV, movies and music", ["sonarr", "radarr", "lidarr"]],
  ["Downloaders", ["qbittorrent", "sabnzbd"]],
  ["Indexers", ["prowlarr", "flaresolverr"]],
  ["Subtitles", ["bazarr"]],
  ["Requests", ["seerr"]],
  ["Helpers", ["unpackerr", "recyclarr", "watchtower"]],
];
function groupServices(list) {
  const seen = new Set();
  const groups = [];
  for (const [label, names] of SERVICE_GROUPS) {
    const rows = list.filter(s => names.includes(s.name));
    rows.forEach(s => seen.add(s.name));
    if (rows.length) groups.push({ label, rows });
  }
  const rest = list.filter(s => !seen.has(s.name));
  if (rest.length) groups.push({ label: "Other", rows: rest });
  return groups;
}


/* Status strip: disk / backup / doctor are facts about the stack,
   not services — no Enabled/Primary/LAN toggles, never shelf cards. */
function lastBackupView(d) {
  const backups = normalizeBackups(d);
  if (backups && backups.length) {
    const b = backups[0];
    return `${b.sizeBytes != null ? fmtBytes(b.sizeBytes) : "Archive"}${b.verified === true ? " · verified" : b.verified === false ? " · verify failed" : ""}${b.when ? ` · ${fmtWhen(b.when)}` : ""}`;
  }
  const job = (d.jobs || []).find(j => /backup/i.test(`${j.label || ""} ${j.kind || ""}`));
  if (job) return `${job.status}${job.when ? ` · ${fmtWhen(job.when)}` : ""} (from Activity)`;
  return "Not reported";
}
function StatusStrip({ d }) {
  const res = resourceView(d);
  const doc = doctorCounts(d.doctor || []);
  const diskCls = res.diskUsedPercent >= 95 ? "bad" : res.diskUsedPercent >= 85 ? "warn" : "";
  return html`<section class="status-strip" aria-label="Stack status">
    <div class="strip-item"><span>Running</span><strong>${d.summary.runningEnabled} of ${d.summary.enabled} enabled</strong><a href="#/services">Services</a></div>
    <div class="strip-item ${diskCls}"><span>Disk</span><strong>${res.diskUsedPercent != null ? `${res.diskUsedPercent}% used · ${fmtBytes(res.diskFreeBytes)} free` : "Not reported"}</strong><span style="text-transform:none;letter-spacing:0">${d.mediaDirectory}</span></div>
    <div class="strip-item"><span>Last backup</span><strong>${lastBackupView(d)}</strong><a href="#/settings">Backups in Settings</a></div>
    <div class="strip-item ${doc.fail ? "bad" : doc.warn ? "warn" : ""}"><span>Doctor</span><strong>${doc.scored ? `${doc.fail} fail · ${doc.warn} warn · ${doc.pass} pass` : "Not reported"}</strong><a href="#/settings">Health checks</a></div>
  </section>`;
}

/* Shelf: services grouped by the job they do. Enabled, Primary and
   On the LAN are separate axes on every card. */
function AxisRow({ label, value, children }) {
  return html`<div class="axis-row"><span class="axis-label">${label}</span>
    <span class="axis-value">${value}</span>${children}</div>`;
}
function ShelfCard({ s, act, busy, engineDown, primaryName }) {
  const isMedia = MEDIA_NAMES.includes(s.name);
  const isPrimary = isMedia && (s.primary === true || s.isPrimary === true);
  const mig = isMedia ? migrationView(s) : null;
  const mem = !engineDown && s.state === "running" && Number.isFinite(s.memoryBytes) ? s.memoryBytes : null;
  return html`<article class="shelf-card ${isPrimary ? "is-primary" : ""} ${s.enabled ? "" : "is-off"}">
    <div class="shelf-card-head"><span class="mono" aria-hidden="true">${s.title.slice(0, 1)}</span>
      <div style="min-width:0"><h3>${s.title}</h3><span class="kind">${isMedia ? "Media server" : s.description || "Service"}</span></div>
      <${Pill} s=${s} engineDown=${engineDown}/></div>
    <p class="shelf-meta">${s.mode === "external" ? "External — not managed by Nyams" : s.port ? `Port ${s.port}` : "No port reported"}${mem != null ? ` · ${fmtBytes(mem)} RAM` : ""}${gradeView(s) ? ` · ${gradeView(s).label}` : ""}</p>
    ${mig && html`<p class="migration-note">${mig.label}</p>`}
    <div class="axis-rows">
      <${AxisRow} label="Enabled" value=${s.mode === "external" ? "External — not Nyams' switch" : s.enabled ? "On" : "Off (data kept)"}>
        ${s.mode !== "external" && html`<button class="switch" role="switch" disabled=${busy} aria-checked=${s.enabled}
          aria-label=${`${s.enabled ? "Disable" : "Enable"} ${s.title}`} onClick=${() => act("toggle", s)}></button>`}
      </${AxisRow}>
      ${isMedia && html`<${AxisRow} label="Primary" value=${isPrimary ? "Yes — Seerr and Bazarr follow it" : primaryName ? `No — ${primaryName} is` : "No"}>
        ${s.enabled && !isPrimary && html`<button class="btn small" disabled=${busy}
          aria-label=${`Make primary — ${s.title} (Seerr and Bazarr follow it)`} onClick=${() => act("primary", s)}>Make primary</button>`}
      </${AxisRow}>`}
      ${typeof s.lan === "boolean" && html`<${AxisRow} label="On the LAN" value=${s.lan ? "Yes" : "No — loopback only"}>
        <button class="switch" role="switch" disabled=${busy} aria-checked=${s.lan}
          aria-label=${`${s.lan ? "LAN on" : "LAN off"} — ${s.title}`} onClick=${() => act("lan", s)}></button>
      </${AxisRow}>`}
    </div>
    <div class="shelf-actions">
      ${s.url && s.enabled && html`<a class="btn small" href=${s.url} target="_blank" rel="noopener noreferrer" aria-label=${`Open ${s.title} (opens in a new tab)`}>Open</a>`}
      <button class="btn small ghost" disabled=${busy} aria-label=${`Manage ${s.title}`} onClick=${() => act("manage", s)}>Manage</button>
      <button class="btn small ghost" disabled=${busy} aria-label=${`Logs for ${s.title}`} onClick=${() => act("logs", s)}>Logs</button>
    </div></article>`;
}
function ArrShelfCard({ stack, d, act, busy, primaryTitle }) {
  const svc = d.services.find(x => (stack.members || []).includes(x.name) && x.url);
  return html`<article class="shelf-card ${stack.primary ? "is-primary" : ""} ${stack.enabled ? "" : "is-off"}">
    <div class="shelf-card-head"><span class="mono" aria-hidden="true">${stack.title.slice(0, 1)}</span>
      <div style="min-width:0"><h3>${stack.title}</h3><span class="kind">Arr stack</span></div>
      <span class="status-word ${stack.enabled ? "running" : "off"}">${stack.enabled ? `${stack.running}/${(stack.members || []).length} running` : "Off (data kept)"}</span></div>
    <p class="shelf-desc">${stack.description}</p>
    <p class="shelf-meta">${stack.configPresent ? "Config/data on disk" : "No config/data yet"} · ${stack.ram}${gradeView(stack) ? ` · ${gradeView(stack).label}` : ""}</p>
    <p class="migration-note">${stack.migration}</p>
    <div class="axis-rows">
      <${AxisRow} label="Enabled" value=${stack.enabled ? "On" : "Off (data kept)"}>
        ${!stack.enabled && stack.id !== "arr" && html`<button class="btn small" disabled=${busy}
          aria-label=${`Try side-by-side — ${stack.title}`} onClick=${() => act("arr-trial", stack)}>Try side-by-side</button>`}
        ${stack.enabled && !stack.primary && stack.id !== "arr" && html`<button class="btn small ghost" disabled=${busy}
          aria-label=${`Switch off — ${stack.title} trial`}
          onClick=${() => act("toggle", { name: stack.id, title: stack.title, enabled: true })}>Switch off</button>`}
      </${AxisRow}>
      <${AxisRow} label="Primary" value=${stack.primary ? "Yes — automation follows it" : primaryTitle ? `No — ${primaryTitle} is` : "No"}>
        ${!stack.primary && html`<button class="btn small" disabled=${busy}
          aria-label=${`${stack.id === "arr" ? "Switch back to primary" : "Make primary"} — ${stack.title}`}
          onClick=${() => act("arr-primary", stack)}>${stack.id === "arr" ? "Switch back" : "Make primary"}</button>`}
      </${AxisRow}>
    </div>
    ${svc && stack.enabled && html`<div class="shelf-actions"><a class="btn small" href=${svc.url} target="_blank" rel="noopener noreferrer" aria-label=${`Open — ${stack.title} (opens in a new tab)`}>Open</a></div>`}
  </article>`;
}
const SHELF_SECTIONS = [
  ["Watch", "Media servers — play your movies and shows.", "media"],
  ["Find & download", "Arr stacks and downloaders — find releases and fetch them.", "arr"],
  ["Request", "Where people ask for something new. Requests land in the primary Arr stack.", "request"],
  ["Support", "Indexers, subtitles and helpers.", "support"],
];
function shelfSections(d, list) {
  const byName = new Map(list.map(s => [s.name, s]));
  const used = new Set();
  const take = names => names.map(n => byName.get(n)).filter(Boolean)
    .map(s => { used.add(s.name); return s; });
  const media = take(MEDIA_NAMES);
  const downloaders = take(["qbittorrent", "sabnzbd"]);
  const request = take(["seerr"]);
  const support = take(["prowlarr", "flaresolverr", "bazarr", "unpackerr", "recyclarr", "watchtower"]);
  const originalMembers = take(["sonarr", "radarr", "lidarr"]);
  const rest = list.filter(s => !used.has(s.name) && !["holyarrs","unarr","scryer"].includes(s.name));
  return { media, downloaders, request, support: [...support, ...rest], originalMembers };
}

/* Overview (spec 4.1): is it working, what do I fix, open my apps.
   No score ring, no duplicated full service list — Services manages,
   Overview summarizes and links. */
/* One primary stack button, named for the state it acts on: a
   running stack gets Restart, a stopped one gets Start — never
   both. Shut down only exists while something is running.
   Managed services only: external qBittorrent on the host keeps
   running after Shut down and must not pin the button to Restart. */
function stackButtonsView(services) {
  const running = (services || []).some(s =>
    s.enabled && s.mode !== "external" && s.state === "running");
  return running
    ? { primaryKind: "restart", primaryLabel: "Restart stack", showShutdown: true }
    : { primaryKind: "start", primaryLabel: "Start stack", showShutdown: false };
}
function StackSummary({ d, act, busy, verdict, doc, stoppedEnabled, level }) {
  const res = resourceView(d);
  const attn = dedupeAttention(d.attention);
  const detail = attn.length
    ? `${attn.length} item${attn.length > 1 ? "s" : ""} in the fix queue${attn[0].title ? ` — first: ${attn[0].title}` : ""}.`
    : stoppedEnabled ? `${stoppedEnabled} enabled service${stoppedEnabled > 1 ? "s are" : " is"} stopped.`
    : doc.scored ? `Doctor: ${doc.pass} pass · ${doc.warn} warn · ${doc.fail} fail${doc.skip ? ` · ${doc.skip} skipped` : ""}.`
    : "No warnings reported.";
  const stackBtns = stackButtonsView(d.services);
  const opsRunning = d.jobs.filter(j => j.status === "running").length;
  const opsQueued = d.jobs.filter(j => j.status === "queued").length;
  const sev = level || (attn.some(a => a.sev === "bad") ? "bad" : attn.length ? "warn" : "ok");
  /* Running / disk / doctor already live in the status strip above —
     this banner only adds what the strip does not say, so it stays
     one slim row instead of a tall panel with a button tower. */
  return html`<section class="panel stack-summary is-${sev}" aria-label="Stack health">
    <div class="summary-main">
      <span class="summary-mark" aria-hidden="true">${sev === "ok" ? "✓" : "!"}</span>
      <div class="summary-text">
        <h2>${verdict}${attn.length > 0 && html` <span class="badge warn" aria-hidden="true">${attn.length}</span>`}</h2>
        <p class="desc">${detail}</p>
        <p class="facts">
          <span>${d.summary.stopped} stopped</span>
          <span>${d.summary.disabled ?? 0} off (data kept)</span>
          <span>${d.summary.external} external</span>
          ${(opsRunning || opsQueued) ? html`<span>${opsRunning} operation(s) running · ${opsQueued} queued</span>` : ""}
          <span title=${res.mem === null ? "Unknown — Podman did not report container stats" : null}>RAM ${fmtBytes(res.mem)} / ${fmtBytes(res.hostMem)}</span>
        </p>
      </div>
    </div>
    <div class="summary-actions">
      <button class="btn primary" disabled=${busy}
        onClick=${() => act(stackBtns.primaryKind)}>${stackBtns.primaryLabel}</button>
      ${stackBtns.showShutdown && html`<button class="btn" disabled=${busy}
        aria-label="Shut down stack — stops the containers; configuration, data and media stay on disk"
        onClick=${() => act("stop")}>Shut down</button>`}
      <button class="btn" disabled=${busy} onClick=${() => act("update")}>Update stack</button>
      <button class="btn" disabled=${busy} onClick=${() => act("backup")}>Back up now</button>
    </div></section>`;
}
function OpenApps({ d, act, busy }) {
  const apps = d.services.filter(s => s.enabled &&
    (MEDIA_NAMES.includes(s.name) || s.name === "seerr"));
  return html`<section class="panel" aria-label="Open your apps"><h2>Open</h2>
    ${apps.length ? html`<ul class="open-list">${apps.map(s => html`<li key=${s.name} class="open-row">
      <span class="mono" aria-hidden="true">${s.title.slice(0, 1)}</span>
      <span class="open-id"><strong>${s.title}</strong>${(s.primary || s.isPrimary) && html` <span class="role-text">Primary</span>`}
        <span class="open-meta">${s.port ? `:${s.port}` : ""}${typeof s.lan === "boolean" ? ` · ${s.lan ? "LAN" : "Loopback"}` : ""}</span></span>
      <${Pill} s=${s} engineDown=${!!d.engineError}/>
      ${s.url ? html`<a class="btn small" href=${s.url} target="_blank" rel="noopener noreferrer" aria-label=${`Open ${s.title} (opens in a new tab)`}>Open</a>`
        : html`<button class="btn small ghost" disabled=${busy} aria-label=${`Manage ${s.title}`} onClick=${() => act("manage", s)}>Manage</button>`}
    </li>`)}</ul>`
    : html`<p class="desc">No media server or Seerr enabled yet. <a href="#/services">Enable one in Services</a>.</p>`}
    <p class="desc panel-link"><a href="#/services">All services →</a></p></section>`;
}
function StackPanel({ d }) {
  const primaryMedia = d.services.find(s => MEDIA_NAMES.includes(s.name) &&
    (s.primary || s.isPrimary));
  const alsoMedia = d.services.filter(s => MEDIA_NAMES.includes(s.name) &&
    s.enabled && s !== primaryMedia);
  const primaryArr = (d.arrStacks || []).find(x => x.primary);
  const fallbackArr = (d.arrStacks || []).filter(x => x.enabled && !x.primary);
  const primaryRow = (label, item, also) => html`<div class="stack-row">
    <span class="stack-role">${label}</span>
    <span class="stack-who">${item
      ? html`<span class="mono small" aria-hidden="true">${item.title.slice(0, 1)}</span>
          <strong>${item.title}</strong><span class="primary-tag">Primary</span>
          ${also && html`<span class="stack-also">${also}</span>`}`
      : html`<span class="stack-none">None chosen yet</span>`}</span></div>`;
  return html`<section class="panel stack-panel" aria-label="Stack">
    <div class="stack-head"><h2>Stack</h2>
      <a class="btn small ghost" href="#/connections">Connections →</a></div>
    <div class="stack-rows">
      ${primaryRow("Watch", primaryMedia,
        alsoMedia.length ? `also enabled: ${alsoMedia.map(s => s.title).join(", ")}` : null)}
      ${primaryRow("Find & download", primaryArr, null)}
      <div class="stack-row">
        <span class="stack-role">Fallback</span>
        <span class="stack-who">${fallbackArr.length
          ? html`${fallbackArr.map(x => html`<span class="stack-chip" key=${x.id}>${x.title}</span>`)}
              <span class="stack-also">kept, not primary</span>`
          : html`<span class="stack-none">None enabled</span>`}</span>
      </div>
    </div>
    <div class="stack-foot">
      <p class="stack-wiring"><span aria-hidden="true">✓</span> Wiring is reconciled automatically — no manual Sonarr/Radarr edits.</p>
      <a class="btn small ghost" href="#/settings">Settings →</a>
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
  const stoppedEnabled = d.services.filter(s => s.enabled && s.mode !== "external" && s.state === "stopped").length;
  /* Managed only, like the stack buttons: external host services
     (qBittorrent) stay up after Shut down and are not the stack. */
  const managed = d.services.filter(s => s.enabled && s.mode !== "external");
  const managedRunning = managed.filter(s => s.state === "running").length;
  const level = (attn.some(a => a.sev === "bad") || doc.fail) ? "bad"
    : (attn.length || doc.warn || stoppedEnabled) ? "warn" : d.services.length ? "ok" : "neutral";
  const verdict = level === "bad" ? "Needs a fix"
    : managed.length && !managedRunning ? "Stack is stopped"
    : (attn.length || doc.warn) ? "Running, with warnings"
    : stoppedEnabled ? "Some services are stopped"
    : !managed.length ? "Nothing enabled"
    : d.services.length ? "All healthy" : "No services yet";
  return html`<div class="overview"><h1 tabindex="-1">Overview</h1>
  <p class="sub">${managedRunning} of ${managed.length} enabled running.</p>
  <${StatusStrip} d=${d}/>
  <${StackSummary} d=${d} act=${act} busy=${busy} verdict=${verdict} doc=${doc} stoppedEnabled=${stoppedEnabled} level=${level}/>
  <div class="cols">
    <div class="rail"><${OpenApps} d=${d} act=${act} busy=${busy}/><${StackPanel} d=${d}/></div>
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
  if (explicitAction(confirm.action)) return confirm.action;
  if (confirm.kind === "update-undo")
    return { kind: "update-undo", service: confirm.service, confirm: text };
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
          return html`<li key=${key} class="fix-card ${a.sev}">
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
        ${d.jobs.length ? html`<ul class="feed">${d.jobs.slice(0, 5).map(j => html`<li key=${j.id}><span class="dot ${{ ok: "running", bad: "stopped", warn: "warn", skip: "" }[jobSev(j.status)]}" style="margin-top:7px" aria-hidden="true"></span>
          <div class="feed-text"><strong>${j.label}</strong> <span class="status-word ${jobSev(j.status)}">${{ succeeded: "Completed", failed: "Failed", cancelled: "Cancelled", queued: "Queued", running: "Running" }[normStatus(j.status)] || j.status}</span>
          ${String(j.detail || "").length > 160
            ? html`<p>${trunc(j.detail, 160)}</p><details><summary>Full detail</summary><p>${j.detail}</p></details>`
            : html`<p>${j.detail}</p>`}</div><span class="when">${fmtWhen(j.when)}</span></li>`)}</ul>`
        : html`<p class="desc">No operations yet.</p>`}
        <p style="margin:14px 0 0"><a href="#/activity">All activity →</a></p></section>`;
}
function Rail({ d, act, busy }) {
  return html`<div class="rail"><${FixQueue} d=${d} act=${act} busy=${busy}/> <${Feed} d=${d}/></div>`;
}

/* Media catalog: every media server, enabled-set toggles (any
   subset may run), one Primary badge, per-service LAN switch,
   idle-RAM estimate + warnings. Pure render from the /api/config
   body; actions go through the same act() jobs as service rows. */
function MediaCatalog({ cfg, cfgErr, act, busy, hostBytes, meta }) {
  const rows = mergeCatalogMeta(mediaCatalogRows(cfg), meta);
  const available = rows.filter(r => !r.enabled);
  const ramWarn = mediaRamWarning(rows, hostBytes);
  const portWarn = mediaPortWarning(rows);
  const setWarn = cfg && cfg._enabled_set_error
    ? `Enabled-set configuration is invalid: ${cfg._enabled_set_error}`
    : (cfg?._enabled_set_warnings || []).join(" ");
  return html`<section class="panel media-catalog" aria-label="Available media servers">
    <h2>Available to enable</h2>
    <p class="desc">Media servers you can add side-by-side — enabling one never disables another.
      The Primary is the one Seerr and Bazarr follow.</p>
    ${cfgErr && html`<p class="err-banner" role="alert">Could not load media catalog: ${cfgErr}</p>`}
    ${!cfg && !cfgErr && html`<p class="desc" role="status">Loading media catalog…</p>`}
    ${cfg && html`<div>
      ${setWarn && html`<p class="ram-warn" role="alert">${plainDetail(setWarn)}</p>`}
      ${ramWarn && html`<p class="ram-warn" role="alert">${ramWarn}</p>`}
      ${portWarn && html`<p class="desc port-warn" role="status">${portWarn}</p>`}
      ${available.length ? html`<div class="catalog-grid">${available.map(r => html`
        <article key=${r.name} class="catalog-card">
          <div class="catalog-card-head"><span class="mono" aria-hidden="true">${r.title.slice(0, 1)}</span>
            <h3>${r.title}</h3></div>
          <p class="catalog-one" title=${r.description}>${r.description}</p>
          <p class="catalog-meta">Media server · ~${r.ramMb} MB RAM idle (estimate) · port ${r.port}${gradeView(r) ? ` · ${gradeView(r).label.split("·")[0].trim()}` : ""}</p>
          ${migrationView(r) && html`<p class="catalog-meta">${migrationView(r).label}</p>`}
          <div class="catalog-card-actions">
            <button class="btn small" disabled=${busy}
              aria-label=${`Enable ${r.title}`} onClick=${() => act("toggle", r)}>Enable…</button>
          </div>
        </article>`)}</div>`
      : html`<p class="desc">Every media server is already enabled.</p>`}
    </div>`}
  </section>`;
}


/* Arr stack catalog: exactly one primary (automation follows it),
   other enabled stacks are trial/fallback with data kept. One-click
   trial side-by-side, one-click Make primary / switch back. */
function ArrCatalog({ d, act, busy }) {
  const stacks = d.arrStacks || [];
  if (!stacks.length) return null;
  const primary = stacks.find(x => x.primary);
  const urlFor = stack => {
    const svc = d.services.find(x => (stack.members || []).includes(x.name) && x.url);
    return svc ? svc.url : null;
  };
  return html`<section class="panel arr-catalog" aria-label="Arr stack catalog">
    <h2>Arr stacks <span class="badge" aria-hidden="true">primary: ${primary ? primary.title : "—"}</span></h2>
    <p class="desc">One stack is Primary — new wiring targets it. Trials start with a fresh empty
      library, nothing copied; the previous primary stays as Fallback with its data kept.</p>
    <div class="catalog-grid">${stacks.map(stack => html`
      <article key=${stack.id} class="catalog-card ${stack.primary ? "is-primary" : ""}">
        <div class="catalog-card-head"><span class="mono" aria-hidden="true">${stack.title.slice(0, 1)}</span>
          <h3>${stack.title}</h3><${RoleBadge} role=${stack.role}/></div>
        <p class="catalog-one" title=${stack.description}>${stack.description}</p>
        <p class="catalog-meta">${stack.enabled ? `${stack.running}/${(stack.members || []).length} running` : "Off"}
          · ${stack.configPresent ? "config/data on disk" : "no config/data yet"} · ${stack.ram}${gradeView(stack) ? ` · ${gradeView(stack).label.split("·")[0].trim()}` : ""}</p>
        <p class="catalog-meta">${stack.migration}</p>
        <div class="catalog-card-actions">
          ${urlFor(stack) && stack.enabled && html`<a class="btn small" href=${urlFor(stack)} target="_blank" rel="noopener noreferrer" aria-label=${`Open — ${stack.title} (opens in a new tab)`}>Open</a>`}
          ${!stack.enabled && stack.id !== "arr" && html`<button class="btn small" disabled=${busy}
            aria-label=${`Try side-by-side — ${stack.title}`}
            onClick=${() => act("arr-trial", stack)}>Try side-by-side</button>`}
          ${!stack.primary && html`<button class="btn small ${stack.enabled ? "" : "ghost"}" disabled=${busy}
            aria-label=${`${stack.id === "arr" ? "Switch back to primary" : "Make primary"} — ${stack.title}`}
            onClick=${() => act("arr-primary", stack)}>${stack.id === "arr" ? "Switch back to primary" : "Make primary"}</button>`}
          ${stack.enabled && !stack.primary && stack.id !== "arr" && html`<button class="btn small ghost" disabled=${busy}
            aria-label=${`Switch off — ${stack.title} trial`}
            onClick=${() => act("toggle", { name: stack.id, title: stack.title, enabled: true })}>Switch off</button>`}
        </div>
      </article>`)}</div>
  </section>`;
}

function Services({ d, act, busy }) {
  const [catalogCfg, setCatalogCfg] = useState(null);
  const [catalogErr, setCatalogErr] = useState("");
  const loadCatalog = () => {
    api("/api/config").then(c => {
      if (c && c.error) throw new Error(c.error);
      setCatalogCfg(c); setCatalogErr("");
    }).catch(e => setCatalogErr(e.message));
  };
  useEffect(loadCatalog, []);
  const actAndReload = async (kind, obj) => {
    await act(kind, obj);
    setTimeout(loadCatalog, 1600);
    setTimeout(loadCatalog, 4600);
  };
  const [q, setQ] = useState(""); const [f, setF] = useState("all");
  const needsAttention = s => s.enabled && s.mode !== "external" && s.state !== "running";
  const counts = { running: d.services.filter(s => s.state === "running").length,
    attention: d.services.filter(needsAttention).length,
    off: d.services.filter(s => !s.enabled).length,
    external: d.services.filter(s => s.mode === "external").length,
    updates: d.services.filter(s => updateView(s).undoAvailable).length };
  const list = d.services.filter(s => (f === "all" ||
      (f === "attention" ? needsAttention(s)
        : f === "off" ? !s.enabled
        : f === "updates" ? updateView(s).undoAvailable
        : s.state === f || s.mode === f))
    && `${s.title} ${s.name} ${s.description} ${s.port || ""} ${s.state} ${s.mode}`.toLowerCase().includes(q.toLowerCase()));
  const tiles = [["all", "All", d.services.length], ["running", "Running", counts.running],
    ["attention", "Needs attention", counts.attention], ["off", "Off", counts.off],
    ["updates", "Updates", counts.updates]];
  const shelf = shelfSections(d, list);
  /* Disabled media servers are omitted from /api/state; merge the
     /api/config catalog so every media server is listed. */
  if (catalogCfg && (f === "all" || f === "off")) {
    const present = new Set(shelf.media.map(s => s.name));
    for (const r of mergeCatalogMeta(mediaCatalogRows(catalogCfg), d.services)) {
      if (present.has(r.name) || r.enabled) continue;
      if (!`${r.title} ${r.name} ${r.description}`.toLowerCase().includes(q.toLowerCase())) continue;
      shelf.media.push({ ...r, state: "stopped", mode: "local", url: null });
    }
  }
  const arrStacks = (d.arrStacks || []).filter(stack =>
    (f === "all" || (f === "off" ? !stack.enabled : f === "running" ? stack.running > 0 : true)) &&
    `${stack.title} ${stack.id} ${stack.description}`.toLowerCase().includes(q.toLowerCase()));
  const primaryMedia = d.services.find(s => MEDIA_NAMES.includes(s.name) && (s.primary || s.isPrimary));
  const primaryArr = (d.arrStacks || []).find(x => x.primary);
  const engineDown = !!d.engineError;
  const card = s => html`<${ShelfCard} key=${s.name} s=${s} act=${actAndReload} busy=${busy}
    engineDown=${engineDown} primaryName=${primaryMedia ? primaryMedia.title : ""}/>`;
  const section = (label, blurb, cards, countLabel) => cards.length ? html`
    <section class="shelf-section" aria-label=${label}>
      <div class="shelf-head"><h2>${label}</h2><p>${blurb}</p><span class="count">${countLabel}</span></div>
      <div class="shelf-grid">${cards}</div></section>` : "";
  return html`<h1 tabindex="-1">Services</h1>
  <p class="sub">Turn services on or off, choose the primary, and choose who can reach each one. Wiring is reconciled automatically — you do not edit Sonarr or Radarr by hand.</p>
  <${StatusStrip} d=${d}/>
  <div class="stat-tiles" role="group" aria-label="Filter services by state">
    ${tiles.map(([key, label, n]) => html`<button key=${key} class="stat-tile ${f === key ? "selected" : ""}"
      aria-pressed=${f === key} onClick=${() => setF(key)}>
      <span class="stat-n">${n}</span><span class="stat-label">${label}</span></button>`)}
  </div>
  <div class="toolbar">
    <div class="field"><label for="q">Search services</label>
      <input id="q" name="q" type="search" autocomplete="off" placeholder="e.g. sonarr…" value=${q} onInput=${e => setQ(e.target.value)}/></div>
    <div class="field"><label for="f">Show</label>
      <select id="f" name="f" value=${f} onChange=${e => setF(e.target.value)}>
        <option value="all">All ${d.services.length}</option><option value="running">Running ${counts.running}</option>
        <option value="attention">Needs attention ${counts.attention}</option>
        <option value="off">Off ${counts.off}</option><option value="updates">Updates ${counts.updates}</option>
        <option value="external">External ${counts.external}</option></select></div>
    <a class="btn" href="/configure#/settings">Edit configuration</a>
  </div>
  ${catalogErrorBanner(catalogErr)}
  ${list.length || (d.arrStacks || []).length ? html`<div>
    ${section("Watch", SHELF_SECTIONS[0][1], shelf.media.map(card), `${shelf.media.length} services`)}
    ${section("Find & download", SHELF_SECTIONS[1][1], [
      ...arrStacks.map(stack => html`<${ArrShelfCard} key=${stack.id} stack=${stack} d=${d}
        act=${actAndReload} busy=${busy} primaryTitle=${primaryArr ? primaryArr.title : ""}/>`),
      ...shelf.originalMembers.map(card), ...shelf.downloaders.map(card)],
      `${arrStacks.length} Arr stacks`)}
    ${section("Request", SHELF_SECTIONS[2][1], shelf.request.map(card), `${shelf.request.length} services`)}
    ${section("Support", SHELF_SECTIONS[3][1], shelf.support.map(card), `${shelf.support.length} services`)}
  </div>` : html`<p class="empty">No services match. <button class="btn small" onClick=${() => { setQ(""); setF("all"); }}>Clear search and filter</button></p>`}`;
}
function catalogErrorBanner(err) {
  return err ? html`<p class="err-banner" role="alert">Could not load media catalog: ${err}</p>` : "";
}

const trunc = (s, n) => { s = String(s || ""); return s.length > n ? s.slice(0, n) + "…" : s; };
function Activity({ d, act, busy }) {
  return html`<h1 tabindex="-1">Activity</h1>
  <p class="sub">Every operation Nyams ran and how it ended. Queued operations can be cancelled; failed ones can be retried.</p>
  <${OperationsPanel} d=${d} act=${act} busy=${busy}/>
  <h2 style="margin-top:26px">History</h2>
  ${d.jobs.length ? html`<div class="panel activity"><div class="act-head" aria-hidden="true"><span>When</span><span>Operation</span><span>Result</span><span>Detail</span></div>
  ${d.jobs.map(j => html`<article class="act-row" key=${j.id}>
    <span class="act-when">${fmtWhen(j.when)}</span>
    <strong class="act-op">${j.label}</strong>
    <span><span class="status-word ${jobSev(j.status)}">${{ succeeded: "Completed", failed: "Failed", cancelled: "Cancelled", queued: "Queued", running: "Running" }[normStatus(j.status)] || j.status}</span></span>
    <div class="act-detail">${String(j.detail || "").length > 280
      ? html`<p>${trunc(j.detail, 280)}</p><details><summary>Full detail</summary><pre>${j.detail}</pre></details>`
      : html`<p>${j.detail}</p>`}</div>
  </article>`)}</div>`
  : html`<p class="empty">No operations yet.</p>`}`;
}

/* Settings: grouped nav (Stack / Data / System) with search, one
   720px column of cards. Settings configures; Services decides what
   is on and what is primary — those choices are read-only here and
   link back to Services, never duplicated as checkboxes. Reads
   GET /api/config, saves POST /api/config; secrets are never
   returned (only *_SET booleans), blank password = keep current.
   Changes stage into a pending bar (Discard / Save only /
   Review & apply); nothing saves or restarts until you choose. */
const SETTINGS_PANES = [
  ["Stack", [
    ["general", "General", "media folder disk dashboard host port password timezone puid pgid vpn transcoding vaapi version"],
    ["media", "Media & LAN", "lan loopback reach tv phone primary media server seerr admin"],
    ["arr", "Arr stacks", "holyarrs unarr scryer metadata tmdb primary stack"],
    ["proxies", "Proxies", "proxy clash direct assign named"],
  ]],
  ["Data", [
    ["backups", "Backups", "backup restore archive dry-run"],
    ["updates", "Updates", "update hold undo image version"],
  ]],
  ["System", [
    ["health", "Health", "doctor checks warnings failures"],
    ["danger", "Danger zone", "stop destroy delete remove"],
  ]],
];
function Settings({ d, act, say, reload, busy }) {
  const [cfg, setCfg] = useState(null);
  const [cfgErr, setCfgErr] = useState("");
  const [form, setForm] = useState(null);
  const [baseline, setBaseline] = useState(null);
  const [saving, setSaving] = useState(false);
  const [pane, setPane] = useState("general");
  const [query, setQuery] = useState("");
  const [reviewOpen, setReviewOpen] = useState(false);
  /* Backend plan preview: fetched on demand from GET /api/plan;
     a backend without it answers an error, shown in the review
     instead of pretending the local diff is the whole plan. */
  const [planState, setPlanState] = useState({ status: "idle", plan: null, error: "" });
  const previewPlan = async () => {
    setPlanState({ status: "loading", plan: null, error: "" });
    try {
      const p = await api("/api/plan");
      if (p && p.error) throw new Error(p.error);
      setPlanState({ status: "loaded", plan: p, error: "" });
    } catch (e) {
      setPlanState({ status: "unavailable", plan: null, error: e.message });
    }
  };
  const loadCfg = () => {
    setCfgErr("");
    api("/api/config").then(c => {
      if (c && c.error) throw new Error(c.error);
      setCfg(c);
      const enabledMedia = enabledMediaFromCfg(c);
      const primary = primaryFromCfg(c, enabledMedia);
      const f = {
        MEDIA_DIRECTORY: c.MEDIA_DIRECTORY ?? "",
        /* Canonical media set + primary round-trip untouched:
           Services owns those choices, Settings only reads them. */
        MEDIA_SERVERS_ENABLED: enabledMedia.size
          ? MEDIA_NAMES.filter(n => enabledMedia.has(n)).join(",") : "none",
        PRIMARY_MEDIA_SERVER: primary || "",
        MEDIA_VAAPI: vaapiFromCfg(c),
        TZ: c.TZ ?? "",
        PUID: c.PUID ?? "",
        PGID: c.PGID ?? "",
        NYAMS_DASHBOARD_HOST: c.NYAMS_DASHBOARD_HOST ?? "",
        NYAMS_DASHBOARD_PORT: c.NYAMS_DASHBOARD_PORT ?? "",
        USE_VPN: !!c.USE_VPN,
        LAN_SERVICES: c.LAN_SERVICES ?? "",
        PROXIES: "",
        SERVICE_PROXIES: c.SERVICE_PROXIES ?? "",
        HOLYARRS_ENABLED: !!c.HOLYARRS_ENABLED, UNARR_ENABLED: !!c.UNARR_ENABLED,
        SCRYER_ENABLED: !!c.SCRYER_ENABLED, PRIMARY_ARR_STACK: c.PRIMARY_ARR_STACK ?? "arr",
        HOLYARRS_METADATA_MODE: c.HOLYARRS_METADATA_MODE ?? "own", HOLYARRS_TMDB_TOKEN: "",
        SCRYER_SMG_ACK: !!c.SCRYER_SMG_ACK,
        NYAMS_ADMIN_PASSWORD: "",
        QBITTORRENT_PASSWORD: "",
      };
      setForm(f);
      setBaseline(JSON.stringify(f));
    }).catch(e => setCfgErr(e.message));
  };
  useEffect(loadCfg, []);
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));
  const lanDefaults = () => [...enabledMediaFromCfg(form || {}),
    ...(cfg?.SEERR_ENABLED ? ["seerr"] : [])];
  const lanSet = () => lanSetFromRaw(form?.LAN_SERVICES, lanDefaults());
  const setLan = (svc, on) => {
    const cur = lanSet();
    if (on) cur.add(svc); else cur.delete(svc);
    set("LAN_SERVICES", cur.size ? [...cur].join(",") : "none");
  };
  const proxyNames = () => {
    const typed = (form?.PROXIES || "").split(";").map(e => e.split("=")[0].trim().toLowerCase()).filter(Boolean);
    return [...new Set([...(cfg?._proxy_names || []), ...typed])];
  };
  const serviceProxy = svc => parseServiceProxies(form?.SERVICE_PROXIES)[svc] || "";
  const setServiceProxy = (svc, name) => {
    const cur = parseServiceProxies(form?.SERVICE_PROXIES);
    if (name) cur[svc] = name; else delete cur[svc];
    set("SERVICE_PROXIES", Object.entries(cur).map(([k, v]) => `${k}=${v}`).join(","));
  };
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
    if (!payload.PROXIES) delete payload.PROXIES; // blank = keep (secret)
    if (!payload.HOLYARRS_TMDB_TOKEN) delete payload.HOLYARRS_TMDB_TOKEN;
    setSaving(true);
    try {
      const saved = await api("/api/config", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      setCfg(saved);
      const clean = { ...form, NYAMS_ADMIN_PASSWORD: "", QBITTORRENT_PASSWORD: "",
        PROXIES: "", HOLYARRS_TMDB_TOKEN: "",
        MEDIA_SERVERS_ENABLED: saved.MEDIA_SERVERS_ENABLED ?? form.MEDIA_SERVERS_ENABLED,
        PRIMARY_MEDIA_SERVER: saved._primary_media_server ?? form.PRIMARY_MEDIA_SERVER,
        MEDIA_VAAPI: saved.MEDIA_VAAPI != null ? vaapiFromCfg(saved) : form.MEDIA_VAAPI };
      setForm(clean);
      setBaseline(JSON.stringify(clean));
      setReviewOpen(false);
      setPlanState({ status: "idle", plan: null, error: "" });
      say(saved._note || (apply ? "Configuration saved — applying it now."
                                 : "Configuration saved. Containers keep running as they are until you apply."));
      reload();
      if (apply) await act("apply");
    } catch (e) {
      say(`Save failed: ${e.message}`, true);
    } finally { setSaving(false); }
  };
  const discard = () => {
    if (baseline) setForm(JSON.parse(baseline));
    setReviewOpen(false);
    setPlanState({ status: "idle", plan: null, error: "" });
  };
  const catalogRows = form ? mergeCatalogMeta(mediaCatalogRows(form), d.services) : [];
  const enabledMedia = catalogRows.filter(r => r.enabled);
  const primaryMedia = catalogRows.find(r => r.primary);
  const ramWarn = mediaRamWarning(catalogRows, resourceView(d).hostMem);
  const portWarn = mediaPortWarning(catalogRows);
  const diff = form && baseline ? configDiff(baseline, form) : [];
  const plain = form && baseline ? plainDiff(baseline, form, lanDefaults()) : [];
  const dirty = diff.length > 0;
  const dirtyPanes = new Set(diff.map(c => PANE_FOR_KEY[c.key]).filter(Boolean));
  /* A config warning already in the fix queue or doctor list is not
     repeated here. */
  const announced = [...dedupeAttention(d.attention).flatMap(a => [a.title, a.detail, a.detailFull]),
    ...d.doctor.flatMap(c => [c.detail || c.label, c.detailFull, c.fix])].map(normText).filter(t => t.length > 12);
  const warnings = [...new Set([...(cfg?._warnings || []),
    ...(cfg?._enabled_set_warnings || []),
    ...(cfg?._enabled_set_error
      ? [`Enabled-set configuration is invalid: ${cfg._enabled_set_error}`] : [])])]
    .filter(w => { const n = normText(w);
      return !announced.some(t => t.includes(n) || n.includes(t)); });
  const configPane = ["general", "media", "arr", "proxies"].includes(pane);
  const healthBad = d.doctor.filter(c => c.sev === "bad" || c.sev === "warn").length;
  const q = query.trim().toLowerCase();
  const visiblePanes = SETTINGS_PANES.map(([group, items]) => [group,
    items.filter(([key, label, keys]) => !q
      || q.split(/\s+/).every(t =>
           `${group} ${label} ${keys}`.toLowerCase().includes(t)))])
    .filter(([, items]) => items.length);
  const res = resourceView(d);
  const primaryArr = (d.arrStacks || []).find(x => x.primary);
  const primaryArrTitle = primaryArr ? primaryArr.title
    : displayName(form?.PRIMARY_ARR_STACK || "arr");
  const svcEnabled = name => {
    const s = (d.services || []).find(x => x.name === name);
    return s ? !!s.enabled : null;
  };
  const lanRow = (name, title, desc, chip) => html`<${SettingRow} key=${name}
    title=${html`<span>${title}${chip && html` <span class="chip pri">${chip}</span>`}</span>`}
    desc=${desc}>
    <${Seg} label=${`${title} reachability`} value=${lanSet().has(name) ? "lan" : "loopback"}
      options=${[["loopback", "Loopback"], ["lan", "On the LAN"]]}
      onChange=${v => setLan(name, v === "lan")}/>
  </${SettingRow}>`;
  const adminLan = [["sonarr", "Sonarr", "TV library admin"],
    ["radarr", "Radarr", "Movie library admin"], ["lidarr", "Lidarr", "Music library admin"],
    ["bazarr", "Bazarr", "Subtitles admin"], ["prowlarr", "Prowlarr", "Indexers admin"],
    ["qbittorrent", "qBittorrent", "Downloader admin"], ["sabnzbd", "SABnzbd", "Downloader admin"],
    ["flaresolverr", "FlareSolverr", "Indexer helper admin"]]
    .filter(([name]) => svcEnabled(name) !== false || lanSet().has(name));
  const textInput = (id, value, onInput, extra = {}) => html`<input id=${id}
    class="s-input" type=${extra.type || "text"} value=${value}
    placeholder=${extra.placeholder || null} autocomplete=${extra.autocomplete || "off"}
    min=${extra.min ?? null} max=${extra.max ?? null}
    onInput=${e => onInput(e.target.value)}/>`;
  return html`<h1 tabindex="-1">Settings</h1>
  <p class="sub">Turning services on or off and choosing primaries happens in <a href="#/services">Services</a>. Here you configure how the stack runs.</p>
  <div class="settings-layout">
  <div class="settings-nav" role="group" aria-label="Settings sections">
    <input class="settings-search" type="search" placeholder="Search settings…"
      aria-label="Search settings" value=${query}
      onInput=${e => setQuery(e.target.value)}
      onKeyDown=${e => { if (e.key === "Enter" && visiblePanes.length)
        setPane(visiblePanes[0][1][0][0]); }}/>
    ${visiblePanes.map(([group, items]) => html`<div key=${group} class="settings-group">
      <h3>${group}</h3>
      ${items.map(([key, label]) => html`<button key=${key} type="button"
        class="settings-nav-item ${pane === key ? "selected" : ""} ${key === "danger" ? "danger" : ""}"
        aria-current=${pane === key ? "page" : null}
        aria-label=${dirtyPanes.has(key) ? `${label} (unsaved changes)` : null}
        onClick=${() => setPane(key)}><span>${label}</span>
        ${key === "health" && healthBad ? html`<span class="badge warn">${healthBad}</span>` : ""}
        ${dirtyPanes.has(key) && html`<span class="dirty-dot" aria-hidden="true"></span>`}
      </button>`)}
    </div>`)}
    ${q && !visiblePanes.length && html`<p class="desc">No settings match “${query}”.</p>`}
  </div>
  <div class="settings-pane">
  ${reviewOpen && dirty && html`<${PlanPreview} diff=${diff}
    plan=${planState.status === "loaded" ? planState.plan : planFromState(d, cfg)}
    planState=${planState} onPreview=${previewPlan}
    onApply=${() => save(true)} onBack=${() => setReviewOpen(false)}
    onDiscard=${discard} busy=${busy} saving=${saving}/>`}
  ${configPane && cfgErr && html`<p class="err-banner" role="alert">Could not load configuration: ${cfgErr}
    <button class="btn small" onClick=${loadCfg}>Retry</button></p>`}
  ${configPane && !cfg && !cfgErr && html`<p class="desc" role="status">Loading configuration…</p>`}
  ${cfg && form && pane === "general" && html`<div>
    ${warnings.length > 0 && html`<${SettingCard} title="Warnings"
      desc="Configuration problems Nyams found. Fix them, then apply."
      foot=${html`<span>Warnings clear after the fix is applied and checks run again.</span>`}>
      ${warnings.map(w => html`<${SettingRow} key=${w} title=${plainDetail(w)}/>`)}
    </${SettingCard}>`}
    <${SettingCard} title="Library paths"
      desc="Where your media lives. Changing the folder re-points every service; files are never moved."
      foot=${html`<span>Applying recreates containers with the new folder mounted.</span>`}>
      <${SettingRow} id="cfg-media" title="Media folder"
        desc="Series, anime, movies and downloads under one root, so imports hardlink instead of copying.">
        ${textInput("cfg-media", form.MEDIA_DIRECTORY, v => set("MEDIA_DIRECTORY", v))}
      </${SettingRow}>
      <${SettingRow} title="Disk"
        desc=${res.diskUsedPercent != null
          ? `${res.diskUsedPercent}% used · ${fmtBytes(res.diskFreeBytes)} free. Downloads and trials need space first.`
          : "Disk use is not reported right now."}>
        ${res.diskUsedPercent != null && html`<span class="s-meter-wrap">
          <span class="meter" role="img" aria-label=${`Disk ${res.diskUsedPercent} percent full`}>
            <i class=${res.diskUsedPercent >= 85 ? "hot" : ""} style=${`width:${Math.min(100, res.diskUsedPercent)}%`}></i></span>
          <span class="chip ${res.diskUsedPercent >= 85 ? "warn" : ""}">${res.diskUsedPercent}% used</span></span>`}
      </${SettingRow}>
    </${SettingCard}>
    <${SettingCard} title="Dashboard"
      desc=${`This page, at http://${cfg.NYAMS_DASHBOARD_HOST}:${cfg.NYAMS_DASHBOARD_PORT}/ · Nyams ${d.version} · ${cfg.NYAMS_ADMIN_PASSWORD_SET ? "password set" : "no password set"}.`}
      foot=${html`<span>Host or port changes move the dashboard when you apply. You will need the new address to sign in again.</span>`}>
      <${SettingRow} id="cfg-host" title="Host"
        desc="127.0.0.1 keeps the dashboard reachable only from this PC.">
        ${textInput("cfg-host", form.NYAMS_DASHBOARD_HOST, v => set("NYAMS_DASHBOARD_HOST", v))}
      </${SettingRow}>
      <${SettingRow} id="cfg-port" title="Port" desc="Fixed port, no random hash in the URL.">
        ${textInput("cfg-port", form.NYAMS_DASHBOARD_PORT, v => set("NYAMS_DASHBOARD_PORT", v),
          { type: "number", min: 1, max: 65535 })}
      </${SettingRow}>
      <${SettingRow} id="cfg-password" title="Admin password"
        desc="Leave blank to keep the current password. Changing it signs out other sessions.">
        ${textInput("cfg-password", form.NYAMS_ADMIN_PASSWORD,
          v => set("NYAMS_ADMIN_PASSWORD", v),
          { type: "password", autocomplete: "new-password", placeholder: "Blank = keep current" })}
      </${SettingRow}>
      <${SettingRow} id="cfg-qbit-password" title="qBittorrent password"
        desc=${cfg.QBITTORRENT_PASSWORD_SET
          ? "Set. Leave blank to keep it; Nyams uses it to wire the download client."
          : "Not set. Nyams needs it to wire qBittorrent into the Arr apps."}>
        ${textInput("cfg-qbit-password", form.QBITTORRENT_PASSWORD,
          v => set("QBITTORRENT_PASSWORD", v),
          { type: "password", autocomplete: "new-password", placeholder: "Blank = keep current" })}
      </${SettingRow}>
    </${SettingCard}>
    <${SettingCard} title="Playback and downloads"
      desc="How transcoding and downloading behave."
      foot=${html`<span>Applying recreates the media and download containers with these settings.</span>`}>
      <${SettingRow} id="cfg-vaapi" title="Hardware transcoding (VAAPI)"
        desc="Auto uses the iGPU (/dev/dri) when present. Also turn on VAAPI in the media server's playback settings.">
        <select id="cfg-vaapi" class="s-input" value=${form.MEDIA_VAAPI}
          onChange=${e => set("MEDIA_VAAPI", e.target.value)}>
          <option value="auto">Auto — use the iGPU when present</option>
          <option value="on">On — always pass /dev/dri through</option>
          <option value="off">Off — CPU transcoding</option></select>
      </${SettingRow}>
      <${SettingRow} title="Downloads through VPN"
        desc="Routes download traffic through gluetun. Off means downloads use your normal connection.">
        <${Switch} label="Downloads through VPN" checked=${form.USE_VPN}
          onChange=${v => set("USE_VPN", v)}/>
      </${SettingRow}>
    </${SettingCard}>
    <${SettingCard} title="System"
      desc="Timezone and file ownership for every container."
      foot=${html`<span>Applying recreates containers so schedules and file ownership match.</span>`}>
      <${SettingRow} id="cfg-tz" title="Timezone"
        desc="Schedules, quota resets and timestamps use this timezone.">
        ${textInput("cfg-tz", form.TZ, v => set("TZ", v), { placeholder: "e.g. Europe/Berlin" })}
      </${SettingRow}>
      <${SettingRow} id="cfg-puid" title="PUID" desc="User id containers run as, so files they write belong to you.">
        ${textInput("cfg-puid", form.PUID, v => set("PUID", v), { type: "number", min: 0 })}
      </${SettingRow}>
      <${SettingRow} id="cfg-pgid" title="PGID" desc="Group id containers run as.">
        ${textInput("cfg-pgid", form.PGID, v => set("PGID", v), { type: "number", min: 0 })}
      </${SettingRow}>
    </${SettingCard}>
  </div>`}
  ${cfg && form && pane === "media" && html`<div>
    <p class="s-note">${primaryMedia
      ? html`<strong>${primaryMedia.title} is your primary media server</strong> — Seerr requests and Bazarr follow it. Change that in <a href="#/services">Services</a>.`
      : html`<strong>No primary media server yet.</strong> Turn one on and make it primary in <a href="#/services">Services</a> so Seerr and Bazarr know where to send requests.`}</p>
    ${ramWarn && html`<p class="ram-warn" role="alert">${ramWarn}</p>`}
    ${portWarn && html`<p class="desc port-warn" role="status">${portWarn}</p>`}
    <${SettingCard} title="Who can reach each service"
      desc="On the LAN means TVs and phones on your network can open it, over plain HTTP. Loopback means only this PC."
      foot=${html`<span>Applying recreates containers on the new bind. Nothing restarts until you apply.</span>`}>
      ${enabledMedia.length
        ? enabledMedia.map(r => lanRow(r.name, r.title,
            `${r.description} · port ${(d.services.find(x => x.name === r.name) || {}).port || r.port} · ~${r.ramMb} MB RAM idle (estimate)`,
            r.primary ? "Primary" : ""))
        : html`<${SettingRow} title="No media server is on"
            desc="Turn one on in Services, then choose who can reach it here.">
            <a class="btn small" href="#/services">Open Services</a></${SettingRow}>`}
      ${(cfg.SEERR_ENABLED || svcEnabled("seerr") || lanSet().has("seerr"))
        && lanRow("seerr", "Seerr", `Requests land in ${primaryArrTitle}.`, "")}
    </${SettingCard}>
    <${SettingCard} title="Admin apps"
      desc="Admin apps can change your library and downloads, so they stay loopback unless you put them on the LAN."
      foot=${html`<span>Anyone on your network who can open an admin app can use it. Keep them loopback unless you need them elsewhere.</span>`}>
      ${adminLan.length
        ? adminLan.map(([name, title, desc]) => lanRow(name, title,
            svcEnabled(name) === false ? `${desc} · currently off` : desc, ""))
        : html`<${SettingRow} title="No admin apps are on"
            desc="Turn an Arr stack on in Services, then choose who can reach its apps here."/>`}
    </${SettingCard}>
  </div>`}
  ${cfg && form && pane === "arr" && html`<div>
    <p class="s-note"><strong>${primaryArrTitle} is the primary Arr stack</strong> — new wiring targets it. Turn stacks on or off and change the primary in <a href="#/services">Services</a>.</p>
    <${SettingCard} title="Arr stacks"
      desc="One stack is primary. Trials run side-by-side with a fresh empty library; the previous primary stays as fallback with its data kept."
      foot=${html`<span>Switching primary in Services re-wires Seerr, Bazarr and the download client. Nothing is copied between stacks.</span>
        <span class="s-sp"></span><a class="btn small" href="#/services">Open Services</a>`}>
      ${(d.arrStacks || []).length
        ? d.arrStacks.map(stack => html`<${SettingRow} key=${stack.id}
            title=${html`<span>${stack.title}${stack.primary && html` <span class="chip pri">Primary</span>`}</span>`}
            desc=${`${stack.enabled ? `${stack.running}/${(stack.members || []).length} running` : "Off (data kept)"} · ${stack.configPresent ? "config/data on disk" : "no config/data yet"} · ${stack.migration}`}/>` )
        : html`<${SettingRow} title=${primaryArrTitle} desc="Primary Arr stack."/>`}
    </${SettingCard}>
    <${SettingCard} title="Metadata"
      desc="Where titles are looked up."
      foot=${html`<span>Applying recreates the Arr containers so lookups use the new source.</span>`}>
      <${SettingRow} title="HolyArrs source"
        desc="Your own TMDB key talks to TMDB directly. Hosted routes lookups through the author's server.">
        <${Seg} label="HolyArrs metadata source"
          value=${form.HOLYARRS_METADATA_MODE === "full" ? "full" : "own"}
          options=${[["own", "Own key"], ["full", "Hosted"]]}
          onChange=${v => set("HOLYARRS_METADATA_MODE", v)}/>
      </${SettingRow}>
      <${SettingRow} id="cfg-tmdb" title="HolyArrs TMDB token"
        desc=${cfg.HOLYARRS_TMDB_TOKEN_SET
          ? "Set. Leave blank to keep it."
          : "Not set. Own-key mode needs your TMDB token to look titles up."}>
        ${textInput("cfg-tmdb", form.HOLYARRS_TMDB_TOKEN,
          v => set("HOLYARRS_TMDB_TOKEN", v),
          { type: "password", placeholder: "Blank = keep current" })}
      </${SettingRow}>
      <${SettingRow} title="Scryer hosted metadata"
        desc="Scryer has no own-key mode: lookups go to its hosted metadata gateway. On means you accept that.">
        <${Switch} label="Scryer hosted metadata accepted" checked=${form.SCRYER_SMG_ACK}
          onChange=${v => set("SCRYER_SMG_ACK", v)}/>
      </${SettingRow}>
    </${SettingCard}>
  </div>`}
  ${cfg && form && pane === "proxies" && html`<div>
    <${SettingCard} title="Proxies"
      desc="Named proxies you can assign per service. A loopback proxy (for example http://127.0.0.1:7897) means your host proxy and is rewritten for containers."
      foot=${html`<span>Local, LAN and container traffic always bypasses proxies. Applying recreates containers with the new routing.</span>`}>
      <${SettingRow} id="cfg-proxies" title="Named proxies"
        desc=${cfg.PROXIES_SET
          ? `Saved: ${(cfg._proxy_names || []).join(", ") || "yes"}. Leave blank to keep them; typing replaces the whole list.`
          : "Format: name=url; name2=socks5://user:pass@host:port"}>
        ${textInput("cfg-proxies", form.PROXIES, v => set("PROXIES", v),
          { type: "password", placeholder: "main=http://127.0.0.1:7897" })}
      </${SettingRow}>
      <${SettingRow} title="Assigned"
        desc=${(() => { const assigned = Object.keys(parseServiceProxies(form.SERVICE_PROXIES));
          return assigned.length
            ? `${assigned.length} service${assigned.length === 1 ? "" : "s"} use a proxy; the rest connect directly.`
            : "Every service connects directly."; })()}/>
    </${SettingCard}>
    <${SettingCard} title="Assignment"
      desc="Choose a proxy per service. Direct means no proxy."
      foot=${html`<span>A service only uses its proxy for outside traffic. Indexers and downloads follow the assignment you pick here.</span>`}>
      ${[["jellyfin","Jellyfin"],["ferrofin","Ferrofin"],["seerr","Seerr"],["sonarr","Sonarr"],["radarr","Radarr"],["lidarr","Lidarr"],["bazarr","Bazarr"],["prowlarr","Prowlarr"],["qbittorrent","qBittorrent"],["sabnzbd","SABnzbd"],["flaresolverr","FlareSolverr"],["holyarrs","HolyArrs"],["unarr","Unarr"],["scryer","Scryer"]].map(([svc,label]) => html`
        <${SettingRow} key=${svc} id=${`cfg-proxy-${svc}`} title=${label}
          desc=${serviceProxy(svc) ? `Outside traffic goes through ${serviceProxy(svc)}.` : "Connects directly."}>
          <select id=${`cfg-proxy-${svc}`} class="s-input s-select" value=${serviceProxy(svc)}
            onChange=${e => setServiceProxy(svc, e.target.value)}>
            <option value="">Direct (no proxy)</option>
            ${proxyNames().map(n => html`<option key=${n} value=${n}>${n}</option>`)}
          </select>
        </${SettingRow}>`)}
    </${SettingCard}>
  </div>`}
  ${pane === "backups" && html`<${BackupsPanel} d=${d} act=${act} busy=${busy}/>`}
  ${pane === "updates" && html`<${UpdatesPanel} d=${d} act=${act} busy=${busy}/>`}
  ${pane === "health" && html`<${SettingCard} title="Doctor"
    desc=${d.doctor.length
      ? `${doctorCounts(d.doctor).pass} pass · ${doctorCounts(d.doctor).warn} warn · ${doctorCounts(d.doctor).fail} fail.`
      : "No health checks reported yet."}
    foot=${html`<span>Each failed or warning check lists its fix. Run <code>nyams doctor</code> in a terminal to check again.</span>`}>
    ${d.doctor.length ? html`<${DoctorList} doctor=${d.doctor}/>`
      : html`<${SettingRow} title="Nothing to report"
          desc="Checks run when the stack starts and when you apply changes."/>`}
  </${SettingCard}>`}
  ${pane === "danger" && html`<${SettingCard} title="Danger zone" danger=${true}
    desc="Destroying deletes the stored configuration and container data. Media files are never deleted."
    foot=${html`<span>Destroying cannot be undone. Back up first if you might want this configuration back.</span>`}>
    <${SettingRow} title="Destroy the stack"
      desc="Deletes the stored configuration and container data. You type the stack name to confirm. Media files are never deleted.">
      <button class="btn danger" disabled=${busy} onClick=${() => act("destroy")}>Destroy stack…</button>
    </${SettingRow}>
  </${SettingCard}>`}
  </div></div>
  ${dirty && !reviewOpen && html`<div class="pending-bar" role="status" aria-label="Unsaved changes">
    <div class="pending-what">
      <strong>${plain.length} unsaved change${plain.length === 1 ? "" : "s"}</strong>
      <span>${plain.join(" · ")}</span>
    </div>
    <button class="btn" disabled=${busy || saving} onClick=${discard}>Discard</button>
    <button class="btn" disabled=${busy || saving} onClick=${() => save(false)}>
      ${saving ? "Saving…" : "Save only"}</button>
    <button class="btn primary" disabled=${busy || saving}
      onClick=${() => setReviewOpen(true)}>Review & apply</button>
  </div>`}`;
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
    return html`<li key=${key} class="fix-card ${c.sev}">
    <span class="sev ${c.sev}">${SEV_LABEL[c.sev] || "Warn"}</span>
    <div class="what"><strong id=${detailId} class="queue-detail">${showSection && c.section ? `${c.section}: ` : ""}${view.text}</strong>
    ${showFix && c.fix && html`<p class="doc-fix">Fix: ${plainDetail(c.fix)}</p>`}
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
  /* Accessible name starts with the exact visible text (label +
     count badge) so voice control / axe label-content-name match. */
  const navLabel = k => k === "overview" && warn > 0
      ? `Overview ${warn} need${warn > 1 ? "" : "s"} attention`
    : k === "services" ? `Services ${d.services.length} total` : null;
  return html`<aside class="side">
    <div class="brand"><span class="mark" aria-hidden="true">N</span>Nyams<small>media stack manager</small></div>
    <nav aria-label="Main">${routes.map(([k, label]) => html`
      <a key=${k} href=${`#/${k}`} aria-current=${route === k ? "page" : null} aria-label=${navLabel(k)}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${ICONS[k]}/></svg><span class="nav-label">${label}${k === "overview" && warn > 0 ? html` <span class="badge warn">${warn}</span>` : ""}${k === "services" ? html` <span class="badge">${d.services.length}</span>` : ""}</span></a>`)}</nav>
    <div class="side-foot">
      <div class="side-status"><strong>${d.summary.runningEnabled} of ${d.summary.enabled} enabled running</strong>
        <span class="side-host">${location.host} · Nyams ${d.version}</span></div>
      <div class="side-actions">
        <div class="theme-switch" role="group" aria-label="Theme">
          ${THEMES.map(([k, label]) => html`<button key=${k} aria-pressed=${themeName === k}
            aria-label=${`${label} theme${themeName === k ? " (current)" : ` — switch to ${label.toLowerCase()}`}`}
            onClick=${() => theme(k)}>${label}</button>`)}
        </div>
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
      <button class="toast-x" onClick=${close}><span aria-hidden="true">×</span><span class="sr-only">Dismiss notification</span></button></div>`}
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
    normalizeTheme(document.documentElement.dataset.theme));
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

  const queued = (label, resp) => {
    if (resp && resp.position > 0) {
      const ahead = (resp.running || []).join(", ");
      say(`${label} queued behind ${ahead || "the running operation"} — it will run automatically, result in Activity.`);
    } else if (resp && resp.deduped) {
      say(`${label} is already queued — result in Activity.`);
    } else {
      say(`${label} started — the real result lands in Activity.`);
    }
    refreshSoon();
  };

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
    if (kind === "update-undo") {
      /* Undoing an update recreates the container on the previous
         image — typed confirm, like restore/destroy. */
      setManage(null);
      setConfirmText("");
      setConfirmErr("");
      setConfirmFile("");
      const view = updateView(obj);
      setConfirm({ kind, service: obj?.name, expected: "undo",
        action: explicitAction(obj?.undoAction || obj?.actions?.undo),
        title: `Undo last update of ${obj?.title || obj?.name || "this service"}?`,
        body: `This recreates ${obj?.title || obj?.name || "the service"} on the previous image${view.undoFrom ? ` (${view.undoFrom})` : ""}${view.undoTo ? ` instead of ${view.undoTo}` : ""}. Config and media are kept; the service restarts.`,
        confirmLabel: "Undo update" });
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
    let queuedResp = null;
    try {
      const svc = obj && obj.name ? obj.name : undefined;
      const target = obj && obj.title ? obj.title : "stack";
      switch (kind) {
        case "start": case "restart": case "stop": case "update":
          queuedResp = await postAction({ kind, service: svc });
          setManage(null); /* close dialog so the result is visible, not stale */
          queued(`${kind[0].toUpperCase() + kind.slice(1)} ${target}`, queuedResp);
          break;
        case "apply": /* saved configuration: regenerate + up + reconcile */
          queuedResp = await postAction({ kind: "configure" });
          queued("Apply configuration", queuedResp);
          break;
        case "backup":
          queuedResp = await postAction({ kind: "backup" });
          queued("Backup", queuedResp);
          break;
        case "cancel-operation":
          queuedResp = await postAction(opActionPayload(obj, "cancel"));
          queued(`Cancel queued operation: ${obj.label}`, queuedResp);
          break;
        case "retry-operation":
          queuedResp = await postAction(opActionPayload(obj, "retry"));
          queued(`Retry operation: ${obj.label}`, queuedResp);
          break;
        case "restore-dry-run": {
          const explicit = explicitAction(obj?.raw?.dryRunAction || obj?.raw?.actions?.dryRun);
          queuedResp = await postAction(explicit || { kind: "restore-dry-run", file: obj.file });
          say(`Restore dry-run for ${obj.file} started — it overwrites nothing; the result lands in Activity.`);
          refreshSoon();
          break;
        }
        case "update-hold": {
          const held = updateView(obj).held === true;
          const explicit = explicitAction(obj?.holdAction || obj?.actions?.hold);
          queuedResp = await postAction(explicit
            || { kind: "update-hold", service: svc, enabled: !held });
          queued(`${held ? "Release update hold on" : "Hold updates for"} ${target}`, queuedResp);
          break;
        }
        case "toggle":
          queuedResp = await postAction({ kind: "toggle", service: svc, enabled: !obj.enabled });
          queued(`${obj.enabled ? "Disable" : "Enable"} ${target}`, queuedResp);
          break;
        case "arr-trial":
          queuedResp = await postAction({ kind: "arr-trial", service: obj.id });
          queued(`Try ${obj.title} side-by-side`, queuedResp);
          break;
        case "arr-primary":
          queuedResp = await postAction({ kind: "arr-primary", service: obj.id });
          queued(`Make ${obj.title} the primary Arr stack`, queuedResp);
          break;
        case "primary":
          queuedResp = await postAction({ kind: "primary", service: svc });
          queued(`Make ${target} primary`, queuedResp);
          break;
        case "lan":
          queuedResp = await postAction({ kind: "lan", service: svc, enabled: !obj.lan });
          queued(`${target} LAN ${obj.lan ? "off (loopback only)" : "on"}`, queuedResp);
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
            queuedResp = await postAction({ kind: "toggle", service: "watchtower", enabled: false });
            queued("Disable Watchtower", queuedResp);
          } else if (fix === "Re-save configuration") {
            const saved = await api("/api/config", {
              method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
            });
            queuedResp = await postAction({ kind: "configure" });
            say(`${saved._note ? saved._note + " " : "Configuration re-saved. "}Applying it — result in Activity.`);
            refreshSoon();
          } else if (fix === "Edit configuration") {
            location.href = "/configure#/settings";
          } else if (fix === "Sync indexers") {
            queuedResp = await postAction({ kind: "configure" });
            queued("Indexer sync (reconcile on apply)", queuedResp);
          } else if (fix === "Review storage") {
            location.hash = "#/settings";
            say("Media folder is in Settings — free space or move it, then Review & apply.");
          } else if (fix === "Run nyams doctor") {
            location.hash = "#/settings";
            say("Doctor results are in Settings under Health; `nyams doctor` in a terminal checks again.");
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
    let queuedResp = null;
    setConfirmErr("");
    try {
      queuedResp = await postAction(confirmPayload(confirm, confirmText.trim(), file));
      const label = confirm.kind === "destroy"
        ? `Destroy ${confirm.service || "stack"}`
        : confirm.kind === "update-undo"
          ? `Undo update of ${confirm.service || "service"}`
        : confirm.kind === "podman-migrate"
          ? "Repair Podman (podman system migrate + start stack)"
          : `Restore ${file}`;
      setConfirm(null);
      queued(label, queuedResp); /* toast + refreshSoon job polling, as usual */
    } catch (e) {
      setConfirmErr(e.message); /* stay open with the server's own error */
    } finally { setBusy(false); }
  };

  const theme = (choice) => {
    const next = normalizeTheme(choice);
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
            <p class="desc">The Nyams API did not answer, so your stack state is unknown. Check that nyams is running, then retry.</p>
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
    ${route === "connections" && html`<${Connections} d=${d}/>`}
    ${route === "activity" && html`<${Activity} d=${d} act=${act} busy=${busy}/>`}
    ${route === "settings" && html`<${Settings} d=${d} act=${act} say=${say} reload=${load} busy=${busy}/>`}
  <${Toast} toast=${toast} close=${() => setToast(null)}/>
  ${manageSvc && html`<dialog ref=${dlg} aria-labelledby="manage-title" onClose=${() => setManage(null)}>
    <h2 id="manage-title">Manage ${manageSvc.title}</h2>
    <p class="desc">${manageSvc.description || ""}</p>
    <dl class="kv"><dt>Status</dt><dd>${statusView(manageSvc, !!d.engineError).label}${manageSvc.enabled ? "" : " — off, data kept"}</dd>
    <dt>Role</dt><dd>${(manageSvc.primary || manageSvc.isPrimary) ? "Primary" : (ROLE_LABEL[manageSvc.role] || "—")}</dd>
    <dt>Bind</dt><dd>${typeof manageSvc.lan === "boolean" ? (manageSvc.lan ? "LAN (plaintext HTTP)" : "Loopback only") : "—"}${manageSvc.port ? ` · port ${manageSvc.port}` : ""}</dd>
    <dt>Address</dt><dd>${manageSvc.url || "—"}</dd>
    <dt>Memory</dt><dd>${!d.engineError && manageSvc.state === "running" && Number.isFinite(manageSvc.memoryBytes) ? fmtBytes(manageSvc.memoryBytes) : "—"}</dd>
    <dt>Trust</dt><dd>${[gradeView(manageSvc)?.label, migrationView(manageSvc)?.label,
      updateView(manageSvc).held === true ? "Update held" : "",
      updateView(manageSvc).undoAvailable ? "Undo available" : ""].filter(Boolean).join(" · ") || "Not reported."}</dd>
    <dt>Wiring</dt><dd>Reconciled automatically on start — download client, mappings, indexers.</dd></dl>
    <div class="actions" style="margin-top:16px">
      <button class="btn" disabled=${busy} onClick=${() => act("restart", manageSvc)}>Restart ${manageSvc.title}</button>
      <button class="btn" disabled=${busy} onClick=${() => act("update", manageSvc)}>Update ${manageSvc.title}</button>
      ${updateView(manageSvc).held !== undefined && html`<button class="btn" disabled=${busy}
        aria-pressed=${updateView(manageSvc).held}
        onClick=${() => act("update-hold", manageSvc)}>${updateView(manageSvc).held ? "Release update hold" : "Hold updates"}</button>`}
      ${updateView(manageSvc).undoAvailable && html`<button class="btn" disabled=${busy}
        onClick=${() => act("update-undo", manageSvc)}>Undo update…</button>`}
      ${MEDIA_NAMES.includes(manageSvc.name) && manageSvc.enabled && !(manageSvc.primary || manageSvc.isPrimary) && html`<button class="btn" disabled=${busy} onClick=${() => act("primary", manageSvc)}>Make primary</button>`}
      ${typeof manageSvc.lan === "boolean" && html`<button class="btn" disabled=${busy} aria-pressed=${manageSvc.lan} onClick=${() => act("lan", manageSvc)}>${manageSvc.lan ? "LAN on" : "LAN off"}</button>`}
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

#!/usr/bin/env node
/* Nyams dashboard UI regression tests (no deps): node ui/app.test.mjs
 *
 * Loads ui/app.js in a vm with stubbed preact/htm/document, renders
 * components against fixtures, and asserts:
 *  1. A long podman error (unbroken path / URL / token) is collapsed
 *     in the fix queue (~3 lines / 180-char cap, Expand/Collapse to
 *     the full verbatim text), and the injected overflow guardrails
 *     cover every card/table/toast surface that can carry server
 *     text. This is a static layout assertion, not a layout engine:
 *     the rules asserted (overflow-wrap:anywhere + min-width:0 on
 *     grid/flex children) are what keep long tokens inside their
 *     card in a real browser.
 *  2. CPU/RAM render "—" (unknown), never 0% / 0 MB, when podman fails
 *     (engineError) or stats are missing — while a genuine sampled /
 *     idle zero still renders as zero.
 *  3. The exact post-reboot pause-process error fixture: collapsed in
 *     the queue, and cleared entirely once a fresh probe reports
 *     engineError gone (unrelated queue items stay).
 *  4. Stale/cached/age payload fields render age + "last checked"
 *     and are never presented as current; no fields -> no banner.
 *  5. Auto-reprobe: page load, visibilitychange back to visible and
 *     the 10s interval all fetch fresh state bypassing cache
 *     (cache:"no-store" + fresh=1 cache-bust); overlapping probes
 *     resolve latest-wins so a stale response cannot resurrect a
 *     cleared error.
 *  6. 0.2.8 wire contract: attention action:"podman-migrate" +
 *     confirm/confirmBody -> typed-confirm dialog, POST exactly
 *     {kind:"podman-migrate",confirm:"migrate"}; detail truncated
 *     240 + detailFull/expandable -> Expand verbatim (queue and
 *     doctor); generatedAt (unix s) + cacheAgeMs freshness;
 *     resources/machine nulls render unknown, never zero.
 *  7. The generated page (crates/dashboard/build.rs inlines the ui/
 *     sources into gitignored ui/dist/index.html) embeds app.js
 *     verbatim, keeps the {{NONCE}} / {{CSRF}} placeholders, and —
 *     when ui/dist/index.html exists on disk — matches it exactly.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const appJs = readFileSync(join(here, "app.js"), "utf8");

let failures = 0;
const check = (name, ok, extra = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : ` — ${extra}`}`);
  if (!ok) failures++;
};

/* ---- load app.js with stubs; capture the injected <style> ---- */
let injectedCss = "";
const effects = [];
const intervals = [];
const docListeners = {};
const fetchCalls = [];
let fetchPayload = { services: [], attention: [], jobs: [], doctor: [],
                     resources: {}, engineError: null };
const sandbox = {
  console,
  preact: { h: () => ({}), render: () => {} },
  preactHooks: {
    useState: v => [typeof v === "function" ? v() : v, () => {}],
    useEffect: fn => { effects.push(fn); },
    useRef: () => ({}),
  },
  htm: { bind: () => (strings, ...vals) => ({ strings: [...strings], vals }) },
  document: {
    createElement: () => ({ textContent: "" }),
    head: { appendChild: el => { injectedCss = el.textContent; } },
    getElementById: () => ({}),
    documentElement: { dataset: {} },
    hidden: false,
    visibilityState: "visible",
    addEventListener: (name, fn) => { docListeners[name] = fn; },
    removeEventListener: name => { delete docListeners[name]; },
  },
  location: { hash: "", pathname: "/", host: "127.0.0.1:8765" },
  addEventListener: () => {},
  removeEventListener: () => {},
  fetch: async (url, options) => {
    fetchCalls.push({ url, options });
    return { status: 200, ok: true, text: async () => JSON.stringify(fetchPayload) };
  },
  setInterval: (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; },
  clearInterval: () => {},
  setTimeout, clearTimeout,
};
vm.createContext(sandbox);
vm.runInContext(appJs, sandbox, { filename: "app.js" });

/* Flatten a stubbed htm tree (strings + interpolated values) to text. */
const flatten = node => {
  if (node == null || typeof node === "boolean" || typeof node === "function") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(flatten).join(" ");
  if (typeof node === "object")
    return [...(node.strings || []), ...(node.vals || [])].map(flatten).join(" ");
  return "";
};
const render = (fn, props) => flatten(fn(props)).replace(/width:[\d.]+%/g, "");

/* ---- 1. long podman error fixture: queue + overflow guardrails ---- */
const longPath = "/run/user/1000/" + "verylongsegment/".repeat(30) + "podman.sock";
const longUrl = "https://example.invalid/" + "a".repeat(300);
const longToken = "x".repeat(400);
const podmanError =
  `Error: unable to connect to Podman socket: dial unix ${longPath}: ` +
  `connect: no such file or directory (see ${longUrl}) token=${longToken}`;

const longDetail = `${podmanError} Service states below may be stale or unknown.`;
const queueText = render(sandbox.FixQueue, {
  d: { attention: [{ sev: "bad", title: "Podman is not responding",
                     detail: longDetail, fix: "Run nyams doctor" }] },
  act: () => {}, busy: false,
});
check("queue collapses the long podman error (tail not rendered)",
      !queueText.includes(longPath) && !queueText.includes(longToken) &&
      queueText.includes("queue-detail") && queueText.includes("collapsed"));
check("collapsed queue offers Expand with aria-expanded/controls",
      queueText.includes("Expand") && queueText.includes("aria-expanded") &&
      queueText.includes("aria-controls") && queueText.includes("queue-detail-0"));
check("queue text container is the min-width:0 hook", queueText.includes("queue-text"));
const collapsedView = sandbox.queueDetailView(longDetail, false);
const expandedView = sandbox.queueDetailView(longDetail, true);
check("collapsed detail is char-capped with ellipsis",
      collapsedView.truncated && collapsedView.text.length <= 181 &&
      collapsedView.text.endsWith("…"), collapsedView.text);
check("expanded detail is the full error verbatim",
      expandedView.text === longDetail && expandedView.text.includes(longToken));
check("short detail renders whole, no truncation",
      !sandbox.queueDetailView("Disk 90% full.", false).truncated &&
      sandbox.queueDetailView("Disk 90% full.", false).text === "Disk 90% full.");
check("Expand/Collapse toggle labels in source",
      appJs.includes('expanded ? "Collapse" : "Expand"'));

for (const [name, needle] of [
  ["queue title/detail wrap anywhere", ".queue strong,.queue p"],
  ["feed label/detail wrap anywhere", ".feed strong,.feed p"],
  ["activity op/detail wrap anywhere", ".act-op,.act-detail p"],
  ["hero verdict/detail wrap anywhere", ".hero h2,.hero p"],
  ["toast message wraps anywhere", ".toast span"],
  ["error banner wraps anywhere", ".err-banner"],
  ["dialog heading wraps anywhere", "dialog h2"],
  ["path/kv/doc-fix wrap anywhere", ".path,.kv dd,.doc-fix"],
  ["overflow-wrap:anywhere present", "overflow-wrap:anywhere"],
  ["queue/feed/hero text min-width:0", ".queue-text,.feed-text,.hero-text"],
  ["toast span can shrink beside dismiss", ".toast span{min-width:0;flex:1 1 auto}"],
  ["toast capped to viewport", ".toast{max-width:min(92vw,560px)}"],
  ["buttons cannot widen their card", ".btn{max-width:100%"],
  ["chips cannot widen the hero", ".chip{max-width:100%"],
  ["feed timestamp column can shrink/wrap", ".feed li{grid-template-columns:10px minmax(0,1fr) minmax(0,auto)}"],
  ["activity timestamp wraps", ".act-when{white-space:normal"],
  ["status pills wrap instead of cropping", ".act-row .sev,.pill{white-space:normal"],
  ["service ram/status/port min-width:0", ".svc-status,.svc-port"],
  ["gauge value can shrink/wrap", ".gauge b{min-width:0"],
  ["form grid fits narrow cards", "minmax(min(220px,100%),1fr)"],
  ["toolbar fields can shrink", ".toolbar .field{min-width:0}"],
  ["kv value column can shrink", ".kv{grid-template-columns:minmax(0,auto) minmax(0,1fr)}"],
  ["queue detail wraps anywhere", ".queue-detail{max-width:100%;overflow-wrap:anywhere}"],
  ["collapsed queue detail clamps to 3 lines", ".queue-detail.collapsed{display:-webkit-box;-webkit-line-clamp:3"],
  ["queue actions wrap inside card", ".queue-actions{display:flex;flex-wrap:wrap"],
  ["freshness banner wraps anywhere", ".freshness{overflow-wrap:anywhere"],
]) check(`css: ${name}`, injectedCss.includes(needle), `missing ${needle}`);

/* ---- 2. CPU/RAM unknown vs real zero ---- */
const svc = over => ({ name: "sonarr", title: "Sonarr", description: "TV",
  enabled: true, mode: "local", state: "running", port: 8989, url: null,
  cpuPercent: null, memoryBytes: null, ...over });
const state = over => sandbox.normalizeState({
  version: "0.2.8", mediaDirectory: "/media", services: [], attention: [],
  jobs: [], doctor: [],
  summary: { total: 0, running: 0, stopped: 0, external: 0 },
  resources: { cpuPercent: 0, memoryBytes: 0, hostMemoryBytes: 12e9,
               diskUsedPercent: null, diskFreeBytes: null },
  engineError: null, ...over,
});
const machine = d => render(sandbox.Machine, { d });
const hero = d => render(sandbox.Hero, { d, act: () => {}, busy: false,
  score: null, verdict: "Needs a fix", level: "bad",
  doc: { pass: 0, warn: 0, fail: 0, skip: 0, scored: 0 }, stoppedEnabled: 0 });

/* podman ps failed: backend sends resources 0/0 + engineError */
const down = state({ engineError: podmanError,
                     services: [svc({ state: "unknown" })] });
check("engineError: Machine shows — not 0%/0 MB",
      machine(down).includes("—") && !machine(down).includes("0%") && !/0\s*MB/.test(machine(down)),
      machine(down));
check("engineError: Hero RAM chip shows — not 0 MB",
      hero(down).includes("RAM") && hero(down).includes("—") &&
      hero(down).includes("12 GB") && !/0\s*MB/.test(hero(down)), hero(down));
check("engineError: aria labels say unknown",
      machine(down).includes("CPU unknown") && machine(down).includes("RAM unknown"));

/* stats missing for a running service: aggregate would understate */
const noStats = state({ services: [svc({})] });
check("running service without stats: Machine shows — not 0%/0 MB",
      !machine(noStats).includes("0%") && !/0\s*MB/.test(machine(noStats)), machine(noStats));

/* older payload shape: resources.available === false, null numbers */
const unavailable = state({ resources: { available: false, cpuPercent: null,
  memoryBytes: null, hostMemoryBytes: null, diskUsedPercent: null, diskFreeBytes: null } });
check("resources.available=false: Machine shows —",
      machine(unavailable).includes("—") && !machine(unavailable).includes("0%"));

/* genuine idle zero: engine up, nothing running */
const idle = state({ services: [svc({ state: "stopped", memoryBytes: 0 })] });
check("idle stack: real 0% / 0 MB still shown",
      machine(idle).includes("0%") && /0\s*MB/.test(machine(idle)), machine(idle));

/* per-service rows */
const card = (s, engineDown) => render(sandbox.ServiceCard,
  { s, act: () => {}, busy: false, hostBytes: 12e9, engineDown });
check("service row, engine down with 0/0 payload: —, no 0% CPU",
      card(svc({ state: "unknown", cpuPercent: 0, memoryBytes: 0 }), true).includes("—") &&
      !card(svc({ state: "unknown", cpuPercent: 0, memoryBytes: 0 }), true).includes("0% CPU"));
check("service row, stopped with memoryBytes 0: —, no 0 MB / 0% CPU",
      !/0\s*MB/.test(card(svc({ state: "stopped", cpuPercent: 0, memoryBytes: 0 }), false)) &&
      !card(svc({ state: "stopped", cpuPercent: 0, memoryBytes: 0 }), false).includes("0% CPU"));
check("service row, running sampled 0% CPU: real zero kept",
      card(svc({ cpuPercent: 0, memoryBytes: 5e8 }), false).includes("0% CPU"));
check("resourceView gates on engineError / missing stats / available",
      sandbox.resourceView(down).unknown && sandbox.resourceView(noStats).unknown &&
      sandbox.resourceView(unavailable).unknown && !sandbox.resourceView(idle).unknown);

/* no fake-zero render paths left in source */
check("no direct resources.cpuPercent/memoryBytes rendering left",
      !appJs.includes("fmtBytes(r.memoryBytes)") && !appJs.includes("r.cpuPercent !="));

/* ---- 3. exact post-reboot pause-process fixture ---- */
const pauseError = 'podman ps -a --filter label=io.podman.compose.project=nyams --format json failed (exit 125): Error: fatal error; invalid internal status, unable to create a new pause process: open /run/user/1000/containers/overlay-containers/5c7c5afe5adc890692d373ec3d9d8471ca3a28d3128517166b88362473455902/userdata/conmon.pid: no such file or directory. Try running "podman system migrate" and if that doesn\'t work reboot to recover Service states below may be stale or unknown.';
const pauseItem = { sev: "bad", title: "Podman is not responding",
                    detail: pauseError, fix: "Run nyams doctor" };
const pauseQueue = render(sandbox.FixQueue,
  { d: { attention: [pauseItem] }, act: () => {}, busy: false });
check("fixture: collapsed queue shows cause, hides path/migrate tail",
      pauseQueue.includes("podman ps -a") &&
      pauseQueue.includes("unable to create a new pause process") &&
      !pauseQueue.includes("conmon.pid") &&
      !pauseQueue.includes("podman system migrate") &&
      pauseQueue.includes("Expand"), pauseQueue);
check("fixture: expanded view is the exact 463-char text",
      pauseError.length === 463 &&
      sandbox.queueDetailView(pauseError, true).text === pauseError);
check("fixture: collapsed view capped well under full length",
      sandbox.queueDetailView(pauseError, false).text.length <= 181);

const diskItem = { sev: "warn", title: "Disk 90% full",
                   detail: "10 GB free.", fix: "Review storage" };
const watchtowerItem = { sev: "warn", title: "Watchtower holds the Podman socket",
                         detail: "Auto-updates with no rollback.", fix: "Disable Watchtower" };
const engineDownState = state({ engineError: pauseError,
  attention: [pauseItem, diskItem, watchtowerItem] });
check("engineError present: pause item stays in fix queue",
      engineDownState.attention.length === 3 &&
      engineDownState.attention[0].detail === pauseError);
const recoveredState = state({ engineError: null,
  attention: [pauseItem, diskItem, watchtowerItem] });
check("engineError gone: stale pause item cleared, others stay",
      recoveredState.attention.length === 2 &&
      recoveredState.attention.every(a => a.detail !== pauseError) &&
      recoveredState.attention.includes(diskItem) &&
      recoveredState.attention.includes(watchtowerItem),
      JSON.stringify(recoveredState.attention));
check("recovered queue renders no trace of the stale error",
      !render(sandbox.FixQueue, { d: recoveredState, act: () => {}, busy: false })
        .includes("pause process"));
check("only-engine queue clears to 'Nothing needs attention.'",
      render(sandbox.FixQueue,
        { d: state({ engineError: null, attention: [pauseItem] }),
          act: () => {}, busy: false }).includes("Nothing needs attention."));
check("isEngineAttention: pause/repair items yes, watchtower/disk no",
      sandbox.isEngineAttention(pauseItem) &&
      sandbox.isEngineAttention({ title: "Podman pause process is broken",
        detail: "x", action: "podman-migrate" }) &&
      !sandbox.isEngineAttention(watchtowerItem) &&
      !sandbox.isEngineAttention(diskItem));

/* ---- 4. stale/cached/age labelling ---- */
const NOW = Date.parse("2026-12-23T12:00:00Z");
const staleF = sandbox.stateFreshness(
  { stale: true, checkedAt: new Date(NOW - 120000).toISOString() }, NOW);
check("stale + checkedAt: age + last checked, not current",
      staleF.stale && staleF.ageSeconds === 120 &&
      staleF.label.includes("Stale state") &&
      staleF.label.includes("last checked") &&
      staleF.label.includes("2m ago") &&
      staleF.label.includes("not current"), staleF.label);
check("stale banner renders the label as an alert",
      render(sandbox.FreshnessBanner,
        { d: { stale: true, checkedAt: NOW - 120000 }, now: NOW })
        .includes("last checked"));
const cachedF = sandbox.stateFreshness(
  { cached: true, ageSeconds: 5, _receivedAt: NOW - 5000 }, NOW);
check("cached + ageSeconds: age grows past receipt, may not be current",
      cachedF.cached && !cachedF.stale && cachedF.ageSeconds === 10 &&
      cachedF.label.includes("Cached state") &&
      cachedF.label.includes("last checked") &&
      cachedF.label.includes("10s ago") &&
      cachedF.label.includes("may not be current"), cachedF.label);
check("cached but old (60s) escalates to stale, not current",
      sandbox.stateFreshness(
        { cached: true, ageSeconds: 45, _receivedAt: NOW - 15000 }, NOW)
        .label.includes("Stale state"));
const nestedF = sandbox.stateFreshness(
  { freshness: { cached: true, ageMs: 30000 } }, NOW);
check("nested freshness{ cached, ageMs } honoured",
      nestedF.cached && nestedF.ageSeconds === 30 &&
      nestedF.label.includes("30s ago"), nestedF.label);
const freshF = sandbox.stateFreshness({ checkedAt: (NOW - 3000) / 1000 }, NOW);
check("bare fresh checkedAt (epoch s): last checked, neutral",
      freshF && !freshF.stale && !freshF.cached &&
      freshF.label.includes("last checked") &&
      freshF.label.includes("3s ago") &&
      !freshF.label.includes("not current"), freshF && freshF.label);
const oldAgeF = sandbox.stateFreshness({ ageSeconds: 3600 }, NOW);
check("age alone past poll window reads stale, never current",
      oldAgeF.stale && oldAgeF.label.includes("1h ago") &&
      oldAgeF.label.includes("not current"), oldAgeF.label);
const bareStaleF = sandbox.stateFreshness({ stale: true }, NOW);
check("stale with no time/age: unknown, still not current",
      bareStaleF.stale && bareStaleF.label.includes("last checked time unknown") &&
      bareStaleF.label.includes("age unknown") &&
      bareStaleF.label.includes("not current"), bareStaleF.label);
check("no freshness fields: no banner, nothing invented",
      sandbox.stateFreshness({ engineError: null }, NOW) === null &&
      render(sandbox.FreshnessBanner, { d: { engineError: null }, now: NOW }) === "" &&
      sandbox.stateFreshness({ stale: false, cached: false }, NOW) === null);

/* ---- 5. auto-reprobe: load + visibility + interval, no cache ---- */
check("freshStateUrl cache-busts with fresh=1 + timestamp",
      sandbox.freshStateUrl(123456) === "/api/state?fresh=1&_=123456");
check("reprobe only when becoming visible",
      sandbox.shouldReprobeOnVisibility("visible") &&
      !sandbox.shouldReprobeOnVisibility("hidden"));

/* latest-wins: a slow stale response must not resurrect the error */
{
  const pending = [];
  const applied = [];
  const load = sandbox.createLatestLoader(
    () => new Promise((res, rej) => pending.push({ res, rej })),
    s => applied.push(s), e => applied.push(`err:${e.message}`));
  const first = load(); const second = load();
  pending[1].res({ engineError: null }); await second;
  pending[0].res({ engineError: pauseError }); await first;
  check("out-of-order probes: fresh result wins, stale error dropped",
        applied.length === 1 && applied[0].engineError === null,
        JSON.stringify(applied));
}

/* App wiring: mount effects fetch fresh; visibility + interval re-fetch */
{
  fetchPayload = { version: "0.2.8", mediaDirectory: "/media", services: [],
                   attention: [], jobs: [], doctor: [], resources: {},
                   engineError: null };
  sandbox.App();
  const cleanups = effects.map(fn => fn()).filter(f => typeof f === "function");
  const flush = async () => { await new Promise(r => setTimeout(r, 0)); };
  await flush();
  check("page load probes fresh state bypassing cache",
        fetchCalls.length === 1 &&
        /^\/api\/state\?fresh=1&_=\d+$/.test(fetchCalls[0].url) &&
        fetchCalls[0].options.cache === "no-store",
        JSON.stringify(fetchCalls));
  check("visibilitychange listener registered",
        typeof docListeners.visibilitychange === "function");
  sandbox.document.visibilityState = "hidden";
  sandbox.document.hidden = true;
  docListeners.visibilitychange();
  await flush();
  check("becoming hidden does not probe", fetchCalls.length === 1);
  sandbox.document.visibilityState = "visible";
  sandbox.document.hidden = false;
  docListeners.visibilitychange();
  await flush();
  check("returning to visible re-probes fresh, no-store",
        fetchCalls.length === 2 &&
        /^\/api\/state\?fresh=1&_=\d+$/.test(fetchCalls[1].url) &&
        fetchCalls[1].options.cache === "no-store",
        JSON.stringify(fetchCalls[1]));
  const poll = intervals.find(i => i.ms === 10000);
  check("10s poll interval registered", !!poll);
  sandbox.document.hidden = true;
  poll.fn(); await flush();
  check("interval skips while hidden", fetchCalls.length === 2);
  sandbox.document.hidden = false;
  poll.fn(); await flush();
  check("interval re-probes fresh while visible",
        fetchCalls.length === 3 &&
        fetchCalls[2].options.cache === "no-store");
  cleanups.forEach(f => f());
  check("unmount removes visibilitychange listener",
        docListeners.visibilitychange === undefined);
}
check("api() defaults every request to cache:no-store",
      appJs.includes('cache: "no-store"') &&
      !appJs.includes('api("/api/state")'));

/* ---- 6. 0.2.8 wire contract ---- */
/* Backend-shaped pause-process item: detail truncated to 240,
   detailFull + expandable, action/confirm/confirmBody. */
const recoveryBody =
  "Podman's rootless pause process / runtime state is corrupt. " +
  "Recovery is `podman system migrate`: it stops ALL of your rootless " +
  "containers (not just nyams) and does not delete containers, images, " +
  "volumes or media. TAILMARKER";
const migrateFull =
  `${pauseError} Service states are unknown and CPU/RAM are unknown (not zero). ${recoveryBody}`;
const migrateItem = {
  sev: "bad", title: "Podman pause process is broken",
  detail: migrateFull.slice(0, 240).trimEnd() + "…",
  detailFull: migrateFull, expandable: true,
  fix: "Repair Podman", action: "podman-migrate",
  confirm: "migrate", confirmBody: recoveryBody,
};
check("contract fixture: detail capped at 240 + ellipsis",
      migrateItem.detail.length <= 241 && migrateItem.detail.endsWith("…"));
const migCollapsed = sandbox.queueDetailView(migrateItem, false);
const migExpanded = sandbox.queueDetailView(migrateItem, true);
check("collapsed shows backend detail verbatim, expandable",
      migCollapsed.text === migrateItem.detail && migCollapsed.expandable &&
      migCollapsed.truncated);
check("Expand shows detailFull verbatim (tail included)",
      migExpanded.text === migrateFull &&
      migExpanded.text.includes("conmon.pid") &&
      migExpanded.text.includes("TAILMARKER"));
const migQueue = render(sandbox.FixQueue,
  { d: { attention: [migrateItem] }, act: () => {}, busy: false });
check("queue renders truncated detail + Expand + Repair Podman button",
      migQueue.includes(migrateItem.detail) && migQueue.includes("Expand") &&
      migQueue.includes("Repair Podman") && migQueue.includes("aria-expanded"));
check("queue collapsed hides detailFull tail and confirmBody",
      !migQueue.includes("TAILMARKER") && !migQueue.includes("stops ALL"));
check("dedupe keeps same title/detail with different action/detailFull",
      sandbox.dedupeAttention([migrateItem,
        { ...migrateItem, action: undefined, detailFull: undefined }]).length === 2 &&
      sandbox.dedupeAttention([migrateItem, { ...migrateItem }]).length === 1);
const contractState = state({ engineError: pauseError,
  generatedAt: NOW / 1000, cacheAgeMs: 0, attention: [migrateItem] });
check("normalizeState preserves generatedAt/cacheAgeMs/attention item",
      contractState.generatedAt === NOW / 1000 &&
      contractState.cacheAgeMs === 0 &&
      contractState.attention[0] === migrateItem);

/* typed-confirm dialog config + exact POST payload */
const migConfirm = sandbox.migrateConfirm(migrateItem);
check("migrateConfirm: kind/expected/title/label from item",
      migConfirm.kind === "podman-migrate" && migConfirm.expected === "migrate" &&
      migConfirm.title === "Repair Podman?" &&
      migConfirm.confirmLabel === "Repair Podman");
check("migrateConfirm: body is confirmBody verbatim",
      migConfirm.body === recoveryBody);
check("migrateConfirm: non-migrate items get no dialog",
      sandbox.migrateConfirm(diskItem) === null &&
      sandbox.migrateConfirm(null) === null &&
      sandbox.migrateConfirm({ action: "configure" }) === null);
const migFallback = sandbox.migrateConfirm({ action: "podman-migrate" });
check("migrateConfirm: missing confirm/confirmBody fall back safely",
      migFallback.expected === "migrate" &&
      migFallback.body.includes("stops ALL of your rootless containers") &&
      migFallback.body.includes("does not delete") &&
      migFallback.confirmLabel === "Repair Podman");
check("confirmPayload migrate: exactly {kind,confirm}, no service/file",
      JSON.stringify(sandbox.confirmPayload(migConfirm, "migrate", "x.tar.gz")) ===
        '{"kind":"podman-migrate","confirm":"migrate"}');
check("confirmPayload destroy/restore unchanged",
      JSON.stringify(sandbox.confirmPayload(
        { kind: "destroy", service: "sonarr" }, "sonarr", "")) ===
        '{"kind":"destroy","service":"sonarr","confirm":"sonarr"}' &&
      JSON.stringify(sandbox.confirmPayload(
        { kind: "restore" }, "restore", "b.tar.gz")) ===
        '{"kind":"restore","file":"b.tar.gz","confirm":"restore"}' &&
      sandbox.confirmPayload(null, "x", "") === null);
{
  fetchCalls.length = 0;
  await sandbox.postAction(
    sandbox.confirmPayload(sandbox.migrateConfirm(migrateItem), "migrate", ""));
  check("migrate POSTs /api/action via api() with exact body + CSRF",
        fetchCalls.length === 1 && fetchCalls[0].url === "/api/action" &&
        fetchCalls[0].options.method === "POST" &&
        fetchCalls[0].options.body === '{"kind":"podman-migrate","confirm":"migrate"}' &&
        fetchCalls[0].options.headers["X-CSRF-Token"] === "{{CSRF}}" &&
        fetchCalls[0].options.headers["Content-Type"] === "application/json",
        JSON.stringify(fetchCalls));
}
check("fix button opens confirm dialog instead of POSTing (source)",
      appJs.includes('obj.action === "podman-migrate"') &&
      appJs.includes("setConfirm(migrateConfirm(obj))") &&
      appJs.includes("confirmPayload(confirm, confirmText.trim(), file)") &&
      appJs.includes("queued(label, queuedResp)"));
check("confirm dialog requires typing the expected word (source)",
      appJs.includes("confirmText.trim() !== confirm.expected") &&
      appJs.includes("to confirm</label>"));

/* doctor rows: label truncated, Expand -> detailFull verbatim */
const doctorFull = `Podman check failed: ${pauseError} ${recoveryBody}`;
const doctorRow = { id: "podman", section: "Engine", sev: "bad",
  label: doctorFull.slice(0, 240).trimEnd() + "…",
  detail: doctorFull, detailFull: doctorFull, expandable: true,
  fix: "Repair Podman from the fix queue" };
const doctorText = render(sandbox.DoctorList, { doctor: [doctorRow] });
check("doctor collapsed shows truncated label + Expand + fix, hides tail",
      doctorText.includes(doctorRow.label) && doctorText.includes("Expand") &&
      doctorText.includes("Repair Podman from the fix queue") &&
      !doctorText.includes("TAILMARKER"), doctorText);
check("doctor expand view is detailFull verbatim",
      sandbox.queueDetailView(
        { detail: doctorRow.label, detailFull: doctorRow.detailFull }, true)
        .text === doctorFull);

/* freshness contract: generatedAt unix s + cacheAgeMs */
const freshContract = sandbox.stateFreshness(
  { generatedAt: NOW / 1000, cacheAgeMs: 0, _receivedAt: NOW }, NOW);
check("generatedAt+cacheAgeMs=0: fresh, last checked, 0s ago",
      freshContract && !freshContract.stale && !freshContract.cached &&
      freshContract.ageSeconds === 0 && freshContract.cacheAgeMs === 0 &&
      freshContract.checkedAt === NOW &&
      freshContract.label.includes("last checked") &&
      freshContract.label.includes("0s ago") &&
      !freshContract.label.includes("not current"), freshContract.label);
const cachedContract = sandbox.stateFreshness(
  { generatedAt: (NOW - 4000) / 1000, cacheAgeMs: 4000,
    _receivedAt: NOW - 1000 }, NOW);
check("cacheAgeMs 4s + 1s on screen: cached, 5s ago, may not be current",
      cachedContract.cached && !cachedContract.stale &&
      cachedContract.ageSeconds === 5 &&
      cachedContract.label.includes("Cached state") &&
      cachedContract.label.includes("5s ago") &&
      cachedContract.label.includes("may not be current"), cachedContract.label);
const staleContract = sandbox.stateFreshness(
  { generatedAt: (NOW - 120000) / 1000, cacheAgeMs: 120000,
    _receivedAt: NOW }, NOW);
check("cacheAgeMs 120s: stale, 2m ago, not current",
      staleContract.stale && staleContract.ageSeconds === 120 &&
      staleContract.label.includes("Stale state") &&
      staleContract.label.includes("2m ago") &&
      staleContract.label.includes("not current"), staleContract.label);
const skewContract = sandbox.stateFreshness(
  { generatedAt: (NOW + 3600000) / 1000, cacheAgeMs: 60000,
    _receivedAt: NOW }, NOW);
check("cacheAgeMs wins over future generatedAt (clock skew)",
      skewContract.stale && skewContract.ageSeconds === 60 &&
      skewContract.label.includes("1m ago"), skewContract.label);
const subSecond = sandbox.stateFreshness(
  { generatedAt: NOW / 1000, cacheAgeMs: 300, _receivedAt: NOW }, NOW);
check("sub-second cacheAgeMs is not labelled cached",
      subSecond && !subSecond.cached && !subSecond.stale &&
      subSecond.label.includes("0s ago"), subSecond.label);

/* resources/machine nulls: unknown, never zero */
const nullStats = state({
  services: [svc({})], /* running, cpu/memory null */
  resources: { cpuPercent: null, cpuCores: null, memoryBytes: null,
               hostMemoryBytes: 12e9, diskUsedPercent: null, diskFreeBytes: null },
  machine: { cpu: { percent: null, cores: null, hostCores: 8 },
             ram: { usedBytes: null, hostBytes: 12e9, percent: null },
             disk: { usedPercent: null, freeBytes: null, totalBytes: null } },
});
const nullRes = sandbox.resourceView(nullStats);
check("null resources+machine: cpu/mem/disk null, host RAM real",
      nullRes.unknown && nullRes.cpu === null && nullRes.mem === null &&
      nullRes.hostMem === 12e9 && nullRes.diskUsedPercent === null &&
      nullRes.diskFreeBytes === null);
check("null stats: Machine — everywhere, no 0%/0 MB, disk unknown",
      machine(nullStats).includes("—") && !machine(nullStats).includes("0%") &&
      !/0\s*MB/.test(machine(nullStats)) &&
      machine(nullStats).includes("CPU unknown") &&
      machine(nullStats).includes("Disk unknown") &&
      machine(nullStats).includes("free"), machine(nullStats));
check("null stats: Hero RAM — / host, Disk —",
      hero(nullStats).includes("RAM") && hero(nullStats).includes("—") &&
      hero(nullStats).includes("12 GB") && hero(nullStats).includes("Disk") &&
      !/0\s*MB/.test(hero(nullStats)),
      hero(nullStats));
const machineOnly = state({
  services: [svc({ state: "stopped", memoryBytes: 0 })],
  resources: {},
  machine: { cpu: { percent: 12.5, cores: 1, hostCores: 8 },
             ram: { usedBytes: 3e9, hostBytes: 12e9, percent: 25 },
             disk: { usedPercent: 42, freeBytes: 5e10, totalBytes: 1e11 } },
});
const machineRes = sandbox.resourceView(machineOnly);
check("machine mirror fills absent resources fields",
      machineRes.cpu === 12.5 && machineRes.mem === 3e9 &&
      machineRes.hostMem === 12e9 && machineRes.diskUsedPercent === 42 &&
      machine(machineOnly).includes("12.5%"));
const nullNotOverridden = state({
  services: [svc({ state: "stopped", memoryBytes: 0 })],
  resources: { cpuPercent: null, memoryBytes: null, hostMemoryBytes: null,
               diskUsedPercent: null, diskFreeBytes: null },
  machine: machineOnly.machine,
});
check("explicit resources nulls are not overridden by machine numbers",
      sandbox.resourceView(nullNotOverridden).cpu === null &&
      sandbox.resourceView(nullNotOverridden).mem === null &&
      !machine(nullNotOverridden).includes("12.5%") &&
      (hero(nullNotOverridden).match(/—/g) || []).length >= 3,
      hero(nullNotOverridden));
check("service row running sampled 0 mem/0 cpu: real zeros kept",
      /0\s*MB/.test(card(svc({ cpuPercent: 0, memoryBytes: 0 }), false)) &&
      card(svc({ cpuPercent: 0, memoryBytes: 0 }), false).includes("0% CPU"));
check("service row running null stats: —, no 0 MB / 0% CPU",
      card(svc({}), false).includes("—") &&
      !/0\s*MB/.test(card(svc({}), false)) &&
      !card(svc({}), false).includes("0% CPU"));

/* ---- 8. enabled-set media catalog: toggles, primary, LAN, RAM ---- */
const catalogCfg = {
  MEDIA_SERVERS_ENABLED: "jellyfin,plex",
  PRIMARY_MEDIA_SERVER: "jellyfin",
  _primary_media_server: "jellyfin",
  LAN_SERVICES: "jellyfin,seerr",
  MEDIA_SERVICE: "jellyfin",
};
const rows = sandbox.mediaCatalogRows(catalogCfg);
check("catalog lists all five media servers",
      rows.length === 5 &&
      rows.map(r => r.name).join(",") === "jellyfin,ferrofin,emby,plex,silo");
check("enabled set: jellyfin+plex on, others off (no XOR)",
      rows.find(r => r.name === "jellyfin").enabled &&
      rows.find(r => r.name === "plex").enabled &&
      !rows.find(r => r.name === "emby").enabled &&
      !rows.find(r => r.name === "silo").enabled);
check("exactly one primary badge row",
      rows.filter(r => r.primary).length === 1 &&
      rows.find(r => r.primary).name === "jellyfin");
check("per-service LAN from LAN_SERVICES",
      rows.find(r => r.name === "jellyfin").lan &&
      !rows.find(r => r.name === "plex").lan);
check("LAN default (empty) is enabled media + seerr only, none is loopback-only",
      (() => { const d = sandbox.lanSetFromRaw("", ["jellyfin", "seerr"]);
        return d.has("jellyfin") && d.has("seerr") && !d.has("plex"); })() &&
      sandbox.lanSetFromRaw("none").size === 0 &&
      sandbox.mediaCatalogRows({ MEDIA_SERVERS_ENABLED: "jellyfin",
        SEERR_ENABLED: true }).find(r => r.name === "jellyfin").lan &&
      !sandbox.mediaCatalogRows({ MEDIA_SERVERS_ENABLED: "jellyfin",
        SEERR_ENABLED: true }).find(r => r.name === "plex").lan);
check("canonical MEDIA_SERVERS_ENABLED wins; legacy ENABLED_SERVICES read-only fallback",
      sandbox.enabledMediaFromCfg({ MEDIA_SERVERS_ENABLED: "plex",
        ENABLED_SERVICES: "jellyfin,sonarr" }).has("plex") &&
      !sandbox.enabledMediaFromCfg({ MEDIA_SERVERS_ENABLED: "plex",
        ENABLED_SERVICES: "jellyfin,sonarr" }).has("jellyfin") &&
      sandbox.enabledMediaFromCfg({ ENABLED_SERVICES: "jellyfin,sonarr" })
        .has("jellyfin") &&
      sandbox.enabledMediaFromCfg({ MEDIA_SERVERS_ENABLED: "none",
        ENABLED_SERVICES: "jellyfin" }).size === 0);
check("legacy cfg derives single enabled + primary",
      sandbox.mediaCatalogRows({ MEDIA_SERVICE: "silo", MEDIA_SERVER_ENABLED: true })
        .filter(r => r.enabled).map(r => r.name).join() === "silo" &&
      sandbox.mediaCatalogRows({ MEDIA_SERVICE: "silo" })
        .find(r => r.name === "silo").primary);
check("typed MEDIA_SERVERS_ENABLED derives set, none = empty",
      sandbox.enabledMediaFromCfg({ MEDIA_SERVERS_ENABLED: "plex,emby" }).size === 2 &&
      sandbox.enabledMediaFromCfg({ MEDIA_SERVERS_ENABLED: "none" }).size === 0);
check("setWithToggle preserves non-media members",
      sandbox.setWithToggle("jellyfin,sonarr", "plex", true) === "jellyfin,plex,sonarr" &&
      sandbox.setWithToggle("jellyfin,plex,sonarr", "jellyfin", false) === "plex,sonarr");
check("RAM warning quiet for two servers on 12 GB, loud on 2 GB",
      sandbox.mediaRamWarning(rows, 12e9) === null &&
      /RAM warning/.test(sandbox.mediaRamWarning(rows, 2e9) || ""));
const threeRows = sandbox.mediaCatalogRows({
  MEDIA_SERVERS_ENABLED: "jellyfin,plex,silo", PRIMARY_MEDIA_SERVER: "plex" });
check("RAM warning fires at three media servers, unknown host",
      /3 media servers/.test(sandbox.mediaRamWarning(threeRows, null) || "") &&
      threeRows.find(r => r.primary).name === "plex");
check("8096 port warning only for shared-port enabled pair",
      sandbox.mediaPortWarning(rows) === null &&
      /8096/.test(sandbox.mediaPortWarning(sandbox.mediaCatalogRows({
        MEDIA_SERVERS_ENABLED: "jellyfin,emby" })) || ""));
const catalogText = render(sandbox.MediaCatalog, {
  cfg: catalogCfg, cfgErr: "", act: () => {}, busy: false, hostBytes: 12e9 });
check("catalog renders Primary badge, LAN state, RAM estimates",
      catalogText.includes("Primary") && catalogText.includes("LAN on") &&
      catalogText.includes("LAN off") && catalogText.includes("MB RAM idle (estimate)") &&
      catalogText.includes("Make Plex the primary media server") &&
      catalogText.includes("media-catalog"));
check("catalog renders RAM warning when heavy",
      render(sandbox.MediaCatalog, { cfg: catalogCfg, cfgErr: "", act: () => {},
        busy: false, hostBytes: 2e9 }).includes("RAM warning"));
const primaryCard = card(svc({ name: "jellyfin", title: "Jellyfin",
  primary: true, lan: true, memoryBytes: 3e9 }), false);
check("service card: Primary + LAN + High RAM badges",
      primaryCard.includes("Primary") && primaryCard.includes("LAN") &&
      primaryCard.includes("High RAM"));
const secondaryCard = render(sandbox.ServiceCard, {
  s: svc({ name: "plex", title: "Plex", primary: false, lan: false }),
  act: () => {}, busy: false, hostBytes: 12e9, engineDown: false });
check("service card: Make primary + LAN off for secondary",
      secondaryCard.includes("Make Plex the primary media server") &&
      secondaryCard.includes("Loopback") && secondaryCard.includes("LAN off"));
check("primary/lan action payloads wired in act()",
      appJs.includes('postAction({ kind: "primary", service: svc })') &&
      appJs.includes('postAction({ kind: "lan", service: svc, enabled: !obj.lan })'));
check("settings edits canonical media set + primary, legacy never sent",
      appJs.includes("MEDIA_SERVERS_ENABLED") &&
      appJs.includes("PRIMARY_MEDIA_SERVER") &&
      appJs.includes('name="primary-media"') &&
      !appJs.includes("ENABLED_SERVICES:") &&
      !appJs.includes("f.ENABLED_SERVICES") &&
      !appJs.includes('id="cfg-service"'));
check("VAAPI knob: auto/on/off normalize, boolean spellings, junk/missing = auto",
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "auto" }) === "auto" &&
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "ON" }) === "on" &&
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "off" }) === "off" &&
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "true" }) === "on" &&
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "0" }) === "off" &&
      sandbox.vaapiFromCfg({ MEDIA_VAAPI: "banana" }) === "auto" &&
      sandbox.vaapiFromCfg({}) === "auto" &&
      sandbox.vaapiFromCfg(null) === "auto");
check("settings VAAPI select wired load -> form -> save -> clean",
      appJs.includes('id="cfg-vaapi"') &&
      appJs.includes("MEDIA_VAAPI: vaapiFromCfg(c)") &&
      appJs.includes('set("MEDIA_VAAPI", e.target.value)') &&
      appJs.includes("saved.MEDIA_VAAPI != null ? vaapiFromCfg(saved) : form.MEDIA_VAAPI") &&
      appJs.includes('<option value="auto">') &&
      appJs.includes('<option value="on">') &&
      appJs.includes('<option value="off">'));
const stylesCss = readFileSync(join(here, "styles.css"), "utf8");
check("arr catalog: primary/trial/fallback cards, migration steps, one-click actions",
      appJs.includes("function ArrCatalog") &&
      appJs.includes("Try side-by-side") &&
      appJs.includes("Switch back to primary") &&
      appJs.includes("migration-steps") &&
      appJs.includes('kind: "arr-trial"') &&
      appJs.includes('kind: "arr-primary"') &&
      appJs.includes("config/data on disk"));
check("hero counts running of enabled, queue chip, role badges, On/Off switch",
      appJs.includes("enabled running") &&
      appJs.includes("operation(s) running") &&
      appJs.includes("function RoleBadge") &&
      appJs.includes('s.enabled ? "On" : "Off"'));
check("service rows wrap badges/buttons, never overflow (all viewports)",
      stylesCss.includes(".svc-actions{flex-wrap:wrap") &&
      stylesCss.includes(".svc-id h3{display:flex;flex-wrap:wrap") &&
      stylesCss.includes("@media (max-width:700px)") &&
      stylesCss.includes("@media (max-width:1180px)"));
check("catalog styles: primary badge, LAN badge, RAM warning, rows",
      stylesCss.includes(".badge.primary") && stylesCss.includes(".badge.lan") &&
      stylesCss.includes(".ram-warn") && stylesCss.includes(".catalog-row"));

/* ---- 7. generated page in sync, placeholders intact ----
 * Mirror crates/dashboard/build.rs: inline css + vendor + app.js
 * into the index.html shell. ui/dist/ is gitignored build output,
 * so it may not exist on a fresh checkout (cargo generates it);
 * when it does exist it must equal this generation byte for byte. */
let generated = readFileSync(join(here, "index.html"), "utf8");
/* Replacer functions, not strings: minified vendor code contains
 * $& / $' sequences that String.replace would expand. */
generated = generated.replace('<link rel="stylesheet" href="styles.css">',
  () => "<style>\n" + readFileSync(join(here, "styles.css"), "utf8") + "</style>");
for (const src of ["vendor/preact.min.js", "vendor/hooks.umd.js",
                   "vendor/htm.umd.js", "app.js"]) {
  generated = generated.replace(`<script src="${src}"></script>`,
    () => '<script nonce="{{NONCE}}">\n' +
    readFileSync(join(here, src), "utf8") + "\n</script>");
}
check("generated page embeds current app.js verbatim",
      generated.includes(appJs));
check("generated page keeps {{NONCE}} and {{CSRF}} placeholders",
      generated.includes("{{NONCE}}") &&
      generated.includes("const CSRF = '{{CSRF}}';"));
check("every generated script tag carries the nonce placeholder",
      [...generated.matchAll(/<script[^>]*>/g)]
        .every(m => m[0] === '<script nonce="{{NONCE}}">'));
const distPath = join(here, "dist", "index.html");
check("ui/dist/index.html matches generation (when present)",
      !existsSync(distPath) ||
      readFileSync(distPath, "utf8") === generated);

console.log(failures ? `\n${failures} FAILURE(S)` : "\nALL PASS");
process.exit(failures ? 1 : 0);

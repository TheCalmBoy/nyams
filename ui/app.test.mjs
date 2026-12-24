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
 *  8. 0.3.10 unified cards: one UnifiedCard pattern for services
 *    and Arr stacks (Enabled switch incl. Original Arr, uniform
 *    Primary/LAN rows, Open/Manage/Logs footer), slim face with
 *    grade/untested/migration/RAM/port only in Manage.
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
  ["queue title wraps at word boundaries", ".queue strong,.feed strong,.act-op"],
  ["queue/feed detail wraps anywhere (unbroken server text)", ".queue p,.feed p,.act-detail p"],
  ["hero verdict/detail wrap anywhere", ".hero h2,.hero p"],
  ["toast message wraps anywhere", ".toast span"],
  ["error banner wraps anywhere", ".err-banner"],
  ["dialog heading wraps anywhere", "dialog h2"],
  ["path/kv/doc-fix wrap anywhere", ".kv dd,.doc-fix"],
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
const hero = d => render(sandbox.StackSummary, { d, act: () => {}, busy: false,
  verdict: "Needs a fix",
  doc: { pass: 0, warn: 0, fail: 0, skip: 0, scored: 0 }, stoppedEnabled: 0 });

/* podman ps failed: backend sends resources 0/0 + engineError */
const down = state({ engineError: podmanError,
                     services: [svc({ state: "unknown" })] });
check("engineError: Machine shows — not 0%/0 MB",
      machine(down).includes("—") && !machine(down).includes("0%") && !/0\s*MB/.test(machine(down)),
      machine(down));
check("engineError: summary RAM fact shows — not 0 MB",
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

/* per-service cards: slim face, dossier in Manage */
const card = (s, engineDown, primaryName = "") => render(sandbox.UnifiedCard,
  { view: sandbox.serviceCardView(s, primaryName, engineDown),
    act: () => {}, busy: false });
check("card, engine down with 0/0 payload: unknown status, no CPU/RAM/port",
      card(svc({ state: "unknown", cpuPercent: 0, memoryBytes: 0 }), true)
        .includes("Unknown") &&
      !card(svc({ state: "unknown", cpuPercent: 0, memoryBytes: 0 }), true)
        .includes("0%") &&
      !/0\s*MB/.test(card(svc({ state: "unknown", cpuPercent: 0,
        memoryBytes: 0 }), true)));
check("card, stopped with memoryBytes 0: no 0 MB / 0% CPU on the face",
      !/0\s*MB/.test(card(svc({ state: "stopped", cpuPercent: 0,
        memoryBytes: 0 }), false)) &&
      !card(svc({ state: "stopped", cpuPercent: 0, memoryBytes: 0 }), false)
        .includes("0%"));
check("card face has no CPU/RAM; Manage dossier keeps the real sampled zero",
      !card(svc({ cpuPercent: 0, memoryBytes: 5e8 }), false).includes("CPU") &&
      JSON.stringify(sandbox.manageDossier(
        svc({ cpuPercent: 0, memoryBytes: 5e8 }), false))
        .includes('"CPU","0%"'));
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
check("null stats: summary RAM — / host, Disk only in status strip",
      hero(nullStats).includes("RAM") && hero(nullStats).includes("—") &&
      hero(nullStats).includes("12 GB") && !hero(nullStats).includes("Disk") &&
      render(sandbox.StatusStrip, { d: nullStats }).includes("Disk") &&
      render(sandbox.StatusStrip, { d: nullStats }).includes("Not reported") &&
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
check("card face sampled 0 mem/0 cpu: no dossier; Manage keeps real zeros",
      !/0\s*MB/.test(card(svc({ cpuPercent: 0, memoryBytes: 0 }), false)) &&
      JSON.stringify(sandbox.manageDossier(
        svc({ cpuPercent: 0, memoryBytes: 0 }), false)).includes('"CPU","0%"'));
check("card face null stats: no 0 MB / 0% CPU invented",
      !/0\s*MB/.test(card(svc({}), false)) &&
      !card(svc({}), false).includes("0%"));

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
check("no separate catalog card pattern left; disabled media use the same card",
      !appJs.includes("function MediaCatalog") &&
      !appJs.includes("function ArrCatalog") &&
      !appJs.includes("catalog-card") &&
      (() => { const v = sandbox.serviceCardView(
          { name: "emby", title: "Emby", description: "Watch", enabled: false,
            mode: "local", state: "stopped", url: null, lan: false },
          "Jellyfin", false);
        return v.enabledAction[0] === "toggle" && v.openUrl === null &&
          v.primary.action[0] === "primary"; })());
check("RAM warning still wired (Settings media pane)",
      appJs.includes("mediaRamWarning(catalogRows") &&
      appJs.includes("ram-warn"));
check("primary/lan action payloads wired in act()",
      appJs.includes('postAction({ kind: "primary", service: svc })') &&
      appJs.includes('postAction({ kind: "lan", service: svc, enabled: !obj.lan })'));
check("settings round-trips canonical media set + primary read-only, legacy never sent",
      appJs.includes("MEDIA_SERVERS_ENABLED") &&
      appJs.includes("PRIMARY_MEDIA_SERVER") &&
      !appJs.includes('name="primary-media"') &&
      !appJs.includes("toggleMediaEnabled") &&
      !appJs.includes("makePrimary") &&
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
check("arr stacks use the unified card, no trial/switch-back button layout",
      !appJs.includes("function ArrCatalog") &&
      !appJs.includes("Try side-by-side") &&
      !appJs.includes("Switch back") &&
      appJs.includes('kind: "arr-trial"') &&
      appJs.includes('kind: "arr-primary"') &&
      appJs.includes("On disk — kept when switched off"));
check("summary counts running of enabled, operations, plain role, On/Off switch",
      appJs.includes("enabled running") &&
      appJs.includes("operation(s) running") &&
      appJs.includes("function RoleBadge") &&
      appJs.includes('class="role-text"') &&
      appJs.includes('s.enabled ? "On" : "Off (data kept)"'));
check("unified cards wrap actions, never overflow (all viewports)",
      stylesCss.includes(".shelf-actions{display:flex;gap:8px;flex-wrap:wrap}") &&
      stylesCss.includes(".axis-row{display:flex") &&
      stylesCss.includes("@media (max-width:700px)"));
check("unified card styles: slim face, equal footer, disabled Open/Logs",
      stylesCss.includes("0.3.10 unified service/Arr-stack cards") &&
      stylesCss.includes(".shelf-actions .btn:disabled") &&
      stylesCss.includes(".ram-warn") && stylesCss.includes(".mono{width:36px"));

/* ---- 9. 0.3.5 P0 surfaces: operations, plan, connections,
 * catalog badges, backup rows, update hold/undo. Fixtures are
 * deliberately long/messy: unbroken tokens, unicode, wrong types,
 * missing fields — the shapes that broke the UI before. ---- */
const messy = "x".repeat(500);
const messyPath = "/home/pedi/" + "very-long-folder-name/".repeat(20) + "config.xml";
const messyLabel = `Restart sonarr-${messy} ünïcodé 🎬 ${messyPath}`;

/* operations: reported queue, button gating by status */
const opsState = { operations: [
  { id: 7, label: messyLabel, status: "queued", position: 2, service: "sonarr",
    detail: `Waiting behind update ${messyPath}` },
  { id: 8, label: "Update stack", status: "running" },
  { id: 9, label: "Backup", status: "failed", detail: `disk full ${messy}`,
    attempt: 2 },
  { id: 10, label: "Restore", status: "cancelled" },
  { id: 11, label: "Start", status: "succeeded" },
  { id: 12, label: "Queued but locked", status: "queued", cancellable: false },
  { id: 13, label: "Failed no retry", status: "failed", retryable: false },
], jobs: [] };
const opsNorm = sandbox.normalizeOperations(opsState);
check("operations: reported, messy rows normalized",
      opsNorm.reported && opsNorm.items.length === 7 &&
      opsNorm.items[0].label === messyLabel && opsNorm.items[0].position === 2);
check("operations: cancel only queued, retry only failed/cancelled",
      sandbox.operationActions({ status: "queued" }).canCancel &&
      !sandbox.operationActions({ status: "running" }).canCancel &&
      !sandbox.operationActions({ status: "succeeded" }).canCancel &&
      sandbox.operationActions({ status: "failed" }).canRetry &&
      sandbox.operationActions({ status: "cancelled" }).canRetry &&
      !sandbox.operationActions({ status: "queued" }).canRetry &&
      !sandbox.operationActions({ status: "queued", cancellable: false }).canCancel &&
      !sandbox.operationActions({ status: "failed", canRetry: false }).canRetry);
const opsText = render(sandbox.OperationsPanel, { d: opsState, act: () => {}, busy: false });
check("operations panel: Cancel queued + Retry buttons, counts, messy label kept",
      opsText.includes("Cancel queued") && opsText.includes("Retry") &&
      opsText.includes("running") && opsText.includes("queued") &&
      opsText.includes(messyLabel) && opsText.includes("position 2 in queue") &&
      opsText.includes("attempt 2"), opsText.slice(0, 400));
check("operations panel: locked queued / no-retry rows get no button (aria labels)",
      !opsText.includes("Cancel queued operation: Queued but locked") &&
      !opsText.includes("Retry operation: Failed no retry") &&
      opsText.includes("Cancel queued operation:"));
check("op payloads: default kind+operationId, explicit action verbatim",
      JSON.stringify(sandbox.opActionPayload(opsNorm.items[0], "cancel")) ===
        '{"kind":"cancel-operation","operationId":7}' &&
      JSON.stringify(sandbox.opActionPayload(
        { raw: { id: 1, retryAction: { kind: "backup" } } }, "retry")) ===
        '{"kind":"backup"}' &&
      JSON.stringify(sandbox.opActionPayload(
        { raw: { id: 2, cancelAction: "bogus" } }, "cancel")) ===
        '{"kind":"cancel-operation","operationId":2}');
/* operations absent: jobs history, NO fake queue controls */
const jobsOnly = { jobs: [{ id: 1, label: "Update stack", status: "queued",
  when: "2026-12-24 10:00 UTC", detail: messy }] };
const jobsOpsText = render(sandbox.OperationsPanel, { d: jobsOnly, act: () => {}, busy: false });
check("operations absent: honest note, history listed, no cancel/retry offered",
      !sandbox.normalizeOperations(jobsOnly).reported &&
      jobsOpsText.includes("Cancel and retry are not available") &&
      jobsOpsText.includes("Update stack") &&
      !jobsOpsText.includes("Cancel queued") && !jobsOpsText.includes(">Retry<"));
check("operations absent + no jobs: honest empty state",
      render(sandbox.OperationsPanel, { d: { jobs: [] }, act: () => {}, busy: false })
        .includes("No operations yet"));
check("operations reported empty: queue-is-empty, not an error",
      render(sandbox.OperationsPanel, { d: { operations: [], jobs: [] }, act: () => {}, busy: false })
        .includes("Queue is empty"));
check("operations nested {items:[...]} + wrong types survive",
      sandbox.normalizeOperations({ operations: { items: [{ label: 42, status: null },
        "junk", null, { id: "op-9", title: "T", state: "pending" }] } }).items.length === 2);

/* plan/diff preview: exact local diff, secrets masked */
const diffBase = JSON.stringify({ MEDIA_DIRECTORY: "/old/media", USE_VPN: false,
  NYAMS_ADMIN_PASSWORD: "", PROXIES: "", TZ: "UTC" });
const diff = sandbox.configDiff(diffBase, { MEDIA_DIRECTORY: messyPath, USE_VPN: true,
  NYAMS_ADMIN_PASSWORD: "hunter2-secret", PROXIES: "main=http://user:pass@127.0.0.1:7897",
  TZ: "UTC" });
check("configDiff: only changed keys, bool/long values exact",
      diff.length === 4 && diff.find(c => c.key === "MEDIA_DIRECTORY").to === messyPath &&
      diff.find(c => c.key === "USE_VPN").from === "Off" &&
      diff.find(c => c.key === "USE_VPN").to === "On" &&
      !diff.some(c => c.key === "TZ"));
check("configDiff: secrets never rendered",
      !JSON.stringify(diff).includes("hunter2-secret") &&
      !JSON.stringify(diff).includes("user:pass") &&
      diff.find(c => c.key === "NYAMS_ADMIN_PASSWORD").to === "(value hidden)");
check("configDiff: no changes / junk baseline = empty",
      sandbox.configDiff(diffBase, JSON.parse(diffBase)).length === 0 &&
      sandbox.configDiff("not json", { A: 1 }).length === 0 &&
      sandbox.configDiff(null, null).length === 0);
const planFixture = { steps: [
  { action: "recreate", service: "sonarr", detail: `Bind changes ${messyPath}` },
  { action: "noop", service: "radarr" },
  { kind: "wire", target: "prowlarr", description: "Indexer sync" },
  "junk", null ] };
check("planSteps: shapes normalized, recreate flagged destructive",
      sandbox.planSteps(planFixture).length === 3 &&
      sandbox.planSteps(planFixture)[0].destructive &&
      !sandbox.planSteps(planFixture)[1].destructive &&
      sandbox.planSteps(planFixture)[2].target === "prowlarr" &&
      sandbox.planSteps(null).length === 0 && sandbox.planSteps({}).length === 0);
const planText = render(sandbox.PlanPreview, { diff, plan: planFixture,
  planState: { status: "loaded" }, onPreview: () => {}, busy: false });
check("plan preview: diff + steps + destructive badge before Apply",
      planText.includes("Review changes") &&
      planText.includes("Apply changes") &&
      planText.includes("MEDIA_DIRECTORY") && planText.includes("Recreates/removes") &&
      planText.includes("Indexer sync") && !planText.includes("hunter2-secret"));
check("plan preview: no changes honest empty + preview button offered",
      render(sandbox.PlanPreview, { diff: [], plan: null,
        planState: { status: "idle" }, onPreview: () => {}, busy: false })
        .includes("No unsaved changes") &&
      render(sandbox.PlanPreview, { diff, plan: null,
        planState: { status: "idle" }, onPreview: () => {}, busy: false })
        .includes("Preview container & wiring plan"));
check("plan preview: backend unavailable stated, local diff still exact",
      render(sandbox.PlanPreview, { diff, plan: null,
        planState: { status: "unavailable", error: "HTTP 404: no plan" },
        onPreview: () => {}, busy: false })
        .includes("not available from this Nyams version") &&
      sandbox.planFromState({ applyPlan: planFixture }, null) === planFixture &&
      sandbox.planFromState({}, { _plan: planFixture }) === planFixture);
check("settings wires review before Apply changes + GET /api/plan",
      appJs.slice(appJs.indexOf("function Settings")).includes("<${PlanPreview}") &&
      appJs.includes("Apply changes") &&
      appJs.includes("Review & apply") &&
      !appJs.includes("Save and apply") &&
      appJs.includes('api("/api/plan")'));

/* connections: per-dependent grouping, honest empty */
const connState = { services: [], connections: [
  { dependent: "Sonarr", provider: `qBittorrent-${messy}`, kind: "download-client",
    status: "connected", host: "http://qbittorrent:8080/" + messy },
  { dependent: "Sonarr", provider: "Prowlarr", kind: "indexer", status: "failed",
    detail: `401 from ${messyPath}` },
  { dependent: "Seerr", provider: "Ferrofin", kind: "media-server", status: "ok" },
  { from: "Bazarr", to: "Sonarr", type: "subtitle-source", ok: false },
  { dependent: "Radarr" },
  "junk",
] };
const connNorm = sandbox.normalizeConnections(connState);
check("connections: normalized, missing provider/status honest unknowns",
      connNorm.reported && connNorm.items.length === 5 &&
      connNorm.items[4].provider === "Unknown provider" &&
      connNorm.items[4].status === "unknown" &&
      connNorm.items[3].status === "failed");
check("connections grouped per dependent",
      sandbox.groupConnections(connNorm.items).map(g => g.dependent).join(",") ===
        "Sonarr,Seerr,Bazarr,Radarr" &&
      sandbox.groupConnections(connNorm.items)[0].rows.length === 2);
const connText = render(sandbox.Connections, { d: connState });
check("connections view: plain sentence, kind label, status text, counts",
      connText.includes("Sonarr") && connText.includes("Seerr") &&
      connText.includes("uses") && connText.includes("download client") &&
      connText.includes("Failed") && connText.includes("Needs attention") &&
      connText.includes("wired in configuration") && connText.includes("Wired") &&
      connText.includes(messy));
check("connections absent: honest empty, nothing guessed",
      !sandbox.normalizeConnections({ services: [] }).reported &&
      render(sandbox.Connections, { d: { services: [] } })
        .includes("does not report connection wiring yet"));
check("connections per-service dependencies honoured",
      sandbox.normalizeConnections({ services: [{ name: "sonarr", title: "Sonarr",
        dependencies: [{ provider: "Prowlarr", kind: "indexer", status: "connected" }] }] })
        .items[0].dependent === "Sonarr");
check("connections route registered with nav icon",
      appJs.includes('["connections", "Connections"]') &&
      appJs.includes('route === "connections"') && appJs.includes("connections: 'M7 7h4v4H7z"));

/* catalog grade/migration badges */
check("gradeView: letter/word/score, absent = null",
      sandbox.gradeView({ grade: "B+" }).label === "Grade B+" &&
      sandbox.gradeView({ grade: "B+" }).cls === "grade-b" &&
      sandbox.gradeView({ grade: "great" }).cls === "grade-a" &&
      sandbox.gradeView({ grade: 82 }).label === "Grade 82/100" &&
      sandbox.gradeView({ grade: 4.5 }).label === "Grade 4.5/5" &&
      sandbox.gradeView({}) === null && sandbox.gradeView({ grade: "" }) === null &&
      sandbox.gradeView(null) === null);
check("migrationView: known states, explicit false, absent = null",
      sandbox.migrationView({ migrationStatus: "fresh" }).label.includes("Fresh library") &&
      sandbox.migrationView({ migration: { status: "copied" } }).cls === "migration-ok" &&
      sandbox.migrationView({ migrationStatus: false }).label === "Not migrated" &&
      sandbox.migrationView({ migration: "weird-custom-state" }).label ===
        "Migration: weird-custom-state" &&
      sandbox.migrationView({ migration: "trial side-by-side text" }) !== null &&
      sandbox.migrationView({}) === null);
check("grade/migration render in Manage dossier, never as card badges",
      !appJs.includes("CatalogBadges") &&
      JSON.stringify(sandbox.manageDossier(
        { name: "x", title: "X", enabled: true, mode: "local",
          state: "running", grade: "Grade 3 · untested: migration",
          migrationStatus: "partial" }, false))
        .includes("untested: migration"));
check("catalog[] metadata merges into service rows in normalizeState",
      state({ services: [svc({ name: "ferrofin", title: "Ferrofin" })],
              catalog: [{ name: "ferrofin", grade: "B", migrationStatus: "fresh" }] })
        .services[0].grade === "B");
check("media catalog rows pick up grade/migration meta by name",
      sandbox.mergeCatalogMeta(sandbox.mediaCatalogRows(catalogCfg),
        [{ name: "plex", grade: "C", migrationStatus: "manual" }])
        .find(r => r.name === "plex").grade === "C");
check("card face: no grade/migration/held/undo/RAM/port; all of it in Manage",
      (() => { const fixture = svc({ grade: "Grade 2 · untested: primary switch",
          migrationStatus: "fresh", migrationNote: "Fresh library note",
          updateHeld: true, updateUndo: { available: true },
          memoryBytes: 5e8, cpuPercent: 3,
          resources: { ramMiBTypical: 250 } });
        const t = card(fixture, false);
        const dossier = JSON.stringify(sandbox.manageDossier(fixture, false));
        return !t.includes("Grade 2") && !t.includes("untested") &&
          !t.includes("Fresh library") && !t.includes("Update held") &&
          !t.includes("Undo available") && !t.includes("8989") &&
          !t.includes("RAM") && !t.includes("badge") &&
          dossier.includes("Grade 2") && dossier.includes("Fresh library note") &&
          dossier.includes("Update held") && dossier.includes("port 8989") &&
          dossier.includes("250 MiB typical"); })());

/* backup rows + restore dry-run */
const backupState = {
  backupMatrix: [
    { service: `Sonarr-${messy}`, config: true, data: true, media: false,
      note: `Metadata excluded ${messyPath}` },
    { service: "Ferrofin", config: true },
    { service: "qBittorrent", config: false, data: false, media: false },
  ],
  backups: [
    { file: `nyams-backup-${messy}.tar.gz`, when: "2026-12-24 09:00 UTC",
      sizeBytes: 4_200_000, includes: ["config"], verified: true,
      dryRun: { status: "ok", detail: "Archive readable",
        wouldOverwrite: ["config/sonarr/config.xml", messyPath],
        warnings: ["Sonarr is running"] } },
    { file: "nyams-backup-old.tar.gz", when: "2026-12-20", sizeBytes: null },
    { name: "legacy.zip", includes: { config: true, media: true }, verified: false },
  ],
};
check("backupMatrixRows: bool/unknown cells, messy note kept",
      sandbox.backupMatrixRows(backupState).length === 3 &&
      sandbox.backupMatrixRows(backupState)[1].data === undefined &&
      sandbox.backupMatrixRows({}) === null);
check("normalizeBackups: includes set/object, verified tri-state",
      sandbox.normalizeBackups(backupState)[0].includes.has("config") &&
      !sandbox.normalizeBackups(backupState)[0].includes.has("media") &&
      sandbox.normalizeBackups(backupState)[1].includes === null &&
      sandbox.normalizeBackups(backupState)[1].verified === undefined &&
      sandbox.normalizeBackups(backupState)[2].verified === false &&
      sandbox.normalizeBackups({}) === null);
const backupText = render(sandbox.BackupsPanel, { d: backupState, act: () => {}, busy: false });
check("backups render as readable rows with dry-run buttons, no matrix wall",
      backupText.includes("What a backup includes") &&
      backupText.includes("Config included") &&
      backupText.includes("data not reported") &&
      backupText.includes("media not included") &&
      backupText.includes("Verified") &&
      backupText.includes("Verification failed") &&
      backupText.includes("Restore dry-run") &&
      backupText.includes("Would overwrite") && backupText.includes("Sonarr is running") &&
      backupText.includes(messy) &&
      !backupText.includes("matrix") && !backupText.includes("<table"),
      backupText.slice(0, 400));
check("backups absent: honest empty, backup/restore still offered",
      render(sandbox.BackupsPanel, { d: {}, act: () => {}, busy: false })
        .includes("does not report existing backups yet") &&
      render(sandbox.BackupsPanel, { d: { backups: [] }, act: () => {}, busy: false })
        .includes("No backup yet"));
check("dry-run action wired: explicit verbatim else kind+file",
      appJs.includes('kind: "restore-dry-run", file: obj.file') &&
      appJs.includes("dryRunAction"));

/* update hold/undo */
const updState = { services: [
  svc({ name: "sonarr", title: "Sonarr", updateHeld: true,
        updateUndo: { available: true, from: `v4-${messy}`, to: "v5",
                      when: "2026-12-24" } }),
  svc({ name: "radarr", title: "Radarr", held: false }),
  svc({ name: "lidarr", title: "Lidarr" }),
], updates: [{ service: "prowlarr", title: "Prowlarr", pinned: true }] };
check("updateView: held/undo reported only when fields present",
      sandbox.updateView(updState.services[0]).held === true &&
      sandbox.updateView(updState.services[0]).undoAvailable &&
      sandbox.updateView(updState.services[1]).held === false &&
      !sandbox.updateView(updState.services[2]).reported &&
      sandbox.normalizeUpdates(updState).length === 3);
const updText = render(sandbox.UpdatesPanel, { d: updState, act: () => {}, busy: false });
check("updates panel: held/not-held/undo, release+hold+undo buttons",
      updText.includes("Update held") && updText.includes("Not held") &&
      updText.includes("Undo available") && updText.includes("Release hold") &&
      updText.includes("Hold updates") && updText.includes("Undo update…") &&
      updText.includes(messy));
check("updates absent: honest empty, no fake hold/undo",
      render(sandbox.UpdatesPanel, { d: { services: [svc({})] }, act: () => {}, busy: false })
        .includes("Not available from this Nyams version yet"));
check("update-undo confirm payload exact; hold payload wired",
      JSON.stringify(sandbox.confirmPayload(
        { kind: "update-undo", service: "sonarr" }, "undo", "")) ===
        '{"kind":"update-undo","service":"sonarr","confirm":"undo"}' &&
      appJs.includes('kind: "update-hold", service: svc, enabled: !held') &&
      appJs.includes('expected: "undo"'));
check("settings panes mount backups + updates; activity mounts operations",
      appJs.includes("<${BackupsPanel}") && appJs.includes("<${UpdatesPanel}") &&
      appJs.includes("<${OperationsPanel}") &&
      appJs.includes('["media", "Media & LAN"') &&
      appJs.includes('pane === "danger"') &&
      appJs.includes("settings-nav"));

/* overflow guardrails for the new surfaces (static, as §1) */
for (const [name, needle] of [
  ["op/conn/plan/backup/upd rows min-width:0", ".op-row,.conn-row,.plan-step,.backup-row,.upd-row{min-width:0}"],
  ["op/conn/plan/upd main min-width:0 + word-boundary wrap", ".op-main,.conn-main,.plan-main,.upd-main{min-width:0;overflow-wrap:break-word}"],
  ["grade/migration badges never split mid-word", ".badge.grade,.badge.migration{white-space:normal;overflow-wrap:normal;word-break:normal"],
  ["settings rows wrap at word boundaries", ".s-t,.s-d,.pending-what span{overflow-wrap:break-word}"],
  ["diff old/new wrap", ".diff-old,.diff-new{overflow-wrap:anywhere;min-width:0}"],
]) check(`css: ${name}`, injectedCss.includes(needle), `missing ${needle}`);
check("new-surface styles: settings cards/rows + wrap rows at narrow widths",
      stylesCss.includes("@media (max-width:700px)") &&
      stylesCss.includes(".s-card>header") &&
      stylesCss.includes(".pending-bar{position:fixed") &&
      stylesCss.includes(".op-row,.conn-row,.upd-row{display:grid;grid-template-columns:minmax(0,1fr) auto") &&
      stylesCss.includes(".diff-row{display:grid;grid-template-columns:minmax(0,auto) minmax(0,1fr) auto minmax(0,1fr)"));

/* ---- 10. 0.3.7 real-screenshot bugs + antislop ----
 * 1 sev.skip pills vs skip-link, 2 login@320 (template, checked in
 * the browser suite), 3 backup rows instead of a matrix wall,
 * 4 raw epochs, 5 crushed badges/nav at 320, 6 connections honesty,
 * plus axe label-content-name-mismatch + light contrast. */
const stylesCss037 = readFileSync(join(here, "styles.css"), "utf8");
check("bug1: skip-link scoped to a.skip, sev.skip pills stay on-screen",
      stylesCss037.includes("a.skip{position:absolute;left:-999px") &&
      !/(^|\n)\.skip\{/.test(stylesCss037) &&
      stylesCss037.includes(".sev.skip{color:var(--muted)}"));
check("bug3: backups are readable rows in the 720px column, no matrix wall",
      stylesCss037.includes(".settings-pane{max-width:720px") &&
      stylesCss037.includes("minmax(0,720px)") &&
      !stylesCss037.includes(".matrix") &&
      !appJs.includes('class="matrix') &&
      appJs.includes("What a backup includes"));
check("bug4: fmtWhen humanises epochs, leaves counts/human text alone",
      !/^\d+$/.test(sandbox.fmtWhen(1798107456)) &&
      sandbox.fmtWhen(1798107456).includes("2026") &&
      !/^\d+$/.test(sandbox.fmtWhen("1766500000")) &&
      !/^\d+$/.test(sandbox.fmtWhen(1766500000000)) &&
      sandbox.fmtWhen("queued") === "queued" &&
      sandbox.fmtWhen(42) === "42" && sandbox.fmtWhen("") === "" &&
      sandbox.fmtWhen(null) === "");
const epochBackupText = render(sandbox.BackupsPanel, { act: () => {}, busy: false,
  d: { backups: [{ file: "nyams-backup-x.tar.gz", when: 1798107456,
                   sizeBytes: 1234, includes: ["config"], verified: true }] } });
const epochUpdText = render(sandbox.UpdatesPanel, { act: () => {}, busy: false,
  d: { services: [svc({ updateHeld: true, updateUndo: { available: true,
        from: "digest sha256:abc", when: 1766500000 } })] } });
check("bug4: backup/update rows show dates, not raw epochs",
      !epochBackupText.includes("1798107456") &&
      !epochUpdText.includes("1766500000") &&
      epochBackupText.includes("2026") && epochUpdText.includes("202"));
check("bug5: narrow rows give identity full width; badges/nav never crush",
      stylesCss037.includes('@container (max-width:560px)') &&
      stylesCss037.includes('grid-template-areas:"id id" "status port"') &&
      stylesCss037.includes("nav{grid-template-columns:repeat(3,minmax(0,1fr))}") &&
      stylesCss037.includes(".badge,.pill,.chip,.sev{overflow-wrap:normal;word-break:normal"));
const connDownText = render(sandbox.Connections, { d: {
  engineError: "Podman is not responding",
  services: [{ name: "qbittorrent", title: "qBittorrent", enabled: true,
               mode: "local", state: "unknown" }],
  connections: [{ dependent: "Sonarr", provider: "qBittorrent",
                  kind: "download-client", status: "connected" }] } });
check("bug6: engine down = wired (config only), live reachability unknown",
      connDownText.includes("Wired (config only)") &&
      connDownText.includes("live reachability is unknown") &&
      connDownText.includes("Provider right now:") &&
      connDownText.includes("unknown (Podman not responding)") &&
      !connDownText.includes(" connected ·"), connDownText.slice(600, 1600));
check("axe: accessible names contain visible text (nav/theme/actions)",
      appJs.includes("`Overview ${warn} need") &&
      appJs.includes('class="nav-label"') &&
      appJs.includes("theme${themeName === k") && appJs.includes('["blue", "Blue"], ["warm", "Warm"]') &&
      appJs.includes("Make primary — ${view.title}") &&
      appJs.includes("LAN on") && appJs.includes("Undo update… —") &&
      appJs.includes("Release hold") &&
      !appJs.includes("aria-label=${`Undo last update of") &&
      !appJs.includes("Switch to ${themeName"));
check("axe: light warn badge contrast pair fixed",
      stylesCss037.includes('html[data-theme="light"] .badge.warn{color:#fff}'));
check("antislop: flat, radius<=8 token, no glass/gradient surfaces",
      stylesCss037.includes("--radius:8px") &&
      !stylesCss037.includes("backdrop-filter") &&
      !stylesCss037.includes("radial-gradient") &&
      !stylesCss037.includes("linear-gradient"));
check("reference patterns: pending bar only when dirty, plain diff, three actions",
      appJs.includes("pending-bar") &&
      appJs.includes("dirty && !reviewOpen") &&
      appJs.includes("Discard") && appJs.includes("Save only") &&
      appJs.includes("Review & apply") &&
      !appJs.includes("Queue truth:"));

/* ---- 11. reference redesign: hierarchy, vocabulary, flat ---- */
check("status vocabulary: desired vs observed, unknown-stale, external, off",
      sandbox.statusView({ enabled: true, mode: "local", state: "running" }).label === "Running" &&
      sandbox.statusView({ enabled: true, mode: "local", state: "stopped" }).label === "On, stopped" &&
      sandbox.statusView({ enabled: false, mode: "local", state: "stopped" }).label === "Off (data kept)" &&
      sandbox.statusView({ enabled: true, mode: "external", state: "running" }).label === "External" &&
      sandbox.statusView({ enabled: true, mode: "local", state: "unknown" }).label.includes("Unknown") &&
      sandbox.statusView({ enabled: true, mode: "local", state: "running" }, true).label.includes("stale") &&
      sandbox.statusView({ enabled: true, mode: "local", state: "degraded" }).label === "Degraded");
check("plain language: env-var instructions rewritten, display names",
      !sandbox.plainDetail("following arr meanwhile — pin it with CONNECTIONS=bazarr.arr-stack=arr to make the choice explicit").includes("CONNECTIONS") &&
      !sandbox.plainDetail("pin one with CONNECTIONS=bazarr.arr-stack=<provider> or change the primary").includes("CONNECTIONS") &&
      sandbox.displayName("qbittorrent") === "qBittorrent" &&
      sandbox.displayName("sonarr", [{ name: "sonarr", title: "Sonarr" }]) === "Sonarr" &&
      sandbox.kindLabel("arr-stack") === "Arr stack");
check("overview slim: no ring, no duplicated service table, open+stack+rail",
      !appJs.includes('class="ring') && !appJs.includes("function Hero") &&
      appJs.includes("function OpenApps") && appJs.includes("function StackPanel") &&
      !/function Overview[\s\S]*?<\$\{ServiceTable\}/.test(appJs.slice(appJs.indexOf("function Overview"), appJs.indexOf("function queueDetailView"))));
check("overview polish: verdict banner + Stack role rows, no duplicated facts",
      appJs.includes("summary-mark") && appJs.includes("stack-row") &&
      appJs.includes("Find & download") && appJs.includes("kept, not primary") &&
      !appJs.slice(appJs.indexOf("function StackSummary"),
                   appJs.indexOf("function OpenApps")).includes("Disk ${") &&
      stylesCss037.includes(".stack-summary.is-bad") &&
      stylesCss037.includes(".summary-actions{display:flex"));
check("flat tokens: no gradients, no hue tiles, neutral surfaces",
      !stylesCss037.includes("conic-gradient") &&
      !appJs.includes("const COLORS") && !appJs.includes("monoText") &&
      stylesCss037.includes("--bg:#0d1118") && stylesCss037.includes("--surface:#131a24") && stylesCss037.includes('html[data-theme="warm"]') && stylesCss037.includes("--bg:#171310"));
check("shelf: job sections, separate axes, status strip not cards",
      appJs.includes("function UnifiedCard") &&
      appJs.includes("function serviceCardView") &&
      appJs.includes("function arrStackCardView") &&
      appJs.includes("function StatusStrip") &&
      appJs.includes("Find & download") && !appJs.includes("Migration, plainly") &&
      !appJs.includes("migration-note") && !appJs.includes("shelf-meta") &&
      appJs.includes('label="Enabled"') && appJs.includes('label="Primary"') &&
      appJs.includes('label="On the LAN"') &&
      appJs.includes('t === "dark" ? "blue"') &&
      sandbox.shelfSections({}, [{ name: "ferrofin" }, { name: "seerr" }, { name: "qbittorrent" }, { name: "zzz" }])
        .support.map(x => x.name).join(",") === "zzz");
check("services: stat filter tiles + grouped rows",
      appJs.includes("stat-tile") && appJs.includes("function groupServices") &&
      sandbox.groupServices([{ name: "sonarr" }, { name: "jellyfin" }, { name: "zzz" }])
        .map(g => g.label).join(",") === "Media servers,TV, movies and music,Other");
check("settings: grouped nav + search, 720px column, pending bar, no mega-form",
      appJs.includes("settings-layout") && appJs.includes("pending-bar") &&
      !appJs.includes("save-bar") &&
      appJs.includes('"Stack"') && appJs.includes('"Data"') &&
      appJs.includes('"System"') && appJs.includes("Search settings") &&
      stylesCss037.includes(".settings-nav-item.selected") &&
      stylesCss037.includes("grid-template-columns:196px minmax(0,720px)"));

/* ---- 12. 0.3.8 settings redesign: grouped nav, segmented LAN,
 * pending-bar plain diff, copy rules ---- */
check("settings panes grouped Stack/Data/System with search keywords",
      appJs.includes('["Stack", [') && appJs.includes('["Data", [') &&
      appJs.includes('["System", [') &&
      (() => { const nav = appJs.slice(appJs.indexOf("const SETTINGS_PANES"));
        const at = t => nav.indexOf(t);
        return at('["general", "General"') < at('["media", "Media & LAN"') &&
          at('["media", "Media & LAN"') < at('["arr", "Arr stacks"') &&
          at('["arr", "Arr stacks"') < at('["proxies", "Proxies"') &&
          at('["backups", "Backups"') < at('["updates", "Updates"') &&
          at('["health", "Health"') < at('["danger", "Danger zone"'); })());
{
  const base = JSON.stringify({ LAN_SERVICES: "ferrofin,seerr",
    MEDIA_DIRECTORY: "/old", USE_VPN: false, NYAMS_ADMIN_PASSWORD: "",
    SERVICE_PROXIES: "", HOLYARRS_METADATA_MODE: "own" });
  const plain = sandbox.plainDiff(base, { LAN_SERVICES: "ferrofin,seerr,sonarr",
    MEDIA_DIRECTORY: "/new", USE_VPN: true, NYAMS_ADMIN_PASSWORD: "hunter2-secret",
    SERVICE_PROXIES: "sonarr=clash", HOLYARRS_METADATA_MODE: "full" },
    ["ferrofin", "seerr"]);
  check("plainDiff: LAN/proxy/vpn/metadata in plain words, secret masked",
        plain.includes("Sonarr → On the LAN") &&
        plain.includes("Media folder → /new") &&
        plain.includes("Downloads through VPN on") &&
        plain.includes("Admin password changed") &&
        plain.includes("Sonarr proxy → clash") &&
        plain.includes("HolyArrs metadata → Hosted") &&
        !JSON.stringify(plain).includes("hunter2-secret") &&
        !JSON.stringify(plain).includes("LAN_SERVICES"), plain.join(" | "));
  const back = sandbox.plainDiff(base, { ...JSON.parse(base),
    LAN_SERVICES: "ferrofin" }, ["ferrofin", "seerr"]);
  check("plainDiff: removing LAN reads as Loopback",
        back.includes("Seerr → Loopback"), back.join(" | "));
}
check("media & LAN: segmented Loopback/On the LAN, no Enabled/Primary checkboxes",
      appJs.includes('options=${[["loopback", "Loopback"], ["lan", "On the LAN"]]}') &&
      appJs.includes("Who can reach each service") &&
      appJs.includes("is your primary media server") &&
      appJs.includes('href="#/services"') &&
      !appJs.includes('aria-label=${`Enabled —') &&
      !appJs.includes('aria-label=${`Primary —') &&
      !appJs.includes('aria-label=${`LAN —'));
check("settings cards: one-line desc + consequence footer pattern",
      appJs.includes("function SettingCard") &&
      appJs.includes("function SettingRow") &&
      appJs.includes("Applying recreates containers on the new bind") &&
      appJs.includes("files are never moved") &&
      stylesCss037.includes(".s-card>footer"));
check("copy rule: no meta descriptions of the UI itself",
      !appJs.includes("Migration, plainly") &&
      !appJs.includes("unglamorous") &&
      !appJs.includes("Each action names its consequence") &&
      !appJs.includes("on the shelf") &&
      !appJs.includes("One topic at a time") &&
      !appJs.includes("not repeated here"));
check("no backup size guard toggle or warning in the UI",
      !/size guard/i.test(appJs) && !/512 MiB/.test(appJs));
check("danger zone plain: destroy deletes config only, no duplicate stop",
      !appJs.includes("Stop the stack") &&
      appJs.includes("Destroy the stack") &&
      appJs.includes("Media files are never deleted"));
check("stack buttons: running gets Restart + Shut down, stopped gets Start only",
      (() => { const svc = (over) => ({ enabled: true, mode: "local", state: "running", ...over });
               const run = sandbox.stackButtonsView([svc({}), svc({})]);
               const partial = sandbox.stackButtonsView([svc({}), svc({ state: "stopped" })]);
               const stopped = sandbox.stackButtonsView([svc({ state: "stopped" }),
                 svc({ mode: "external" })]); /* host qBittorrent still up */
               const none = sandbox.stackButtonsView(undefined);
               return run.primaryKind === "restart" && run.primaryLabel === "Restart stack" &&
                 run.showShutdown === true &&
                 partial.primaryKind === "restart" && partial.showShutdown === true &&
                 stopped.primaryKind === "start" && stopped.primaryLabel === "Start stack" &&
                 stopped.showShutdown === false &&
                 none.primaryKind === "start" && none.showShutdown === false; })() &&
      appJs.includes("act(stackBtns.primaryKind)") &&
      appJs.includes('act("stop")}>Shut down</button>') &&
      !appJs.includes('act("start")}>Start stack</button>') &&
      !appJs.includes('act("restart")}>Restart stack</button>'));
check("plainDetail: Original Arr is not doubled",
      sandbox.plainDetail("Original Arr fallback config.") ===
        "Original Arr fallback config." &&
      sandbox.plainDetail("arr is primary") === "Original Arr is primary");
check("themes: blue + warm (+light) switchable, persisted",
      appJs.includes('["blue", "Blue"], ["warm", "Warm"]') &&
      stylesCss037.includes('html[data-theme="warm"]') &&
      appJs.includes('localStorage.setItem("nyams-theme"'));

/* ---- 13. 0.3.10 unified cards: one pattern, slim face ---- */
{
  const stackState = { services: [
    svc({ name: "sonarr", title: "Sonarr", url: "http://127.0.0.1:8989/", lan: false }),
    svc({ name: "radarr", title: "Radarr", url: "http://127.0.0.1:7878/", lan: false }),
    svc({ name: "holyarrs", title: "HolyArrs", url: "http://127.0.0.1:6262/", lan: null }),
  ] };
  const original = { id: "arr", title: "Original Arr",
    description: "Sonarr + Radarr", enabled: true, primary: true,
    role: "primary", running: 2, members: ["sonarr", "radarr"],
    configPresent: true, ram: "~900 MB RAM",
    migration: "Active primary — long migration paragraph.",
    grade: "Grade 6 · untested: library import" };
  const holy = { id: "holyarrs", title: "HolyArrs", description: "All-in-one",
    enabled: true, primary: false, role: "trial", running: 1,
    members: ["holyarrs"], configPresent: true, ram: "~150 MB RAM",
    migration: "Trial side-by-side paragraph.", grade: "Grade 3" };
  const unarrOff = { id: "unarr", title: "Unarr", description: "Light clones",
    enabled: false, primary: false, role: "off", running: 0,
    members: ["unarr"], configPresent: false, ram: "~110 MB RAM",
    migration: "Not set up paragraph." };
  const views = [
    sandbox.serviceCardView(svc({ name: "ferrofin", title: "Ferrofin",
      primary: true, lan: true, url: "http://127.0.0.1:8096/",
      grade: "Grade 6 · untested: switch-back", port: 8096,
      memoryBytes: 2e8 }), "Ferrofin", false),
    sandbox.serviceCardView(svc({}), "", false),
    sandbox.serviceCardView(svc({ name: "unpackerr", title: "Unpackerr",
      description: "Extracts downloads", url: null, lan: null }), "", false),
    sandbox.serviceCardView(svc({ name: "qbittorrent", title: "qBittorrent",
      mode: "external", url: "http://127.0.0.1:8080/", lan: false }), "", false),
    sandbox.arrStackCardView(original, stackState, "Original Arr"),
    sandbox.arrStackCardView(holy, stackState, "Original Arr"),
    sandbox.arrStackCardView(unarrOff, stackState, "Original Arr"),
  ];
  const texts = views.map(v => render(sandbox.UnifiedCard,
    { view: v, act: () => {}, busy: false }));
  check("unified: every card has the same Open/Manage/Logs footer",
        texts.every(t => t.includes(">Open<") || t.includes("Open</button>") ||
          t.includes("Open</a>")) &&
        texts.every(t => t.includes("Manage") && t.includes("Logs") &&
          t.includes("shelf-actions")));
  check("unified: Enabled switch on every card, incl. Original Arr",
        texts.every(t => t.includes('role="switch"')) &&
        texts[4].includes("Disable Original Arr") &&
        texts[6].includes("Enable Unarr"));
  check("unified: Original Arr flips use the same toggle shape as alt stacks",
        JSON.stringify(sandbox.arrStackEnabledAction(original)) ===
          '["toggle",{"name":"arr","title":"Original Arr","enabled":true}]' &&
        JSON.stringify(sandbox.arrStackEnabledAction(
          { ...original, enabled: false, primary: false })) ===
          '["toggle",{"name":"arr","title":"Original Arr","enabled":false}]' &&
        sandbox.arrStackEnabledAction(holy)[0] === "toggle" &&
        sandbox.arrStackEnabledAction(unarrOff)[0] === "arr-trial");
  check("unified: Primary row/button uniform for media + Arr stacks only",
        views[0].primary.isPrimary && views[0].primary.action === null &&
        views[5].primary.action[0] === "arr-primary" &&
        texts[5].includes("Make primary — HolyArrs") &&
        texts[5].includes("No — Original Arr is") &&
        views[1].primary === null && views[2].primary === null &&
        !texts.join(" ").includes("Switch back") &&
        !texts.join(" ").includes("Try side-by-side") &&
        !texts.join(" ").includes("Switch off"));
  check("unified: LAN row only where lan is boolean",
        (views[0].lan && views[0].lan.on === true) &&
        views[2].lan === null && views[4].lan === null &&
        texts[0].includes("On the LAN") && !texts[2].includes("On the LAN"));
  check("unified: axis order Enabled, Primary, On the LAN",
        texts[0].indexOf('label="Enabled"') < texts[0].indexOf('label="Primary"') &&
        texts[0].indexOf('label="Primary"') < texts[0].indexOf('label="On the LAN"') &&
        texts[4].indexOf('label="Enabled"') < texts[4].indexOf('label="Primary"'));
  check("unified: no grade/untested/migration/RAM/port dossier on any face",
        !texts.join(" ").includes("Grade") &&
        !texts.join(" ").includes("untested") &&
        !texts.join(" ").includes("migration paragraph") &&
        !texts.join(" ").includes("MB RAM") &&
        !texts.join(" ").includes("Port 8096"));
  check("unified: Open/Logs disabled with reason, same footer shape",
        views[2].openUrl === null && texts[2].includes("has no web page") &&
        views[4].logs === null && texts[4].includes("Logs are per service") &&
        views[6].openUrl === null && texts[6].includes("is off — turn it on first") &&
        views[5].logs && views[5].logs.name === "holyarrs");
  check("unified: external service switch disabled, honestly labelled",
        views[3].enabledAction === null &&
        views[3].enabledValue.includes("External") &&
        texts[3].includes("not managed by Nyams"));
  check("unified: one card component in source, adapters delegate to it",
        (appJs.match(/class="shelf-card /g) || []).length === 1 &&
        appJs.includes("view=${serviceCardView(s, primaryName, engineDown)}") &&
        appJs.includes("view=${arrStackCardView(stack, d, primaryTitle)}") &&
        !appJs.includes("catalog-card") && !appJs.includes('class="svc'));
  const stackDossier = JSON.stringify(sandbox.manageDossier(views[4].manage, false));
  check("unified: Arr stack dossier in Manage (members/config/grade/migration/RAM)",
        stackDossier.includes("Sonarr, Radarr") &&
        stackDossier.includes("On disk — kept when switched off") &&
        stackDossier.includes("Grade 6") &&
        stackDossier.includes("long migration paragraph") &&
        stackDossier.includes("~900 MB RAM"));
}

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

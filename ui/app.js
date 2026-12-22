/* Nyams dashboard — Preact + htm, no build step. Embedded in Rust binary via include_str!. */
const CSRF = '{{CSRF}}';
const { h, render } = preact;
const { useState, useEffect, useRef } = preactHooks;
const html = htm.bind(h);

/* Demo fallback shaped like GET /api/state — used only when the API is unreachable (prototype). */
const DEMO = {
  demo: true, configured: true, engineError: null, version: "0.2.0-rust",
  mediaDirectory: "/mnt/disk1/pedram/Entertainment",
  summary: { total: 9, running: 8, stopped: 1, external: 1 },
  resources: { cpuPercent: 12.6, cpuCores: 0.5, hostCpuCount: 4, memoryBytes: 1.1e9, hostMemoryBytes: 12e9,
               diskUsedPercent: 89, diskFreeBytes: 45e9 },
  attention: [
    { sev: "warn", title: "Disk 89% full", detail: "45 GB free on the media drive. Updates and downloads may fail.", fix: "Review storage" },
    { sev: "warn", title: "Prowlarr has no indexers synced", detail: "Sonarr/Radarr report no RSS or automatic-search indexers.", fix: "Sync indexers" },
    { sev: "warn", title: "Legacy host-network containers", detail: "7 services still expose ports on the LAN. Re-saving configuration moves them to loopback.", fix: "Re-save configuration" },
    { sev: "bad", title: "Watchtower holds the Podman socket", detail: "Auto-updates with no rollback. Nyams update replaces it.", fix: "Disable Watchtower" },
  ],
  services: [
    ["jellyfin","Jellyfin","Watch movies and shows",8096,"running",310e6],
    ["sonarr","Sonarr","TV shows — search and organize",8989,"running",180e6],
    ["radarr","Radarr","Movies — search and organize",7878,"running",165e6],
    ["lidarr","Lidarr","Music — search and organize",8686,"running",140e6],
    ["prowlarr","Prowlarr","Indexer manager for Sonarr/Radarr",9696,"running",120e6],
    ["qbittorrent","qBittorrent","Torrent download client",null,"external",null],
    ["bazarr","Bazarr","Subtitles for Sonarr/Radarr",6767,"running",90e6],
    ["seerr","Seerr","Request movies and shows",5055,"running",95e6],
    ["flaresolverr","FlareSolverr","Cloudflare challenge solver for indexers",8191,"stopped",0],
  ].map(([name,title,description,port,state,memoryBytes])=>({name,title,description,port,state,
    mode: state==="external"?"external":"local", enabled:true, configured:true,
    url: port?`http://127.0.0.1:${port}/`:null, cpuPercent: state==="running"?1.4:null, memoryBytes})),
  jobs: [
    { id:1, label:"Restart stack", status:"succeeded", when:"01:07", detail:"9 containers restarted, 1 warning" },
    { id:2, label:"Configure Sonarr / Radarr / Lidarr", status:"failed", when:"01:07", detail:"HTTP 401 — API key mismatch (fix: re-save configuration)" },
    { id:3, label:"Backup created", status:"succeeded", when:"Yesterday 23:50", detail:"nyams-backup-2026-12-22.zip · 412 MB · verified" },
  ],
  doctor: [
    ["ok","Podman 6.2.1 connected"],["ok","Dashboard on 127.0.0.1:8765, password set"],
    ["warn","Disk 89% — 45 GB free"],["warn","7 containers on legacy host network (LAN-exposed)"],
    ["warn","Watchtower running with socket access"],["ok","Autostart enabled (systemd user unit)"],
    ["ok","Media folder writable, hardlinks work"],
  ].map(([sev,label])=>({sev,label})),
};

const fmtBytes = n => n==null ? "—" : new Intl.NumberFormat(undefined,{style:"unit",unit:n>=1e9?"gigabyte":"megabyte",maximumFractionDigits:1}).format(n/(n>=1e9?1e9:1e6));
const routes = [["overview","Overview"],["services","Services"],["activity","Activity"],["settings","Settings"]];

function useRoute(){
  const get=()=>{const r=location.hash.replace(/^#\/?/,"");return routes.some(([k])=>k===r)?r:"overview";};
  const [route,setRoute]=useState(get);
  useEffect(()=>{const f=()=>{setRoute(get());};addEventListener("hashchange",f);return()=>removeEventListener("hashchange",f);},[]);
  useEffect(()=>{document.title=`Nyams · ${routes.find(([k])=>k===route)[1]}`;
    document.querySelector("main h1")?.focus({preventScroll:true});},[route]);
  return route;
}

function Pill({s}){
  const label=!s.enabled?"Disabled":s.mode==="external"?"External":s.state==="running"?"Running":s.state==="stopped"?"Stopped":s.state;
  const cls=!s.enabled?"disabled":s.mode==="external"?"external":s.state;
  return html`<span class="pill"><span class="dot ${cls}" aria-hidden="true"></span>${label}</span>`;
}

const COLORS={jellyfin:"#7b5cd6",sonarr:"#2e9be6",radarr:"#e6b93d",lidarr:"#3fae6a",prowlarr:"#d65c5c",qbittorrent:"#4a7dd6",bazarr:"#c65cd6",seerr:"#5c8ad6",flaresolverr:"#d67b3d"};
const ICONS={overview:'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',services:'M4 6h16M4 12h16M4 18h16',activity:'M3 12h4l3-8 4 16 3-8h4',settings:'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2'};
function ServiceCard({s,act}){
  const ramPct=s.memoryBytes?Math.min(100,s.memoryBytes/4e8*100):0;
  return html`<article class="svc">
    <div class="svc-id"><span class="mono" style=${`background:${COLORS[s.name]||"#3b6fe0"}`} aria-hidden="true">${s.title.slice(0,1)}</span>
      <div style="min-width:0"><h3 title=${s.title}>${s.title}</h3><p title=${s.description}>${s.description}</p></div></div>
    <span><${Pill} s=${s}/></span>
    <span class="num">${s.mode==="external"?"External":s.port?`:${s.port}`:"—"}</span>
    <span class="ram"><span class="num">${s.memoryBytes?fmtBytes(s.memoryBytes)+" RAM":"—"}${s.cpuPercent!=null?` · ${s.cpuPercent}%`:""}</span>
      <span class="meter" role="img" aria-label=${`${s.title} memory`}><i style=${`width:${ramPct}%`}></i></span></span>
    <span class="svc-actions">
      ${s.url&&html`<a class="btn small primary" href=${s.url} target="_blank" rel="noopener noreferrer">Open</a>`}
      <button class="btn small ghost" onClick=${()=>act("manage",s)}>Manage</button>
      <button class="btn small ghost" onClick=${()=>act("logs",s)}>Logs</button>
      <button class="switch" role="switch" aria-checked=${s.enabled} aria-label=${`${s.enabled?"Disable":"Enable"} ${s.title}`}
        onClick=${()=>act("toggle",s)}></button>
    </span></article>`;
}
function ServiceTable({list,act}){
  return html`<div><div class="svc-head" aria-hidden="true"><span>Service</span><span>Status</span><span>Port</span><span>Memory · CPU</span><span></span></div>
  ${list.map(s=>html`<${ServiceCard} key=${s.name} s=${s} act=${act}/>` )}</div>`;
}

function Hero({d,act,score,verdict}){
  const r=d.resources;
  return html`<section class="hero" aria-label="Stack health">
    <div class="ring" style=${`--p:${score}`} role="img" aria-label=${`Health score ${score} of 100`}>
      <div class="ring-in"><b>${score}</b><span>health</span></div></div>
    <div><h2>${verdict}</h2>
      <p>${d.attention.length?`${d.attention.length} item${d.attention.length>1?"s":""} in the fix queue on the right. Wiring (download client, mappings, indexers) reconciles itself on start.`:"Podman connected, wiring reconciled, nothing needs you."}</p>
      <div class="chips">
        <span class="chip"><span class="dot running"></span>${d.summary.running} running</span>
        <span class="chip"><span class="dot stopped"></span>${d.summary.stopped} stopped</span>
        <span class="chip"><span class="dot external"></span>${d.summary.external} external</span>
        <span class="chip">Disk ${r.diskUsedPercent}% · ${fmtBytes(r.diskFreeBytes)} free</span>
        <span class="chip">RAM ${fmtBytes(r.memoryBytes)} / ${fmtBytes(r.hostMemoryBytes)}</span>
      </div></div>
    <div class="hero-actions">
      <button class="btn primary" onClick=${()=>act("start")}>Start stack</button>
      <button class="btn" onClick=${()=>act("restart")}>Restart</button>
      <button class="btn" onClick=${()=>act("update")}>Check updates</button>
      <button class="btn" onClick=${()=>act("backup")}>Back up now</button>
    </div></section>`;
}

function Overview({d,act}){
  const r=d.resources, bad=d.attention.filter(a=>a.sev==="bad").length;
  const score=Math.max(5,100-d.attention.length*7-(d.summary.stopped*4));
  const verdict=bad?"Needs a fix":d.attention.length?"Running, with warnings":"All healthy";
  return html`<div class="overview"><h1 tabindex="-1">Overview</h1><p class="sub">Health, fixes, services and this machine — one screen, nothing buried.</p>
  <${Hero} d=${d} act=${act} score=${score} verdict=${verdict}/>
  <div class="cols">
    <section class="panel" aria-label="Services"><h2>Services <span class="badge">${d.services.length}</span></h2>
      <${ServiceTable} list=${d.services} act=${act}/></section>
    <${Rail} d=${d} act=${act}/>
  </div></div>`;
}

function FixQueue({d,act}){ const r=d.resources; return html`<section class="panel" aria-label="Needs attention"><h2>Fix queue ${d.attention.length>0&&html`<span class="badge warn">${d.attention.length}</span>`}</h2>
        ${d.attention.length?html`<ol class="queue">${d.attention.map((a,i)=>html`<li key=${a.title}>
          <span class="qn ${a.sev}">${i+1}</span><div><strong>${a.title}</strong><p>${a.detail}</p>
          <button class="btn small ${a.sev==="bad"?"primary":""}" onClick=${()=>act("fix",a)}>${a.fix}</button></div></li>`)}</ol>`
        :html`<p class="desc">Nothing needs attention.</p>`}</section>`; }
function Machine({d,act}){ const r=d.resources; return html`<section class="panel" aria-label="This machine"><h2>This machine</h2>
        <div class="gauge"><span class="lbl">CPU</span><span class="meter" role="img" aria-label=${`CPU ${r.cpuPercent} percent`}><i style=${`width:${Math.min(100,r.cpuPercent)}%`}></i></span><b>${r.cpuPercent}%</b></div>
        <div class="gauge"><span class="lbl">RAM</span><span class="meter" role="img" aria-label="RAM usage"><i style=${`width:${r.memoryBytes/r.hostMemoryBytes*100}%`}></i></span><b>${fmtBytes(r.memoryBytes)}</b></div>
        <div class="gauge"><span class="lbl">Disk</span><span class="meter" role="img" aria-label=${`Disk ${r.diskUsedPercent} percent full`}><i class=${r.diskUsedPercent>=85?"hot":""} style=${`width:${r.diskUsedPercent}%`}></i></span><b>${r.diskUsedPercent}%</b></div>
        <p class="path">Media folder<br/><strong style="color:var(--text)">${d.mediaDirectory}</strong><br/>Hardlinks on · ${fmtBytes(r.diskFreeBytes)} free</p></section>`; }
function Feed({d,act}){ const r=d.resources; return html`<section class="panel" aria-label="Recent activity"><h2>Recent activity</h2>
        <ul class="feed">${d.jobs.map(j=>html`<li key=${j.id}><span class="dot ${j.status==="succeeded"?"running":"stopped"}" style="margin-top:7px"></span>
          <div><strong>${j.label}</strong><p>${j.detail}</p></div><span class="when">${j.when}</span></li>`)}</ul>
        <p style="margin:14px 0 0"><a href="#/activity">All activity →</a></p></section>`; }
function Rail({d,act}){
  return html`<div class="rail"><${FixQueue} d=${d} act=${act}/> <${Machine} d=${d} act=${act}/> <${Feed} d=${d} act=${act}/></div>`;
}

function Services({d,act}){
  const [q,setQ]=useState("");const [f,setF]=useState("all");
  const list=d.services.filter(s=>(f==="all"||(f==="attention"?s.state!=="running"&&s.mode!=="external":s.state===f||s.mode===f))
    &&(s.title+s.description).toLowerCase().includes(q.toLowerCase()));
  return html`<h1 tabindex="-1">Services</h1>
  <p class="sub">Open, restart, read logs, or disable any app. Wiring between apps is reconciled automatically — no manual Sonarr/Radarr edits.</p>
  <div class="toolbar">
    <div class="field"><label for="q">Search services</label>
      <input id="q" name="q" type="search" autocomplete="off" placeholder="e.g. sonarr…" value=${q} onInput=${e=>setQ(e.target.value)}/></div>
    <div class="field"><label for="f">Show</label>
      <select id="f" name="f" value=${f} onChange=${e=>setF(e.target.value)}>
        <option value="all">All ${d.services.length}</option><option value="running">Running</option>
        <option value="attention">Needs attention</option><option value="external">External</option></select></div>
    <a class="btn primary" href="#/settings">Edit configuration</a>
  </div>
  ${list.length?html`<section class="panel"><${ServiceTable} list=${list} act=${act}/></section>`
    :html`<p class="empty">No services match. <button class="btn small" onClick=${()=>{setQ("");setF("all");}}>Clear search and filter</button></p>`}`;
}

function Activity({d}){
  return html`<h1 tabindex="-1">Activity</h1>
  <p class="sub">Every operation Nyams ran, with the actual error and the fix — never a bare “HTTPError”.</p>
  <table><thead><tr><th>When</th><th>Operation</th><th>Result</th><th>Detail</th></tr></thead>
  <tbody>${d.jobs.map(j=>html`<tr key=${j.id}><td>${j.when}</td><td>${j.label}</td>
    <td><span class="sev ${j.status==="succeeded"?"ok":"bad"}">${j.status}</span></td><td>${j.detail}</td></tr>`)}</tbody></table>`;
}

function Settings({d,act}){
  return html`<h1 tabindex="-1">Settings</h1>
  <p class="sub">Configuration, health checks, and the dangerous stuff — clearly separated.</p>
  <h2>Configuration</h2>
  <div class="card"><dl class="kv">
    <dt>Media folder</dt><dd>${d.mediaDirectory}</dd>
    <dt>Dashboard</dt><dd>http://127.0.0.1:8765/ · password-only sign-in</dd>
    <dt>Autostart</dt><dd>On — starts with your login (systemd user unit)</dd>
    <dt>Updates</dt><dd>Notify only — never auto-recreate without rollback</dd>
    <dt>Version</dt><dd>Nyams ${d.version}</dd></dl>
    <div class="actions" style="margin-top:14px">
      <button class="btn primary" onClick=${()=>act("configure")}>Edit configuration</button>
      <button class="btn" onClick=${()=>act("backup")}>Back up now</button>
      <button class="btn" onClick=${()=>act("restore")}>Restore backup…</button>
    </div></div>
  <h2>Health checks (doctor)</h2>
  <ul class="queue">${d.doctor.map(c=>html`<li key=${c.label}>
    <span class="sev ${c.sev}">${c.sev==="ok"?"Pass":"Check"}</span><div class="what"><strong>${c.label}</strong></div></li>`)}</ul>
  <h2 style="margin-top:26px">Danger zone</h2>
  <div class="card"><p class="desc">Stop removes containers but keeps all data. Destroy deletes configuration and container data — media files are never touched, and you must type the stack name.</p>
    <div class="actions"><button class="btn" onClick=${()=>act("stop")}>Stop stack</button>
    <button class="btn danger" onClick=${()=>act("destroy")}>Destroy stack…</button></div></div>`;
}

function Sidebar({d,route,warn,theme,say}){
  return html`<aside class="side">
    <div class="brand"><span class="mark" aria-hidden="true">N</span>NYAMS<small>media stack manager</small></div>
    <nav aria-label="Main">${routes.map(([k,label])=>html`
      <a key=${k} href=${`#/${k}`} aria-current=${route===k?"page":null}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=${ICONS[k]}/></svg>${label}
      ${k==="overview"&&warn>0&&html`<span class="badge warn" aria-label=${`${warn} need attention`}>${warn}</span>`}
      ${k==="services"&&html`<span class="badge">${d.services.length}</span>`}</a>`)}</nav>
    <div class="side-foot">
      <div class="side-status"><strong>${d.summary.running} of ${d.summary.total} running</strong>
        127.0.0.1:8765 · autostart on<br/>Nyams ${d.version}</div>
      <div class="side-actions">
        <button class="btn small" onClick=${theme} aria-label="Toggle light or dark theme">Theme</button>
        <button class="btn small" onClick=${()=>say("Signed out.")}>Sign out</button>
      </div>
    </div>
  </aside>`;
}

function App(){
  const route=useRoute();
  const [d,setD]=useState(null);const [toast,setToast]=useState("");const [manage,setManage]=useState(null);
  const dlg=useRef(null);
  useEffect(()=>{let live=true;
    const load=()=>fetch("/api/state",{headers:{Accept:"application/json"}})
      .then(r=>{if(r.status===401){location.href="/login";throw 0;}if(!r.ok)throw 0;return r.json();})
      .then(s=>live&&setD(s)).catch(()=>live&&setD(prev=>prev||DEMO));
    load();const t=setInterval(()=>{if(!document.hidden)load();},10000);
    return()=>{live=false;clearInterval(t);};},[]);
  useEffect(()=>{if(manage)dlg.current?.showModal();},[manage]);
  const say=m=>{setToast(m);setTimeout(()=>setToast(""),4500);};
  const act=(kind,obj)=>{
    if(kind==="manage")return setManage(obj);
    if(kind==="toggle"){setD(p=>({...p,services:p.services.map(s=>s.name===obj.name?{...s,enabled:!s.enabled}:s)}));
      return say(`${obj.title} ${obj.enabled?"disabled":"enabled"} — applies on next start.`);}
    say({start:"Starting stack…",restart:"Restarting stack…",stop:"Stopping stack…",update:"Checking for updates…",
      backup:"Backup started — see Activity.",restore:"Choose a backup file to restore.",
      configure:"Opening configuration…",destroy:"Destroy needs typed confirmation.",
      logs:`Opening ${obj?.title} logs…`,fix:`${obj?.fix} — queued, see Activity.`}[kind]||"Queued.");
  };
  const theme=()=>{const el=document.documentElement;const next=el.dataset.theme==="dark"?"light":"dark";
    el.dataset.theme=next;try{localStorage.setItem("nyams-theme",next);}catch(_){}};
  if(!d)return html`<main id="main"><p role="status">Loading your stack…</p></main>`;
  const warn=d.attention?.length||0;
  return html`<div class="shell"><a class="skip" href="#main">Skip to content</a>
  <${Sidebar} d=${d} route=${route} warn=${warn} theme=${theme} say=${say}/>
  <main id="main">
    ${d.demo&&html`<p class="demo" role="status">Demo data — the Nyams API is not reachable from this prototype.</p>`}
    ${route==="overview"&&html`<${Overview} d=${d} act=${act}/>`}
    ${route==="services"&&html`<${Services} d=${d} act=${act}/>`}
    ${route==="activity"&&html`<${Activity} d=${d}/>`}
    ${route==="settings"&&html`<${Settings} d=${d} act=${act}/>`}
  <div role="status" aria-live="polite">${toast&&html`<div class="toast">${toast}</div>`}</div>
  ${manage&&html`<dialog ref=${dlg} aria-labelledby="manage-title" onClose=${()=>setManage(null)}>
    <h2 id="manage-title">Manage ${manage.title}</h2>
    <dl class="kv"><dt>Status</dt><dd>${manage.mode==="external"?"External":manage.state}</dd>
    <dt>Address</dt><dd>${manage.url||"—"}</dd>
    <dt>Memory</dt><dd>${fmtBytes(manage.memoryBytes)}</dd>
    <dt>Wiring</dt><dd>Reconciled automatically on start — download client, mappings, indexers.</dd></dl>
    <div class="actions" style="margin-top:16px">
      <button class="btn" onClick=${()=>say(`Restarting ${manage.title}…`)}>Restart</button>
      <button class="btn" onClick=${()=>say(`Updating ${manage.title}…`)}>Update</button>
      <button class="btn" onClick=${()=>say(`Opening ${manage.title} logs…`)}>Logs</button>
      <span style="flex:1"></span>
      <button class="btn primary" onClick=${()=>dlg.current.close()}>Done</button>
    </div></dialog>`}</main></div>`;
}
render(html`<${App}/>`, document.getElementById("app"));

# nyams doctor (Rust, squad G)

Dependencies: nyams-config (itself zero-dep) for the schema key
list — doctor keeps no copy of known .env keys — and nyams-arr
for the shared HTTP transport (ureq, proxy bypassed, redirects
refused), JSON (serde_json re-export) and Arr/qBittorrent
host/login/version classification, so doctor hand-rolls no
HTTP/JSON/classify copy that could drift from reconcile's.
Doctor keeps only outcome wording/diagnosis; https external
targets are still SKIPped from the host by design.
Build: `CARGO_TARGET_DIR=~/.cache/nyams-impl-g-target cargo test --offline`
(/tmp is a 512M tmpfs, full of swarm targets — keep target dir in $HOME.)

Implemented from nyams-rust-doctor-design.md:
- Engine: parallel scoped-thread checks, panic in a check = FAIL row,
  shared Ctx built once, exit 1 iff FAIL, text + `--json` renderers,
  stable ids, fix command mandatory on WARN/FAIL (constructor-enforced).
- Host: podman present (5s deadline), disk install/media/downloads
  via df (media disk mandatory — 89% WARNs), inotify, PUID=0 FAIL.
- Config: env lint (duplicate/unknown/weak+changeme password, .env
  mode via symlink target), compose drift (host-net incl. Seerr no
  exemption, 0.0.0.0 ports, bare-port loopback bypass, port
  collisions, watchtower), hardlink same-filesystem check.
- Containers: one ps snapshot parse, down=FAIL, host-net/LAN WARN.
- APIs: Arr identity via appName (wrong app on port FAILs), 401
  fail-fast API-key mismatch, X-Api-Key header only, no redirects;
  qBit version probe distinguishing reachable+ban (403 banned body,
  FAIL, restart to clear), reachable+auth-failed (one login attempt
  max, only after the WebUI root login page proves qBittorrent
  identity — credentials are never sent to a bare 401/403 service;
  `Fails.`/401 FAIL, fix credentials in dashboard/.env),
  reachable+auth-ok (`Ok.` or 204 PASS), down (refused), timeout/bind
  and squatter — a received HTTP response is never "not reachable",
  and framed responses complete without waiting for EOF;
  host-local qBittorrent.conf username/port/bind/bypass mismatches
  hint on non-PASS rows (never the password hash);
  wiring 403 banned-body FAILs, plain 403/401 PASSes when api.qbit's
  login was verified for the same target, otherwise WARNs
  auth-required; dashboard probe. Doctor parses .env with the
  config crate's parser (no local grammar copy).
- Wiring: Arr->qBit from inside container; target derived from config
  like reconcile (local container 8081, external URL as entered —
  this-machine external on 8080 resolves host=127.0.0.1 /
  bridge=host.containers.internal at that port, other machine as-is).

Verified: 12 tests pass, clippy pedantic clean, release binary 503K,
smoke run against empty install exits 1 with grouped FAIL/WARN/fix rows.

Not yet (integration): Arr /health surfacing, download-client/mapping
mismatch rows, Prowlarr fullSync/indexer rows, Jellyfin/Seerr/Bazarr
probes, RSS totals, doctor --fix. Pure outcome fns are ready to extend.

Media rows: `media.ferrofin` (whenever Ferrofin is in the enabled set:
admin-password seeding, plugin/unauth-stream note, floating `:latest`
+ one-way migrations + `backups/ferrofin-pre-update-*`, image-override
pin/downgrade warning, adoption state) and `media.vaapi` (one row per
enabled Jellyfin/Ferrofin: `MEDIA_VAAPI` auto/on/off vs that service's
own compose block `/dev/dri` device + `group_add` and the host's
`/dev/dri`; invalid mode FAILs, neither enabled SKIPs).

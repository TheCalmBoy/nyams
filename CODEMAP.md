# CODEMAP — nyams Rust workspace

Map of the Rust workspace (version `0.2.9`, edition 2021, MIT).
The old Python implementation is gone — no `src/`, `tests/*.py`,
`pyproject.toml`, or Python CI; this tree is Rust + the `ui/` sources.
Read this file before touching a crate; update it when a
responsibility moves.

## Shape

```
Cargo.toml                  workspace: 9 members, [profile.release] thin LTO
crates/
  config/     nyams-config     typed .env config            (zero deps)
  compose/    nyams-compose    pure compose generation      (zero deps)
  podman/     nyams-podman     podman subprocess + parsers  (zero deps)
  arr/        nyams-arr        Arr/Prowlarr/qBit clients + planner (serde_json, ureq)
  dashboard/  nyams-dashboard  std-only HTTP server         (zero deps)
  cli/        nyams-cli        argv parsing, help, completions (zero deps)
  backup/     nyams-backup     deterministic tar.gz backup  (flate2, sha2)
  doctor/     nyams-doctor     read-only health checks      (zero deps)
  nyams/      nyams            integration binary: wires all of the above
ui/                           Preact dashboard UI (see "Dashboard UI")
```

Dependency rule: library crates never depend on each other (except via
the `nyams` integration crate). `nyams-compose::Config` is deliberately
*not* `nyams-config::Config` — the integrator maps one to the other
(`crates/nyams/src/stack.rs::compose_config`), so compose stays a pure
function of plain data and golden-testable. Same pattern elsewhere:
doctor takes a plain `Ctx`, dashboard takes callbacks, arr takes a
`Transport` trait. All cross-crate wiring lives in `crates/nyams/`.

## Library crates

### `crates/config` — `nyams-config`
Typed configuration; the `.env` file is the single source of truth.
- `src/config.rs` — one schema table (75 Python-compatible keys) drives
  parse/cast/defaults/render/unknown-key detection. Key types:
  `Config` (all fields pub, plus `unknown`, `comments`, `warnings`),
  `Mode::{Local,External}`, `DefaultsCtx` (injected home/uid/gid/tz so
  defaults are testable), `ConfigError(Vec<String>)` — *every* problem
  reported at once with `path:line:key`, never silent defaults.
  API: `Config::load(path)` (missing file = defaults; corrupt = error;
  `NYAMS_*` process-env overrides), `Config::from_str(..)`,
  `cfg.render()`, `cfg.save(path)` (atomic, 0600, symlink-refusing,
  one-time `.env.pre-rust` backup, no-op if unchanged),
  `cfg.ensure_admin_password()`, `cfg.session_ttl_hours()`.
  Secrets redacted in `Debug`. `MEDIA_VAAPI=auto|on|off` (default
  auto) + Ferrofin `:latest`/one-way-migration warnings when enabled.
  Dashboard defaults: host `127.0.0.1`,
  port `8765`, password-only (`NYAMS_ADMIN_USERNAME` ignored + warning).
- `src/envfile.rs` — strict dotenv-subset parser + atomic writer:
  `parse_env(text, source) -> ParseOutcome`, `Entry`, `atomic_write`.
  No `${}` interpolation (error), single-quoted = literal, `$$` escape
  in double-quoted/unquoted, duplicate keys error, size caps.
- Tests: `tests/config.rs` (14) — defaults parity, legacy user `.env`
  shape, corrupt-input error listing, quoting round-trips, save modes.

### `crates/compose` — `nyams-compose`
Pure compose generation: `render(&Config) -> Result<Rendered, Error>`.
No fs/podman/clock/env reads; all host facts arrive in its `Config`.
Validation runs before any byte is produced — on error the caller
writes nothing (port collisions incl. dashboard port, PUID/PGID 0,
layout escape, VPN without credentials, image-override syntax,
custom-service ports must carry a loopback `host_ip` in every form).
- Key types: `Config` (plain-data input), `Mode::{Local,External,Disabled}`,
  `MediaService::{Jellyfin,Emby,Plex,Silo,None}` (XOR by construction),
  `Layout::{Trash,Custom{..}}` with `paths()` → container roots,
  `PortSpec`, `CustomService`, `Rendered { compose_yaml, warnings, desired }`,
  `DesiredState { tv/movies/music roots, torrent_save_root, categories,
  services, lan_exposed }` — the one desired-state derivation shared
  with reconcile; do not re-derive paths/categories elsewhere.
  `parse_image_overrides(raw)` for `NYAMS_IMAGE_OVERRIDES`.
- Catalog (in `build_services`): media server XOR, qbittorrent
  (+6881 tcp/udp peer port), sabnzbd, sonarr/radarr/lidarr, prowlarr
  (bridge + service DNS), bazarr, flaresolverr, seerr (bridge +
  loopback), unpackerr, recyclarr, watchtower (label-scoped),
  gluetun (VPN netns, health-gated `depends_on`), custom services.
  Invariants: explicit `networks.nyams`, no `network_mode: host`,
  loopback publishing unless LAN opt-in, identical
  `${MEDIA_DIRECTORY}:/data` in every media container, healthcheck on
  every service, `nyams.install-id` label everywhere. Ferrofin floats
  on `FERROFIN_IMAGE` (`:latest`, override pin = downgrade warning);
  Jellyfin+Ferrofin VAAPI via caller-resolved `vaapi_passthrough` /
  `vaapi_group_add` (numeric host GIDs) — render never stats `/dev/dri`.
- `src/yaml.rs` — hand-rolled deterministic YAML emitter (`Yaml` enum,
  BTreeMap ordering). Emit-only, byte-identical regen is a hard
  requirement (golden tests, clean diffs, no-op rewrites).
- Tests: `tests/compose.rs` (15 integration + 2 unit) — invariants,
  determinism, per-service network/port rules, validation errors.
  `examples/print.rs` dumps a sample compose file.

### `crates/podman` — `nyams-podman`
All podman subprocess work; `std::process::Command` only, plus a small
built-in JSON reader for `podman ps/stats --format json`.
- `src/podman.rs` (whole crate; `src/lib.rs` just re-exports it).
  Key type `Podman { binary, install_dir, project }`:
  `Podman::new(install_dir)`, `with_binary(..)` (test injection),
  `compose_command(args)`, `run/run_unchecked/run_streaming/run_inherit`
  (timeouts, tail-capped capture `MAX_CAPTURE_BYTES`, streaming lines
  for dashboard jobs), compose ops `up/stop/restart/pull/down/
  compose_rm/compose_remove_service/logs/logs_follow` (empty services
  = whole project; `--remove-orphans` only on full `up`), direct ops
  `pause/unpause/rm_force`, queries `version/info_version/is_rootless/
  compose_version/network_mode/is_host_network/container_state/exec/
  list_containers/managed_containers/stats/containers_exist`.
  Every invocation: `PODMAN_COMPOSE_PROVIDER=podman-compose`,
  `podman compose --project-name nyams --file podman-compose.yml`,
  cwd = install dir, finite timeouts (`TIMEOUT_PS/STOP/COMPOSE/ACTION`),
  service names validated before spawn (flag-injection guard).
- Status types: `ContainerState` (+`parse`, `is_running`), `ContainerStatus`
  (service label, ports, labels), `PortMapping`, `ServiceStatus`,
  `ContainerStats` (CPU % is per-one-core, as podman reports),
  `merge_service_status(expected, containers)`, pure parsers
  `parse_ps_json` / `parse_stats_json` (array, object, or NDJSON;
  garbage = `Error::Parse`, never silent `[]`).
- Errors: typed `Error::{NotFound,Io,Timeout,Exit,InvalidNames,
  ComposeMissing,Parse}`; `Error::detail()` = stderr-or-stdout.
- Tests: in-module `#[cfg(test)]` (11) — fake-podman shell script via
  `with_binary` (argv/env/cwd, exit codes, timeout kill, streaming),
  canned-JSON parser cases. No `tests/` dir.

### `crates/arr` — `nyams-arr`
Blocking Arr/Prowlarr/qBittorrent API clients + pure reconcile planner.
No tokio/reqwest. Deps: `serde_json`, `ureq` (feature `http`, default;
no TLS — see gaps).
- `src/lib.rs` (single module). Key types: `Transport` trait (no
  redirects, 4 MiB body cap) + `UreqTransport`; `Secret` (redacted
  Debug, wiped on drop); typed `ApiError::{Unreachable,Auth,Http,
  Redirect,Malformed,Banned,LoginFailed}` (401 = fail fast, never a
  retry loop; qBit ban is terminal for credentials);
  `ArrKind::{Sonarr,Radarr,Lidarr,Prowlarr}` (api version, default
  port, category field, Prowlarr sync categories, managed names);
  `ArrClient` (system status/`wait_ready`, health, download clients +
  schema, remote path mappings, root folders, host config, Prowlarr
  applications + `trigger_indexer_sync`; `X-Api-Key` header only);
  `QbitClient::verify_login` (exactly one attempt, `Ok.`/`Fails.`
  body check) + `version`.
- Planner (pure diff, idempotent — re-planning after apply = `Noop`):
  `DesiredClient/DesiredMapping/DesiredApplication` in,
  `Action::{CreateClient,UpdateClient{adopted},CreateMapping,
  UpdateMapping,CreateApplication,UpdateApplication,Noop,Skip}` out,
  via `plan_download_client` / `plan_remote_path_mapping` /
  `plan_application` (+ `build_create_client/application` from schema
  templates). Rules: only `qBittorrent (NYAMS)` / `<App> (NYAMS)`
  objects fully managed; this-machine-alias objects adopted only when
  qBit is this machine (routing fields corrected, name/category/
  credentials kept); unknown Arr fields preserved (PUT is full-object
  replace); Prowlarr `fullSync` + categories, never `addOnly`.
  Helpers: `resolve_qbit_host(entered, arr_host_network)`
  (host-net → `127.0.0.1`, bridge → `host.containers.internal`,
  remote → as entered), `is_this_machine`, `field_value/merge_fields`,
  `sanitize_body`.
- Tests: `tests/arr.rs` (12) — scripted fake `Transport`, planner
  managed/adopted/create/Noop cases, real-socket ureq mock.

### `crates/dashboard` — `nyams-dashboard`
Std-only HTTP server; bounded thread-per-connection (cap 32 default,
excess = immediate 503). The parser is the security boundary, owned
here on purpose: one request per connection, strict reject-by-default
limits (request line/headers/body caps, timeouts, no
Transfer-Encoding, duplicate Content-Length → 400, HTTP/1.0|1.1 only).
- `src/lib.rs` — key types `Dashboard`, `Config { password, max_conns,
  session_ttl, extra_hosts, state_json, api_handler }`.
  The two callbacks are the integration seam: `state_json: Fn() -> String`
  supplies `GET /api/state`; `api_handler: Fn(method, path, body) ->
  (status, content_type, body)` handles every other `/api/*` route and
  `GET /configure`, called only after auth + CSRF pass.
  `Dashboard::new(cfg)`, `serve(addr)` (busy port = clear error, never
  a randomized port), `serve_listener(listener)` (tests).
  Routes owned here: `GET /` (auth, else 303 → `/login`),
  `GET|POST /login` (password-only), `POST /logout`,
  `GET /api/state`, `GET /healthz`.
  Auth: login rate limit 5 failures/5 min/IP (slot reserved before
  credential check), server-side sessions (32 B urandom, only
  SHA-256(sid) stored, credential-fingerprint bound so rotation
  revokes, absolute TTL, cap 64 evict-oldest, HttpOnly
  SameSite=Strict cookie `nyams_session`), CSRF token derived from
  sid+fingerprint (header `x-csrf-token`, form field, or JSON `csrf`),
  Host allowlist + Origin check canonicalizing loopback spellings,
  CSP with per-process nonce, HTML errors on browser routes / JSON
  only under `/api/`. Templates are `include_str!`'d from
  `templates/login.html` + `templates/dashboard.html` with
  `{{NONCE}}`/`{{CSRF}}` single-pass substitution.
- `src/sha256.rs` — hand-rolled SHA-256 + constant-time compare
  (NIST-vector tested); delete if the binary takes `sha2` anyway.
- Tests: `tests/http.rs` (7) — raw-socket login/session/logout,
  parallel rate-limit burst, smuggling-shape rejects, bounded-conn
  503 + recovery, session-cap eviction.

### `crates/cli` — `nyams-cli`
Std-only argv layer; parsing/help/completions only, no side effects.
- `src/lib.rs` — key types: `Command` enum (18 named commands + `Bare`
  + `Version`/`Help`/`CompleteServices`), `AutostartAction`, `Shell`,
  `BackupMode` (precedence verify > list > create), `UsageError`,
  `exit::{OK=0, FAILURE=1, USAGE=2}`, `Confirm`.
  API: `parse/parse_slice(args) -> Result<Command, UsageError>`,
  `validate_services(&cmd, &known)` (did-you-mean + valid list; empty
  known list = pass-through), `service_names_from_compose(yaml)`,
  `help_text(topic)`, `version_line()`, `completion_script(shell)`
  (fish/bash/zsh, printed, never edits rc files; service names dynamic
  via hidden `__complete-services`), `confirm_answer/typed_confirm`
  (cancel/EOF = exit 0 uniformly), `suggest` (Levenshtein).
  Bare `nyams` = start stack + dashboard, not help. Dashboard port
  flag is `Option<u16>`; precedence `--port` > `.env` > 8765 is the
  integrator's job.
- Tests: `tests/cli.rs` (16) — every command parses, flag forms,
  port range, backup precedence, confirm semantics.

### `crates/backup` — `nyams-backup`
Backup v2 core: deterministic ustar+gzip (hand-rolled strict framing),
manifest + sha256 sidecar. Deps: `flate2`, `sha2` only.
- `src/lib.rs` — key types `BackupOptions`, `Created`, `Manifest`,
  `FileEntry`, `Listed`, `Error::{Io,Corrupt,Refused}`.
  API: `create_backup(&opts)` (`.partial` + O_EXCL 0600 → fsync →
  rename → sidecar; preflight aborts on unreadable/container-owned
  files; escaping symlinks skipped+reported; re-hash while copying),
  `verify_backup(path)`, `verify_or_extract(path, Option<staging>)`
  (regular files only, no `..`/absolute/setuid, manifest-exact member
  set, staging containment, `.env` forced 0600), `sidecar_status`,
  `list_backups`. Deterministic bytes: sorted members, uid/gid 0,
  caller-supplied epoch, gzip mtime 0.
  Caller owns: stopping/restarting containers, destination validation
  + free space, restore swap/retention, destroy, locking.
- Tests: `tests/backup.rs` (round-trip, determinism, corruption) +
  `tests/adversarial.rs` (crafted tar-slip/setuid/manifest attacks).

### `crates/doctor` — `nyams-doctor`
Read-only diagnostics; never mutates, never retry-logins. Std-only,
clippy pedantic. `src/lib.rs` only re-exports `pub mod doctor`.
- `src/doctor/mod.rs` — engine: `Ctx` (install dir, parsed `.env`,
  raw env/compose text, one `podman ps` snapshot, probe timeout —
  built once by the integrator), `Check { id, section, run }`,
  `registry()` (12 checks), `run_all(ctx, checks)` (scoped thread per
  check, panic = FAIL row), `exit_code` (1 iff any FAIL).
- `src/doctor/check.rs` — `Status::{Pass,Warn,Fail,Skip}`,
  `Section::{Host,Config,Containers,Api,Wiring}`, `Outcome`
  (WARN/FAIL constructors require a fix string).
- `src/doctor/host.rs` — podman present, disk install/media/downloads
  (media disk mandatory), inotify, PUID=0. `run_timeout` helper.
- `src/doctor/config.rs` — env lint (duplicate/unknown/weak password,
  `.env` mode), compose drift (host-net incl. Seerr, 0.0.0.0 ports,
  port collisions, watchtower), hardlink same-filesystem,
  `media.ferrofin` (enabled-set aware: `:latest`/one-way-migration/
  pre-upgrade-backup + override-pin downgrade warnings) and
  `media.vaapi` (per-Jellyfin/Ferrofin-block `/dev/dri` + `group_add`
  vs `MEDIA_VAAPI` auto/on/off and host `/dev/dri`).
- `src/doctor/containers.rs` — one ps snapshot → per-container rows
  (down = FAIL, host-net/LAN = WARN).
- `src/doctor/api.rs` — minimal loopback HTTP GET; Arr identity via
  `appName`, 401 fail-fast, qBit version/ban probe, dashboard probe.
- `src/doctor/wiring.rs` — Arr→qBit reachability from inside the
  container, expected host derived from network mode.
- `src/doctor/render.rs` — `render_text(outcomes, verbose)`,
  `render_json(outcomes)` (stable ids, reused by the dashboard).
- Tests: `tests/doctor.rs` (12) — pure outcome functions + one
  real-socket probe. Known breakage at map time: it imports the old
  crate name `nyams_rust_impl_g`; must become `nyams_doctor`.

## Integration crate — `crates/nyams` (binary `nyams`)

`src/main.rs` is one line: `exit(nyams::run())`. `src/lib.rs` holds
the shared context and module list:

```rust
pub struct App { pub cfg: Config, pub install_dir: PathBuf,
                 pub env_path: PathBuf, pub podman: Podman }
App::load()   // $NYAMS_INSTALL_DIR else ~/.config/nyams; loads .env
              // (missing = defaults, corrupt = error); INSTALL_DIRECTORY
              // in .env wins; builds Podman for the install dir
app.compose_path()  // <install_dir>/podman-compose.yml
```

Every operation module takes `&App` first and returns
`Result<_, String>` (message = user-facing error) unless noted.
Confirmations/prompts live in `app.rs`; operation modules stay
non-interactive. Integration modules were landing squad-by-squad at
map time — a module whose whole body is `// filled by integration
squad` is a stub whose contract is the one below (and in `app.rs`'s
header comment); check the file before assuming it exists.

| Module | Responsibility |
|---|---|
| `app.rs` | CLI dispatch: parse via `nyams-cli`, no-config commands first (version/help/completions/`__complete-services` work with corrupt `.env`), `App::load`, validate services against compose on disk, route to ops, own all confirmations (cancel = exit 0), post-start reconcile/autostart as best-effort warnings. Bare = start if compose exists, then dashboard either way; `install` = dashboard at `/configure`. |
| `stack.rs` | Config→compose mapping (`compose_config`), `regenerate` (render + atomic 0644 write only if changed, symlink-refusing), start/stop/restart/remove/destroy-containers/status/logs. Start/restart regenerate first; stop/remove/destroy never regenerate (broken config can't block teardown). Status merges `DesiredState.services` ∪ actual containers with `podman.stats()`, flags LAN/host-net. |
| `reconcile.rs` | Apply-loop over `nyams-arr`: build clients from config (local loopback URLs + API keys, or external URLs), `wait_ready`, fetch → plan → apply download client + remote path mapping per Arr app, Prowlarr applications; `reconcile_all` (post-start/save, best-effort) and `sync_prowlarr`. Host resolution from container network mode via `podman.is_host_network` + `resolve_qbit_host`. Never manual Sonarr/Radarr edits — this module is why. |
| `state.rs` | Dashboard snapshot builder behind `state_json`: config + `list_containers`/`stats` + doctor rows + jobs + operations/connections/catalog/backupMatrix/backups/updates (0.3.5 UI contract) + disk/resources → the JSON shape `ui/app.js` consumes (see UI). Owns caching/single-flight so 10 s polls don't stampede podman. |
| `dashboard_api.rs` | `serve(&App, port, open_browser, start_path)`: ensure admin password, build `nyams_dashboard::Config` (password, session TTL, host/port from config), wire `state_json` → `state.rs`, `api_handler` → service actions/logs/jobs/configure routes, open browser. Busy port surfaces the dashboard crate's error. |
| `configure.rs` | Configure wizard backend: form/state ↔ `Config` fields, validate, `cfg.save(.env)`, regenerate compose, restart/reconcile. The save path that migrates legacy host-net installs to loopback bridge. |
| `install_lock.rs` | Inter-process single-mutator lock: `flock` on `<install>/.nyams.lock` (std-only, direct libc FFI), fail-fast naming the holder; taken only at mutating entry points (CLI dispatch, dashboard jobs/config save), never by internal helpers or read-only commands. Restore also pre-locks the staging tree so the swap lands already locked. |
| `operations.rs` | Persistent operation records (`operations.json`, last 200) + append-only `operations-audit.log`, cancel/retry descriptors (confirm-gated/config-save never replayable), restart repair to failed/interrupted, redaction, and the pure plan/diff preview behind `GET /api/plan`. |
| `jobs.rs` | Activity ring: `Job { id, label, status, when, detail }`, last 50, persisted best-effort to `<install_dir>/jobs.json` (`record/record_in`, `list/list_in`); corrupt file = empty history, never fatal. |
| `backup_ops.rs` | CLI/dashboard backup/restore/destroy-data around `nyams-backup`: destination validation, stop/restart guard, verify-before-touch restore, swap + snapshot retention, legacy zip handling, typed-confirm destroy targets with path-safety refusals (`/`, `$HOME`, ancestors, symlinks, unmarked dirs). |
| `doctor_ops.rs` | Build doctor `Ctx` (read `.env`/compose, one ps snapshot), run registry, render text/JSON, `--fix` = deterministic repairs only (regenerate + reconcile class), return exit code. |
| `autostart.rs` | systemd user unit `nyams-dashboard.service` (`<exe> dashboard --no-browser`, MemoryMax=64M) + `ensure_dashboard` on full start; flag `NYAMS_DASHBOARD_AUTOSTART` rides in `Config::unknown`; detached-spawn fallback without systemd; best-effort, never fails `start`. |
| `update.rs` | Pull images + restart (scoped or whole stack), record job; replaces watchtower. Hold/ignore file (`.nyams-update-holds`, dashboard hold/release), pre-update config snapshots + TRANSACTION.txt, undo availability/execution (snapshot restore + previous-digest pin). Ferrofin guard when targeted: one-way-migration warning, image digest/id before/after, stop-if-running + `config/ferrofin` database-subset backup to `backups/ferrofin-pre-update-*` before pull (abort + restart Ferrofin on backup/pull failure). |
| `vpn.rs` | `check-vpn`: egress IP via gluetun container exec (`podman.exec`, fixed argv only) vs host IP; exit 0 only if masked. |

No tests dir in this crate yet; integration coverage is the library
crates' suites plus end-to-end runs against a real install.

## Data flow

```
~/.config/nyams/.env
  │  nyams-config::Config::load        (strict; corrupt = error, all problems listed)
  ▼
App { cfg, install_dir, env_path, podman }          crates/nyams/src/lib.rs
  │
  ├─ stack::compose_config(&App) ──► nyams_compose::Config (plain data;
  │     rootless from podman.is_rootless(), install-id from install path)
  │        │  nyams_compose::render(&cfg)   (pure; validation before bytes)
  │        ▼
  │     Rendered { compose_yaml, warnings, desired: DesiredState }
  │        │  stack::regenerate: atomic write iff changed, 0644
  │        ▼
  │     <install_dir>/podman-compose.yml
  │        │  nyams_podman::Podman::up/stop/restart/down/logs/…
  │        │  (podman compose --project-name nyams, cwd = install dir)
  │        ▼
  │     containers on networks.nyams, loopback-published, healthchecked
  │
  ├─ reconcile (after start/restart/update/configure-save; best-effort)
  │     DesiredState (roots, categories) + cfg (URLs, API keys, qBit creds)
  │       + podman.is_host_network(arr) ─► resolve_qbit_host
  │     ─► nyams_arr::{ArrClient,QbitClient} over UreqTransport
  │     ─► fetch actual ─► plan_* (pure) ─► Action ─► create/update calls
  │     Prowlarr: plan_application (fullSync) + trigger_indexer_sync
  │
  └─ dashboard (nyams_dashboard::Dashboard::serve, fixed port 8765)
        GET /            ─► embedded Preact UI (ui/dist/index.html)
        GET /api/state   ─► state.rs snapshot:
                              cfg + podman.list_containers()/stats()
                              + merge_service_status(DesiredState.services, …)
                              + doctor render_json rows + jobs::list
                              + disk/resources ─► JSON ─► ui/app.js poll (10 s)
        /api/*, /configure ─► dashboard_api::api_handler (auth+CSRF already
                              enforced by nyams-dashboard) ─► stack /
                              configure / backup_ops / jobs operations,
                              long ops recorded via jobs::record
        POST /login|/logout ─► nyams-dashboard sessions (password from .env)
```

Side flows: `backup_ops` → `nyams-backup` (stop guard → create/verify/
extract → restart); `doctor_ops` → `nyams-doctor` registry over a
`Ctx` snapshot; `update` → `podman.pull` + restart + reconcile;
`autostart::ensure_dashboard` after full start; CLI commands enter
through `app.rs` dispatch, dashboard actions through `api_handler` —
both land on the same operation modules.

## Dashboard UI (`ui/`)

Preact + htm, no bundler, no CDN at runtime. Source of truth:

- `ui/app.js` — the whole app (hash routes `#/overview|services|
  activity|settings`, polls `GET /api/state` every 10 s, 401 → `/login`;
  no demo data — a broken API renders an honest error).
- `ui/styles.css` — all styling (dark default, light via
  `data-theme`, toggle persisted in `localStorage`).
- `ui/index.html` — HTML shell the build inlines into; carries the
  `{{NONCE}}` theme script and the `const CSRF = '{{CSRF}}';`
  hand-off the server substitutes per session.
- `ui/vendor/` — pinned `preact.min.js` + `hooks.umd.js` (10.26.9),
  `htm.umd.js` (3.1.1); versions/hashes in `ui/vendor/SOURCE.md`.
- `crates/dashboard/build.rs` — inlines css + vendor + `app.js`
  into the single `ui/dist/index.html` that Rust embeds via
  `include_str!` (dashboard crate and `crates/nyams` dashboard API;
  dashboard is a dependency of `nyams`, so generation runs first).
  It fails the build if the `{{NONCE}}`/`{{CSRF}}` placeholders, the
  CSRF declaration, or per-script nonces are missing, or if demo/
  personal strings creep in. Writes only when bytes change.

`ui/dist/` is gitignored build output — never commit it. Editing
`app.js`/`styles.css`/`index.html`/vendor is enough; the next
`cargo check`/`build` regenerates and re-embeds the page (deleting
`ui/dist/` is also fine, it is regenerated). UI regression tests:
`node ui/app.test.mjs`. Login page stays
`crates/dashboard/templates/login.html` (server-rendered, no Preact).

## Build rules

- **One cargo at a time.** Squads share this box; parallel cargo runs
  thrash CPU/RAM and the target-dir lock. Check nobody else is
  building before starting, and don't leave one running.
- **Persistent shared target dir** (the default `/tmp` is a small
  tmpfs and fills under swarm load; per-squad target dirs waste
  gigabytes and lose incrementality):

  ```fish
  set -x CARGO_TARGET_DIR $HOME/.cache/nyams-target
  ```

- **Check loop, not build loop.** Iterate with
  `cargo check --workspace` (or `-p <crate>`), then
  `cargo test -p <crate>` for the crate you touched,
  `cargo clippy --all-targets -- -D warnings` before handing off.
  `--offline` when the registry cache is warm (deps are only
  `serde_json`, `ureq`, `flate2`, `sha2`). Full-workspace
  `cargo test` once at integration, not per edit.
- **No fat LTO locally.** Workspace `[profile.release]` is
  `opt-level=3, lto="thin", strip=true, panic="unwind"` — keep it
  (unwind is load-bearing: `catch_unwind` isolation, see Cargo.toml).
  Don't add `lto="fat"`/`codegen-units=1` for local builds; the
  size/RAM win isn't worth the link time on this machine. Local
  `--release` is for smoke/size checks only.
- **Release builds happen in CI**, on tag, producing the Arch package
  users install: `.github/workflows/rust.yml` (check/clippy/test on
  main + PRs) and `arch-package.yml` + `packaging/arch/PKGBUILD`
  (Rust binary package, clean-install smoke). There is no Python CI
  or wheel anymore; don't ship a local binary as a release.
- Stray per-crate `Cargo.lock` files and dashboard run artifacts
  (`crates/dashboard/{cookies,pid,server.log}`) are squad leftovers,
  not source; the workspace lockfile is the one that counts.

## Known gaps / seams (at map time)

- Integration modules landing concurrently; signatures in `app.rs`'s
  contract comment vs. landed modules (e.g. `stack::*` returning
  `Result<String, String>` with reconcile/autostart folded in) were
  still being reconciled — the coordinator's merge decides.
- `crates/doctor/tests/doctor.rs` imports stale `nyams_rust_impl_g`.
- `nyams-arr` has no TLS feature declared (`ureq` without rustls):
  external `https://` Arr/Prowlarr/qBit URLs need
  `tls = ["http", "ureq/rustls"]` wired in packaging.
- `stack::compose_config` defaults layout=TRaSH, LAN opt-ins=none,
  custom services=none (only the disabled list comes from config);
  config has no keys for those yet. `MEDIA_SERVICE=emby` is accepted
  by compose but not by the config cast (`jellyfin|silo|plex`).

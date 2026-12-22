# nyams-podman

Podman subprocess management for the NYAMS Rust rewrite. **Zero
dependencies** — `std::process::Command` plus a small built-in JSON
reader for `podman ps/stats --format json`. The entire implementation
is `src/podman.rs` (~1500 lines incl. tests); copy it into the main
crate as a module or depend on this crate.

Ported from Python `containers.py` / `management.py` / `parse.py`:
compose invocation (`--project-name nyams --file podman-compose.yml`,
cwd = install dir, `PODMAN_COMPOSE_PROVIDER=podman-compose`), timeouts
(ps 30s, stop/down 300s, up/pull/restart 900s, actions 25s), service
name validation before spawn, project-label `ps` filter, service label
resolution, stats percent/byte parsing.

## API sketch

```rust
use nyams_podman::{Podman, ContainerState, merge_service_status};

let pm = Podman::new("/home/user/.config/nyams"); // install dir
pm.up(&[])?;                    // compose up -d --remove-orphans
pm.up(&["jellyfin"])?;          // partial: no --remove-orphans
pm.stop(&["sonarr"])?; pm.restart(&[])?; pm.pull(&[])?;
pm.down(false)?;                // down --remove-orphans (true = --volumes)
pm.logs("jellyfin", 200)?;      // captured, --no-color --tail=200
pm.logs_follow("jellyfin")?;    // inherited stdio, no timeout
pm.pause("nyams-sonarr")?; pm.unpause("nyams-sonarr")?;
pm.rm_force("nyams-sonarr")?;   // podman rm --force -- <name>

let containers = pm.list_containers()?;          // Vec<ContainerStatus>
let merged = merge_service_status(&["jellyfin", "sonarr"], &containers);
let stats = pm.stats()?;        // cpu_percent is per-ONE-core, as podman reports
let managed = pm.managed_containers("jellyfin")?; // label-verified

// Dashboard jobs: stream merged stdout+stderr lines as they arrive.
let out = pm.run_streaming(&pm.compose_command(&["up", "-d"]),
    Some(pm.install_dir()), Some(nyams_podman::TIMEOUT_COMPOSE),
    |line| append_job_output(line))?;
```

Errors are typed: `Error::NotFound` (podman not in PATH),
`Error::Timeout` (child killed, partial output attached),
`Error::Exit { code, stdout, stderr }` (`.detail()` = stderr-or-stdout),
`Error::InvalidNames` (rejected before spawn), `Error::ComposeMissing`,
`Error::Parse`.

Status parsing (`parse_ps_json` / `parse_stats_json`, pure and public)
accepts a JSON array, a single object, or NDJSON; handles `Names`
array/string/`NamesStr`, both compose service labels, `State` missing
(derived from human `Status`), port variants, and stats field variants
(`CPUPerc`/`cpu_percent`, `MemUsage` MiB vs MB). Non-empty garbage is
`Error::Parse` rather than Python's silent `[]`.

## Notes / gaps

- Captured output is tail-capped at 1 MiB per stream (`Output.truncated`);
  reader threads drain pipes fully, and partial output survives a
  timeout kill even if a grandchild holds the pipe.
- No real podman on this box: subprocess tests drive a fake podman
  shell script via `Podman::with_binary(...)` (argv/env/cwd asserted,
  exit-3, timeout-kill, streaming). Parser tests use canned podman
  JSON. Verify once against real podman output on the user's PC.
- Not covered (other modules' turf): reconcile-after-start, destroy
  path safety, dashboard snapshot/health aggregation — this module
  provides `list_containers`/`stats`/`merge_service_status` for that.
- `cargo fmt` unavailable in this toolchain; clippy clean, 10 tests pass.

## impl-h additions
`info_version()`, `is_rootless()`, `compose_version()` (doctor),
`network_mode()`/`is_host_network()` (inspect; absent container =
Ok(None), other failures typed Err), `container_state()` exact-name,
`exec(container, argv, timeout)` (VPN checks; fixed caller argv only).
Verified: `cargo test` 11 passed, `cargo clippy --all-targets -D warnings`
clean. `cargo fmt` component not installed in this toolchain.

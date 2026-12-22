# nyams-arr (implementation squad D)

Rust Arr/Prowlarr/qBittorrent clients + declarative reconcile planner,
per `~/workspace/nyams-rust-api-clients-design.md`. Blocking IO only,
no tokio/reqwest. Deps: `serde_json`, `ureq` (no TLS by default;
add `tls = ["http", "ureq/rustls"]` for external https in packaging).

- `Transport` trait (no redirects, 4MiB body cap) + `UreqTransport`.
- Typed `ApiError`: Auth (401 fail-fast), Redirect refused, Http with
  sanitized body, Malformed, qBit `Banned`/`LoginFailed`.
- `ArrClient`: status/wait_ready/health, download clients + schema,
  remote path mappings, root folders, host config, Prowlarr
  applications + indexer-sync trigger. X-Api-Key header only.
- Pure planner: `plan_download_client` (managed/adopted-this-machine/
  create, unknown fields preserved, idempotent Noop),
  `plan_remote_path_mapping` (fixes stale host + wrong localPath),
  `plan_application` (fullSync + sync categories, never addOnly).
- `QbitClient::verify_login`: one attempt, `Ok.`/`Fails.` body check,
  ban-typed 403 — no credential retry loop.
- `resolve_qbit_host`: host-net 127.0.0.1 / bridge
  host.containers.internal / remote as entered.

## Verify

```sh
export PATH=$HOME/.cargo/bin:$PATH
# /tmp is a 512M tmpfs and fills under swarm load: keep target on disk
export CARGO_TARGET_DIR=$HOME/workspace/.target-impl-d
cargo test --offline    # 12 tests incl. real-socket ureq mock
cargo clippy --offline --all-targets
```

Not yet: apply-loop orchestration (fetch→plan→apply per app, parallel
readiness), FlareSolverr tag/proxy, root-folder/host-config planners,
TLS feature wiring in packaging.

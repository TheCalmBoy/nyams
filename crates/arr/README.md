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
- `QbitClient::verify_login`: one attempt, both login contracts
  (5.2+: 204 empty = success, 401 = wrong credentials; older:
  200 `Ok.` / 200 `Fails.`), ban-typed 403 — no credential retry
  loop. `qbit_verify_gate`: only a proven login may PUT
  credentials to Arr.
- Host-proxy repair writes Servarr's `proxyBypassFilter` as what
  it is — the comma-separated Ignored Addresses wildcard list,
  not a regex — and heals the old regex value; a masked
  (`********`) stored secret counts as matching, so a correct
  managed client is a noop instead of a PUT + save-time test on
  every start. `test_download_client` / `*_force_save` expose
  Servarr's test-before-save and its opt-in bypass.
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

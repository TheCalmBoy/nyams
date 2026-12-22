# nyams CLI layer (squad E)

Std-only, zero dependencies. Hand-rolled parser — no clap/tokio bloat.
Release binary 343K (lto fat, strip, panic=abort), 16/16 tests, clippy -D warnings clean.

## Parity (Python/Typer main.py)
16 commands + bare `nyams` (start stack + dashboard, NOT help),
`-v/--version` → `NYAMS version: X`, dashboard `--port 1-65535`
(flag > .env > 8765 server-side), `--open-browser/--no-browser`,
backup precedence verify > list > create, variadic services,
dynamic service completion from compose file.

## Dumb bugs fixed
- `-v start` silently ignored `start` → usage error exit 2
- restore cancel exit 1 vs remove/destroy 0 → uniform cancel 0, EOF=cancel
- no `--yes` → remove/destroy/restore `--yes`; destroy `--media` typed confirm
- `logs` follow hardcoded → `--follow/--no-follow/--tail` (default follow = parity)
- unknown service pass-through → did-you-mean + valid list (empty compose = pass-through)
- banner "Python Yet Another..." → dropped Python
- no examples/exit docs → grouped help, per-command help, examples

## New
- `autostart enable|disable|status` (systemd user unit, wiring pending)
- `completions fish|bash|zsh` prints script, never edits rc
- hidden `__complete-services`: compose keys, sorted, silent-empty on error
- `doctor --json/--fix`

## Wiring seam
`src/main.rs` handles Version/Help/Completions/CompleteServices for real;
other commands return exit 1 "not yet wired" — coordinator dispatches
`nyams_cli::Command` to stack/dashboard/backup/doctor modules.
Validate services with `validate_services(&cmd, &known)` before dispatch.

## Build note
/tmp is 512M tmpfs, full under swarm: use
`CARGO_TARGET_DIR=$HOME/.cache/nyams-impl-e-target cargo test --offline`

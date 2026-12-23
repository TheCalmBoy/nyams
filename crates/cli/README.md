# nyams CLI layer

Std-only, zero dependencies. Hand-rolled parser — no clap/tokio bloat.

## Parity (Python/Typer main.py)
16 parity commands + bare `nyams` (start stack + dashboard, NOT help),
plus `autostart` and `completions` (18 names in `COMMAND_NAMES`).
`-v/--version` → `NYAMS version: X`, dashboard `--port 1-65535`
(flag > `NYAMS_DASHBOARD_PORT` process env/.env > 8765, server-side),
`--open-browser/--no-browser`, backup precedence verify > list > create,
variadic services (duplicates collapse), dynamic service completion
from the resolved install directory's compose file.

## Dumb bugs fixed
- `-v start` silently ignored `start` → usage error exit 2
- restore cancel exit 1 vs remove/destroy 0 → uniform cancel 0, EOF=cancel
- no `--yes` → remove/destroy/restore `--yes`/`-y`; destroy `--media` typed confirm
- `logs` follow hardcoded → `--follow/--no-follow/--tail` (default follow = parity)
- unknown service pass-through → did-you-mean + valid list (empty compose = pass-through)
- banner "Python Yet Another..." → dropped Python
- no examples/exit docs → grouped help, per-command help, examples, exit codes
- `--help` after other arguments was "unknown option" → help as first
  or last argument (after `--` it is a positional name)
- empty service/file/destination positionals reached podman as
  runtime errors → usage errors exit 2

## Watchtower / install directory
Watchtower is removed, not opt-in: help and README say so, `update`
replaces it, and `validate_services` always accepts the legacy name
`watchtower` so dispatch can migrate/remove/reject it with the right
message and exit code instead of calling it an unknown service.
Install-directory resolution itself lives in the `nyams` crate
(`App::resolve_install_dir`: non-empty `NYAMS_INSTALL_DIR`, else
`~/.config/nyams`); this crate only documents it in help text.

## Wiring seam
`crates/nyams/src/app.rs` dispatches `nyams_cli::Command` to the
stack/dashboard/backup/doctor/autostart/update modules. Version,
help, completions, and the hidden `__complete-services` helper are
handled without loading config, so they work with a missing or
corrupt `.env`. Validate services with
`validate_services(&cmd, &known)` before dispatch.

## Exit codes
0 ok (including cancelled confirmations), 1 runtime failure,
2 usage error. Per-command exit conditions (status down, doctor
FAIL, check-vpn PASS-only, autostart status, bare-`nyams` start
failure) are documented in the help text and pinned by tests.

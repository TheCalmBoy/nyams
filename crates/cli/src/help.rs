//! Help text: main help + per-command topics.

use super::VERSION;

pub fn version_line() -> String { format!("NYAMS version: {}", VERSION) }

pub fn help_text(topic: Option<&str>) -> String {
    match topic {
        None => MAIN_HELP.to_owned(),
        Some(t) => command_help(t).unwrap_or_else(|| MAIN_HELP.to_owned()),
    }
}

const MAIN_HELP: &str = "\
NYAMS - Yet Another Media Server CLI

Running `nyams` with no command starts the stack (if configured)
and opens the dashboard, by default at http://127.0.0.1:8765/
(password-only login: NYAMS_ADMIN_PASSWORD in the install
directory's .env). If starting the stack fails, the dashboard
still opens, but the command exits 1 once it closes.

Install directory: $NYAMS_INSTALL_DIR if set (non-empty), else
~/.config/nyams. Every command — doctor and shell completion
included — uses that same directory; INSTALL_DIRECTORY in .env
mirrors it and never redirects to a different install.

Usage: nyams [OPTIONS] [COMMAND]

Stack:
  start          Start containers (all, or named services); auto-reconciles wiring
  stop           Stop containers (all, or named services)
  restart        Recreate containers with regenerated compose/env; auto-reconciles
  status         Show service status (exit 1 if any desired/named service is down)
  recycle        Destroy and recreate containers (all, or named services)
  update         Pull latest images; recreate only changed/running services
  logs           Show logs for a service (follows by default; Ctrl+C to exit)
  remove         Remove containers and networks. Data preserved.
  destroy        DATA LOSS: remove containers, networks and install data

Setup:
  install        Open the setup/management dashboard (installs nothing itself)
  dashboard      Open the browser dashboard (fixed port, password login)
  autostart      Dashboard autostart via systemd user service (enable|disable|status)
  sync-prowlarr  Register/update local apps in Prowlarr (fullSync)
  check-vpn      Verify the VPN tunnel is up (exit 0 only on PASS)
  doctor         Diagnose setup; exit 1 only on FAIL, WARN exits 0
  completions    Print a shell completion script (fish|bash|zsh)

Data:
  backup         Create/list/verify backups (precedence: verify > list > create)
  restore        Restore from a backup archive

Watchtower is removed, not opt-in: it is never generated or
started, WATCHTOWER_ENABLED/WATCHTOWER_OPT_IN do not bring it
back, and start/restart/doctor --fix disable it and remove its
legacy container. Use `nyams update` for image updates.

Options:
  -v, --version  Show version and exit
  -h, --help     Show help (`nyams help <command>` for one command)

Exit codes: 0 ok (including a cancelled confirmation), 1 runtime
failure, 2 usage error (unknown command/flag/service, bad value).

Examples:
  nyams                  # start stack + dashboard
  nyams restart sonarr   # restart one service, auto-reconcile clients
  nyams doctor           # what's broken + exact fix per row
  nyams completions fish > ~/.config/fish/completions/nyams.fish
";

fn command_help(topic: &str) -> Option<String> {
    let body = match topic {
        "dashboard" => "Usage: nyams dashboard [--port <1-65535>] [--open-browser|--no-browser]\n\nFixed http://127.0.0.1:8765/ by default. Port precedence: --port > NYAMS_DASHBOARD_PORT (process environment, else .env) > 8765. A busy port is an error, never randomized — unless this install's current dashboard is already answering there. Password-only login. The browser opens unless --no-browser is given.\n\nExamples:\n  nyams dashboard\n  nyams dashboard --no-browser --port 8765\n",
        "backup" => "Usage: nyams backup [destination] [--media] [--list] [--verify <file>]\n\nCreate a backup (in [destination], else the install directory's backups/), list backups, or verify one archive. --media includes the media directory. Precedence when combined: --verify > --list > create.\n\nExamples:\n  nyams backup\n  nyams backup --list\n  nyams backup --verify ~/backups/nyams-2026-12-23.tar.gz\n",
        "restore" => "Usage: nyams restore <file> [--yes|-y]\n\nValidates the archive (tar-slip/symlink-safe) before touching anything; no start on failure. --yes skips the confirmation. Cancel exits 0.\n",
        "destroy" => "Usage: nyams destroy [--yes|-y] [--media]\n\nDATA LOSS. Removes containers, networks, volumes, the dashboard autostart unit, and the install directory; the media directory is deleted only with --media. Prints resolved targets first; confirms, with a second typed confirmation for --media (--yes skips both). Refuses /, $HOME, ancestors, symlinks and unmarked directories. Cancel exits 0.\n",
        "remove" => "Usage: nyams remove [--yes|-y]\n\nRemove containers and networks. Install data and media are preserved. --yes skips the confirmation. Cancel exits 0.\n",
        "logs" => "Usage: nyams logs <service> [--follow|-f|--no-follow] [--tail <n>]\n\nFollows by default (Ctrl+C to exit). --no-follow for scripts. --tail is 1-10000 (default 200). Unknown service names are rejected (exit 2) when a compose file exists; `watchtower` names the legacy container if one still exists.\n\nExamples:\n  nyams logs sonarr\n  nyams logs sonarr --no-follow --tail 100\n",
        "doctor" => "Usage: nyams doctor [--json] [--fix]\n\nChecks the real stack in the resolved install directory ($NYAMS_INSTALL_DIR, else ~/.config/nyams): containers, Arr/qBit APIs, wiring, disks. Exit 1 only on FAIL (or a failed --fix repair); WARN exits 0. --json keeps stdout machine-readable (notes go to stderr). --fix applies only deterministic repairs — disable legacy Watchtower in .env (it is removed, not opt-in) and regenerate compose — then re-checks; it never restarts containers. With a corrupt .env, doctor still diagnoses that same install directory, skips --fix, and exits 1.\n",
        "autostart" => "Usage: nyams autostart [enable|disable|status]\n\nManages the systemd user service for the dashboard so it starts with your session and with `nyams start`. No action = status. `status` exits 0 only when autostart is actually enabled, 1 otherwise.\n",
        "completions" => "Usage: nyams completions <fish|bash|zsh>\n\nPrints a completion script to stdout. Never edits shell rc files. Service names complete dynamically from the resolved install directory's compose file.\n\nExamples:\n  nyams completions fish > ~/.config/fish/completions/nyams.fish\n",
        "install" => "Usage: nyams install\n\nOpens the setup/management dashboard. Installs nothing itself; saving in the dashboard writes config, regenerates compose, and starts the stack.\n",
        "sync-prowlarr" => "Usage: nyams sync-prowlarr\n\nRegisters/updates apps in Prowlarr with fullSync + categories. Exit 1 if Prowlarr is disabled/unreachable or no enabled app could be synced.\n",
        "check-vpn" => "Usage: nyams check-vpn\n\nAsks Gluetun itself whether its tunnel is up (no third-party IP-echo services). Exit 0 only on PASS; FAIL and UNKNOWN exit 1.\n",
        "start" | "restart" | "recycle" => {
            return Some(format!(
                "Usage: nyams {0} [services...]\n\nNo services = all. Unknown service names are rejected with a suggestion (exit 2); use `--` before a service name starting with `-`. Compose is regenerated first, legacy Watchtower is disabled and its container removed (naming `watchtower` does only that — it is removed, never started), and Arr clients/mappings/root folders auto-reconcile: exit 1 if containers came up but auto-reconcile failed for a core service. {1}\n\nExamples:\n  nyams {0}\n  nyams {0} sonarr radarr\n",
                topic,
                match topic {
                    "restart" => "Restart recreates containers so regenerated compose/env/images apply.",
                    "recycle" => "Recycle destroys and recreates containers (data kept); with no services the whole project is brought down and back up.",
                    _ => "Start also ensures the dashboard is running.",
                }
            ));
        }
        "stop" => "Usage: nyams stop [services...]\n\nNo services = all. Unknown service names are rejected with a suggestion (exit 2); use `--` before a service name starting with `-`. Compose is not regenerated, so teardown works even with a broken config. Naming `watchtower` removes its legacy container (it is removed, not a compose service any more).\n\nExamples:\n  nyams stop\n  nyams stop sonarr radarr\n",
        "status" => "Usage: nyams status [services...]\n\nNo services = every desired service plus any orphan containers. Unknown service names are rejected with a suggestion (exit 2) when a compose file exists. The table always goes to stdout; exit 1 if any desired or named service is not running (orphans alone do not fail it), 0 only when everything checked is up.\n\nExamples:\n  nyams status\n  nyams status sonarr radarr\n",
        "update" => "Usage: nyams update [services...]\n\nPulls the latest images and recreates only services whose image/config changed; with no services, services that were stopped stay stopped (named services are started). Unknown service names are rejected with a suggestion (exit 2). This replaces Watchtower, which is removed: naming `watchtower` is an error (exit 1), never an update target. Exit 1 if the pull, recreate, or post-update health gate fails.\n\nExamples:\n  nyams update\n  nyams update sonarr radarr\n",
        _ => return None,
    };
    Some(body.to_owned())
}


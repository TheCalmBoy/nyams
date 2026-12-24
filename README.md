# NYAMS (Yet Another Media Server)

[![Rust](https://img.shields.io/badge/Rust-single%20binary-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform: Arch Linux / Linux](https://img.shields.io/badge/platform-Arch%20Linux%20%7C%20Linux-lightgrey.svg)](#installation)

NYAMS is a single Rust binary for installing and managing a media server stack with Podman. Arch Linux and rootless Podman are the primary target. The dashboard login is password-only (`NYAMS_ADMIN_PASSWORD` in the install directory's `.env`; there is no username). The install directory is `$NYAMS_INSTALL_DIR` when that is set (non-empty), otherwise `~/.config/nyams` — every command, `nyams doctor` and shell completion included, uses that same directory, and `INSTALL_DIRECTORY` in `.env` mirrors it rather than redirecting to a different install.

NYAMS began as a file copy of [A-Hendo/pyams](https://github.com/A-Hendo/pyams). It uses [rogsme/yams](https://github.com/rogsme/yams) as an upstream feature reference. The project is early in its development.

## Features

- Install and manage the stack through Podman Compose.
- Open a browser-based control center by running `nyams` with no command.
- Open the same control center automatically after `nyams install` completes.
- View service state, per-container CPU and memory use, recent activity, and live operation output.
- Start, stop, restart, pause, resume, update, remove, or destroy a service from the control center.
- Choose your media server(s) during setup: Jellyfin, Ferrofin, Emby, Plex, or Silo — several can run concurrently, with one primary that Seerr/Bazarr follow.
- Toggle each stack service on or off, and choose local or existing instances for supported apps.
- Optionally add Seerr, Unpackerr, or Recyclarr from the setup page.
- Use local or existing instances for the media server, Arr apps, download clients, Bazarr, and FlareSolverr.
- Add companion containers with a Compose `services:` block in the setup wizard.
- Route qBittorrent, and optionally Prowlarr, through Gluetun.
- Configure WireGuard or OpenVPN settings for Gluetun.
- Generate per-install API keys and configure service integrations.
- Bring setup, service links, controls, logs, and resource readings into one browser dashboard.
- Start, stop, restart, update, inspect, back up, and restore the stack.

## Included services

NYAMS configures these services in its Compose stack:

- **Media server:** Jellyfin, Ferrofin, Emby, Plex, or Silo (enabled set + primary; concurrent servers get allocated host ports).
- **Download clients:** qBittorrent and SABnzbd.
- **Library automation:** Sonarr, Radarr, and Lidarr.
- **Indexer and subtitles:** Prowlarr and Bazarr.
- **Optional VPN and indexer proxy:** Gluetun and FlareSolverr.

Watchtower is removed, not an included or opt-in service: it is never generated or started, and `WATCHTOWER_ENABLED`/`WATCHTOWER_OPT_IN` in an old `.env` do not bring it back. `nyams start`/`restart` disable it and remove its legacy container; use `nyams update` for image updates.

Jellyfin receives NYAMS's automatic first-run setup. Emby, Plex, and Silo are launched with persistent configuration and media mounts; finish their first-run setup in their web interfaces. Silo is pre-release and its configuration or migrations may change; back up its data and secret key before updating.

## Installation

### Arch Linux (recommended)

Install Podman and its Compose provider from the Arch repositories:

```bash
sudo pacman -S --needed podman podman-compose
```

NYAMS runs Podman rootless. Podman itself does not need a daemon, and NYAMS needs no Podman API socket (the legacy Watchtower container that held it is removed).

If you want the dashboard autostart unit to start at boot when you are not logged in, enable lingering for your account:

```bash
sudo loginctl enable-linger "$USER"
```

Install the Arch package (`nyams`; it replaces the old Python-era `nyams-bin` package):

```bash
sudo pacman -U nyams-<version>-1-x86_64.pkg.tar.zst
```

Or build from source with Cargo:

```bash
git clone https://github.com/TheCalmBoy/nyams.git
cd nyams
cargo build --release --package nyams --bin nyams
./target/release/nyams doctor [--json] [--fix]
```

NYAMS does not install Podman for you: install Podman and a Compose provider (`podman-compose`) with your distribution's package manager first, then run `nyams doctor` to check the setup.

## Getting started

Run NYAMS to open the control center. On first use, choose **Configure stack** there to enter your settings; saving creates and starts the stack. `nyams install` opens the same control center. Later `nyams` runs bring the saved stack up and open it again. Configuration stays in the same browser tab, and startup output appears under Activity:

```bash
nyams
nyams install
```

The setup page asks for your user and group IDs, timezone, media server, media directory, service placement, credentials, VPN settings, and optional add-ons. It validates the values before writing the Podman Compose file. On Linux, the default IDs are taken from the current user. The media directory defaults to `~/media/nyams`; configuration and service data live under the install directory (`$NYAMS_INSTALL_DIR`, else `~/.config/nyams`). To use a different install directory, set `NYAMS_INSTALL_DIR` for every `nyams` invocation (the dashboard autostart unit pins the directory it was enabled from); editing `INSTALL_DIRECTORY` in `.env` alone does not move the install.

The control center has an overview, a searchable service list, live resource readings, service logs, and an activity view. Use **Configuration** to reopen the complete setup page. Changes are saved and applied to the stack, and the activity view shows command output while Podman works. Local services can be started, stopped, restarted, paused, resumed, updated, or removed. **Remove container** keeps configuration and data; **Destroy service data** first disables the service, then removes its container and its service-specific folders under `<install>/config` and `<install>/data`. It does not delete the media library. Extra Compose services can also be toggled and managed.

The control center listens on the dedicated port `8765` (override with `NYAMS_DASHBOARD_PORT` in the process environment or `.env`, or `nyams dashboard --port <port>`; if the port is taken it says so instead of silently moving). Open `http://127.0.0.1:8765/` and sign in with the password only: `NYAMS_ADMIN_PASSWORD` from `<install>/.env` (no username; a legacy `NYAMS_ADMIN_USERNAME` is ignored) (generated on first launch if missing; failed sign-ins are rate-limited, sessions are HttpOnly cookies). There is no random token in the URL — old token bookmarks redirect to the sign-in page. Only expose it on your LAN (`NYAMS_DASHBOARD_HOST=0.0.0.0`) on a trusted home network: sign-in is plaintext HTTP. Local service web pages themselves bind to this computer only (`127.0.0.1`) by default, so open them from this computer unless you deliberately expose a service to the LAN (see Security defaults). Stop the dashboard with Ctrl+C. Run `nyams dashboard --port 8765` to open it without bringing the stack up again. To autostart it at login (systemd user unit): `nyams autostart enable`; `nyams start` then also ensures it is running. Check with `nyams autostart status` (exit 0 only when enabled), disable with `nyams autostart disable`. After upgrading nyams, `nyams start` detects a stale (pre-upgrade) dashboard and restarts it automatically; no manual unit restart is needed.

The dashboard layout takes visual inspiration from the [Tabler](https://github.com/tabler/tabler) open-source admin UI kit (MIT). NYAMS serves its own local HTML and CSS and does not fetch UI assets from a CDN.

NYAMS invokes `podman compose` with the `podman-compose` provider and explicitly selects its generated `podman-compose.yml` and project name. This keeps the CLI attached to Podman even when Docker Compose is also installed.

### Security defaults

NYAMS is local-first by default:

- **LAN binds.** Media servers (Jellyfin/Ferrofin/Emby/Plex/Silo) and Seerr publish on `0.0.0.0` by default so TVs/phones on your LAN can reach them (plaintext HTTP, trusted network only, strong service passwords). Arr/Prowlarr/qBittorrent admin UIs and the dashboard stay loopback unless explicitly opted in via Settings → LAN access or `LAN_SERVICES` in `.env` (comma-separated; `LAN_SERVICES=none` = everything loopback-only). Do not hand-edit generated `podman-compose.yml`; it regenerates on start/save. `nyams doctor` shows bind intent (`bind.lan`).
- **No default password.** There is no known default admin password. NYAMS generates a random per-install admin password once and stores it as `NYAMS_ADMIN_PASSWORD` in its protected `.env` file (keep it with your backups; a value you set there yourself is kept). First-run setup uses it for each app's admin sign-in. When `NYAMS_ADMIN_PASSWORD` is unset or empty, NYAMS sets no known password at all: Jellyfin's first-run wizard and each Arr app's first sign-in let you set the admin password yourself, and qBittorrent prints a temporary password to its container log. Authentication is required for local addresses too, and qBittorrent has no LAN auth whitelist.
- **Configure-once init.** Each service's first-run script runs a single time and then records a `.nyams-init-done` marker in that service's config folder (`config/<service>/.nyams-init-done`). Restarts and updates never reset your credentials or auth settings. Delete the marker to run first-run setup again. Upgrading an existing install runs the scripts one final time, which enables required authentication, removes qBittorrent's old LAN whitelist, and applies `NYAMS_ADMIN_PASSWORD` if set; to opt out of that one run, create the marker files in each service's config folder before upgrading.
- **Gluetun, FlareSolverr, and Unpackerr are not LAN services.** Gluetun's HTTP proxy, Shadowsocks, and control ports are not published at all (they are unauthenticated); FlareSolverr and Unpackerr are loopback-only like everything else.
- **Watchtower is removed.** It held the Podman socket (equivalent to control of your rootless containers) and auto-updated with no rollback, so NYAMS no longer generates or starts it at all — there is no opt-in, and `WATCHTOWER_ENABLED`/`WATCHTOWER_OPT_IN` in an old `.env` are migrated to `false`. `nyams start`/`restart` remove the legacy NYAMS-managed Watchtower container (a foreign container that merely shares the name is left alone); image updates are the explicit `nyams update` command.
- **Healthchecks.** Core services (Jellyfin, Ferrofin, Sonarr, Radarr, Lidarr, Prowlarr, Bazarr, qBittorrent, SABnzbd) carry Compose healthchecks against their local web endpoints, so `podman ps` shows real health instead of just "running".

### Image versions and reproducibility

Service images in the templates float (`:latest`, or untagged, which means the same): a fresh install gets current upstream images, and nothing auto-updates them afterwards (Watchtower is removed) — `nyams update` pulls and recreates only when you run it. Floating tags are convenient, not reproducible — two installs a week apart can run different code, and an upstream change can break a working stack.

To pin services you care about, set `NYAMS_IMAGE_OVERRIDES` in the protected `.env` file to a comma-separated `service=image` list, then re-save setup in the dashboard so the generated Compose file picks it up:

```bash
NYAMS_IMAGE_OVERRIDES="sonarr=lscr.io/linuxserver/sonarr@sha256:<64-hex-digest>,jellyfin=lscr.io/linuxserver/jellyfin:10.10.7"
```

Use a digest (`@sha256:...`, from the registry or `podman image inspect`) for an exact pin; a version tag pins the release line but can still move. NYAMS validates overrides on every save: a malformed reference or unknown service name fails the save before anything is written, and an override for a disabled/external service is reported and ignored. The process environment variable of the same name takes precedence over `.env`. `nyams update` pulls a pinned service's pinned reference, so a digest-pinned stack stays frozen until you change the pin. One pin is dangerous: Ferrofin's database migrations are one-way, so pinning/downgrading `ferrofin` via an override after a newer `:latest` has migrated its database can fail or corrupt it — NYAMS warns about a Ferrofin pin on save, in `nyams doctor`, and in update output; only downgrade with the pre-upgrade database backup (below) restored.

Generated files are deterministic: the same configuration renders byte-identical `.env` (sorted keys, unknown keys/comments preserved) and `podman-compose.yml` (sorted keys) on every save. Backups strip owner identity and pin the gzip header; set `SOURCE_DATE_EPOCH=<unix-seconds>` when running `nyams backup` to also pin member timestamps, making identical content produce an identical archive (file mtimes inside are then the epoch, not the originals).

For an existing qBittorrent on this computer, enter its URL as you reach it yourself (for example `http://127.0.0.1:8080`). NYAMS translates a this-computer address for Sonarr/Radarr based on how each Arr container is networked: `127.0.0.1` under host networking, `host.containers.internal` on the container network. Do not enter `host.containers.internal` yourself; it is wrong under host networking. NYAMS also never modifies a qBittorrent download client or Prowlarr application you created yourself; it only updates the ones it created (named `… (NYAMS)`).

### Existing services and extra containers

The setup wizard lets you turn stack services on or off, then choose a local or existing instance for the media server, Sonarr, Radarr, Lidarr, qBittorrent, SABnzbd, Bazarr, FlareSolverr, and Prowlarr. The media server, Sonarr, Radarr, Prowlarr, and qBittorrent start enabled; Lidarr, Bazarr, SABnzbd, and FlareSolverr are optional and start disabled. Seerr, Unpackerr, and Recyclarr also start disabled. External instances are not added to the local Compose file; enter their URL and credentials where applicable. Services that normally configure one another may need their connection settings completed in the service web interface when they are hosted externally.

The optional additions serve different needs:

- **Seerr (formerly Jellyseerr)** gives people a searchable page to request movies and shows. Connect it to a media server and Sonarr/Radarr during its first-run setup.
- **Unpackerr** extracts archived downloads (such as RAR or 7z) so the Arr apps can import them. It must be able to see the same download files at matching container paths.
- **Recyclarr** syncs recommended quality profiles and release-format rules from TRaSH Guides into Sonarr/Radarr. It helps those apps decide which releases to prefer; it does not find or download media. Syncs can change Arr settings, so it is optional and requires its own configuration.

Use the **Additional containers** box to add services alongside the default NYAMS stack. Paste a Compose `services:` mapping with an `image` for each service. Keep secrets in the protected `.env` file and reference them as environment variables from the Compose block. NYAMS stores the add-on block in `custom-services.yml` and merges it into generated Compose configuration.

### External Prowlarr

During setup, choose a local Prowlarr container or an existing external instance. In external mode NYAMS skips its local Prowlarr and FlareSolverr containers and registers Sonarr, Radarr, and Lidarr with the remote Prowlarr using its URL and API key. Sonarr is required for automatic app registration; Radarr and Lidarr are optional. Remote FlareSolverr and Prowlarr's own qBittorrent download-client workflow are not provisioned automatically; configure those on the remote Prowlarr if you use them. The *Arr apps can still send downloads to NYAMS's qBittorrent directly.

Prowlarr must reach Sonarr, Radarr, and Lidarr at the app URLs entered during setup. Those apps also need to reach the Prowlarr URL for indexer sync. The apps do not have to be hosted externally: they can stay on the NYAMS machine if a private tunnel or restricted route connects both sides. Sonarr is required for automatic registration; Radarr and Lidarr can be left blank to skip them. `localhost` and Compose service names only work when both sides share a network. Railway private networking only connects services within the same Railway project and environment, so a Railway Prowlarr needs another route to apps at home. See [Railway private networking](https://docs.railway.com/networking/private-networking/how-it-works) and the [Prowlarr application settings](https://wiki.servarr.com/en/prowlarr/settings).

For a Linux setup where Prowlarr, Sonarr, Radarr, and Lidarr share the host network, set `PROWLARR_HOST=127.0.0.1` and set `PROWLARR_SONARR_URL`, `PROWLARR_RADARR_URL`, and `PROWLARR_LIDARR_URL` to their matching `http://127.0.0.1:<port>` URLs in the protected `.env` file. The defaults remain the Compose service names for the standard isolated-network setup. This keeps local indexer requests on loopback instead of sending them through an Arr app's web proxy.

### Ferrofin

Ferrofin is a Rust reimplementation of Jellyfin (same API/clients, container port `8096`, LAN by default like Jellyfin) and floats on `ghcr.io/mangoleaf/ferrofin:latest`, the same policy as Jellyfin — it is not pinned. It can run alongside Jellyfin (the primary keeps host port `8096`, the other clusters from `8097`) or replace it. Because its database migrations are one-way, `nyams update` protects the upgrade instead: when Ferrofin is part of the update it warns, shows the image digest/id before and after the pull, stops Ferrofin if it is running, and backs up the database subset of `config/ferrofin` (the `*.db`/`*.db-wal`/`*.db-shm` files plus `data/device.txt`; cache/metadata are not included) to `backups/ferrofin-pre-update-<timestamp>/` before pulling or recreating anything. If that backup fails, the update aborts before the pull and Ferrofin is started again. Old pre-upgrade backups are kept; prune `backups/ferrofin-pre-update-*` yourself once you are happy with the new version. To roll back a bad Ferrofin upgrade: stop Ferrofin, restore the pre-upgrade backup files over `config/ferrofin` at the same relative paths, and only then run the older image (for example via a `NYAMS_IMAGE_OVERRIDES` pin) — downgrading the image alone against a migrated database can fail or corrupt it, which is why NYAMS warns on any Ferrofin pin.

Switching from Jellyfin copies your Jellyfin database/config into `config/ferrofin` before first start (accounts, passwords, watch state carry over; Jellyfin 10.11.8-10.11.11 / 12.0.0-12.4.0 databases only, others refused loudly) and leaves the Jellyfin data untouched, so switching back is the rollback. Fresh installs log in as `admin` with the generated `FERROFIN_ADMIN_PASSWORD` from `.env`. Jellyfin .NET plugins do not run under Ferrofin: AniDB/AniSearch/Trakt/Bookshelf/Moonbase are unsupported (existing metadata carries over; new anime identification falls back to TMDB, Trakt sync stops). Ferrofin serves stream/subtitle URLs without authentication to anyone who can reach it (tested on v1.6.1; `:latest` may differ): LAN-only, never port-forward. Watch state gained under Ferrofin needs its `export-jellyfin` escape hatch to return to Jellyfin. Current Seerr and Bazarr send the `Authorization: MediaBrowser ... Token="..."` header Ferrofin accepts; older scripts/clients using `X-Emby-Token` or `?api_key=` will get 401 unless Ferrofin's legacy authorization is enabled. If Seerr is enabled and Ferrofin becomes the primary, repoint its Jellyfin server URL to `http://ferrofin:8096` in Seerr settings.

### Hardware transcoding (VAAPI)

Jellyfin and Ferrofin get identical VAAPI iGPU passthrough wiring (both, when both run), controlled by `MEDIA_VAAPI` in `.env` (or the dashboard Settings → Hardware transcoding (VAAPI) knob): `auto` (the default) passes `/dev/dri` into the media-server container(s) with the host `render`/`video` supplementary groups (numeric GIDs) only when the host actually has `/dev/dri`, so a machine without a render node still starts normally; `on` forces the passthrough (container start will fail if `/dev/dri` does not exist); `off` never passes the GPU through and transcoding stays on CPU. After changing it, run `nyams start` to regenerate the Compose file, then enable VAAPI hardware acceleration in the Jellyfin/Ferrofin playback settings — NYAMS wires the device, the app still decides whether to use it. `nyams doctor` reports the wiring (`media.vaapi`). Your host user may also need to be in the `render` group for the render node to open under rootless Podman. Honesty note: upstream Ferrofin says VAAPI/QSV have not yet been run on a real Intel/AMD GPU (verified against Jellyfin's ffmpeg argument shapes only), so treat Ferrofin iGPU transcoding as unproven until you test a forced transcode on your hardware; Jellyfin VAAPI is the established path.

### Silo

NYAMS runs Silo's integrated container on port `8090`, using your media directory read-only. The initial account and libraries are configured in Silo's web interface. NYAMS generates and stores Silo's required encryption key in its protected `.env` file. Silo is pre-release; back up the data and key before updating. See the [Silo project README](https://github.com/Silo-Server/silo-server#readme) for current status and deployment details.

## CLI

```text
nyams
nyams install
nyams dashboard [--port 8765] [--open-browser|--no-browser]
nyams autostart [enable|disable|status]
nyams completions <fish|bash|zsh>
nyams start [service ...]
nyams stop [service ...]
nyams restart [service ...]
nyams status [service ...]
nyams logs <service> [--follow|--no-follow] [--tail <1-10000>]
nyams update [service ...]
nyams recycle [service ...]
nyams doctor [--json] [--fix]
nyams check-vpn
nyams sync-prowlarr
nyams backup [destination] [--media] [--list] [--verify <backup-file>]
nyams restore <backup-file> [--yes]
nyams remove [--yes]
nyams destroy [--yes] [--media]
nyams --version
nyams --help
nyams help <command>
```

All commands act on the same install directory: `$NYAMS_INSTALL_DIR` when set (non-empty), else `~/.config/nyams`. `remove` removes containers and networks while preserving local data. `destroy` removes containers, networks, volumes, the dashboard autostart unit, and the installation directory after confirmation; the media directory is deleted only with `--media` (which asks for a second, typed confirmation unless `--yes` is given).

Exit codes are uniform: `0` for success (including a cancelled confirmation), `1` for a runtime failure, and `2` for a usage error (unknown command/flag/service or a bad value). In particular, `nyams status` exits `1` when any desired or named service is down, `nyams doctor` exits `1` only on a `FAIL` row (warnings exit `0`; a failed `--fix` repair also exits `1`), `nyams check-vpn` exits `0` only on `PASS`, `nyams autostart status` exits `0` only when autostart is actually enabled, and bare `nyams` exits `1` if starting the stack failed even though the dashboard opened anyway. Naming the legacy `watchtower` service migrates/removes it (`start`/`stop`/`restart`/`recycle`) or is rejected as an update target (`update`); it is never started.

## Notes

- The installer generates service API keys and configures integrations among Prowlarr, Sonarr, Radarr, and Lidarr.
- Jellyfin, Sonarr, Radarr, and Lidarr use configure-once first-run scripts. There are no default credentials: set `NYAMS_ADMIN_PASSWORD` in the protected `.env` file, or set each app's admin password on first sign-in (see Security defaults).
- Optional VPN routing is configured during `nyams install`; Gluetun is omitted when VPN is disabled.
- Portainer is not bundled because its documented Podman support is limited to rootful Podman 5 on CentOS Stream 9, which does not match NYAMS's Arch Linux and rootless Podman target.
- NYAMS currently focuses on the services listed above. YAMS's optional custom-container examples (such as request managers, dashboards, and Filebrowser) are not installed automatically.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and project structure.

## Catalog, Arr alternatives, per-service proxy (0.3.0)

- Media servers are an enabled set (Jellyfin/Ferrofin/Emby/Plex/Silo can run concurrently) with one primary; LAN exposure is per-service.
- Arr alternatives HolyArrs, Unarr and Scryer are catalog services (off by default, loopback by default, `:latest`) that can run side-by-side with the original Arr stack. `PRIMARY_ARR_STACK=arr|holyarrs|unarr|scryer` chooses which stack gets automation. HolyArrs defaults to own-metadata mode (`HOLYARRS_TMDB_TOKEN`); hosted is explicit opt-in. Scryer uses hosted metadata (no own-key mode) and music stays on Lidarr.
- Per-service proxy: define named proxies in `PROXIES` (`main=http://127.0.0.1:7897;backup=socks5://user:pass@host:1080`, secret) and assign in `SERVICE_PROXIES` (`sonarr=main,prowlarr=main`) or Settings. Assigned services get `HTTP(S)_PROXY`/`ALL_PROXY` plus `NO_PROXY` local/LAN/service bypass; Servarr proxy settings are reconciled. A loopback proxy host means the host machine proxy and is rewritten to `host.containers.internal` inside containers. HolyArrs ignores proxy env by design.

## Config-only backup, operations queue, catalog clarity (0.3.4)

- `nyams backup` is config-only: every service's configuration, databases, settings and secrets, with a per-service size report. Metadata, images/artwork, trickplay, extracted subtitles, caches, logs, transcode scratch, plugin binaries (their configuration is kept) and services' own rotating backups are excluded — they are re-downloaded or regenerated after a restore (expect a library rescan; custom uploaded artwork is not in the backup). `--media` still backs up the media tree including its sidecars. `nyams doctor` warns (`backup.size`) when the newest archive is far larger than a config-only backup should be.
- Services shows Arr stack catalog cards (Original Arr / HolyArrs / Unarr / Scryer) with Primary/Trial/Fallback/Off, running count, config/data presence and migration status, plus one-click Try side-by-side / Make primary / Switch back. Hero counts running of enabled (not of every catalog entry). Trial-stack wiring failures are warnings and never fail Apply while the primary stack runs; HolyArrs/Unarr/Scryer logs/manage/open work like every built-in.
- Dashboard operations queue instead of rejecting behind a running operation: enable Ferrofin, then Make primary, and both run in order. Exclusive compose/config mutations serialize FIFO; single-service start/stop/restart/update run in parallel across different services (same service serializes), with compose regeneration, compose-up and reconcile serialized internally. Queued/running operations show in Activity.

## Backup policy leaks and Scryer port truth (0.3.6)

- Config-only backup now actually excludes plugin frontends/binaries (a Jellyfin Moonbase-style `frontend/` tree of js/wasm/fonts no longer rides along; plugin configurations are kept and plugins re-download after restore) and Silo's embedded Postgres/Redis/Meilisearch data trees (Silo config files are kept; its users/library live in that database, so a Silo restore is config-only and starts with a fresh database). The same policy applies to pre-update undo snapshots.
- Scryer/HolyArrs host ports have one resolution (persisted `SCRYER_PORT`/`HOLYARRS_PORT`, else canonical 8181/6262) used by compose generation, the start verifier, doctor, dashboard and wiring. Previously the verifier expected a stale hardcoded 8082 for Scryer, so every `nyams start` exited 1 against the healthy 8181 container.

## Operations, connections, backup matrix, update holds (0.3.5)

- Operations are persistent records (`operations.json` + append-only `operations-audit.log`): queued/running/completed/failed/cancelled with attempt/retry links. Queued operations can be cancelled, failed/cancelled ones retried (confirm-gated actions and config saves refuse retry and ask for fresh input). A dashboard restart marks interrupted operations failed instead of leaving them stale-running. `GET /api/plan` previews desired-vs-on-disk config/compose changes with secrets redacted.
- Connections page shows which provider each app actually uses (media server, Arr stack, download client, indexer, subtitles, requests), resolved from the primary choices plus explicit `CONNECTIONS=seerr.media-server=ferrofin`-style pins. Catalog cards carry an honest grade (level, when last checked on a real stack, what is still untested) and migration status (what transfers, what starts fresh) from the per-service manifest.
- Backups panel shows the per-service inclusion matrix (config/data included, media opt-in with `--media`, metadata/images/cache never), the archive list with crash-recovery marker status, and a restore dry-run per archive that validates it and reports unsafe entries without overwriting anything. Archives carry started/complete markers and a size guard refuses config-only backups that balloon.
- Updates panel shows per-service update holds (`.nyams-update-holds`; hold/release from the dashboard, ignore-digest rules preserved) and undo availability from the pre-update config snapshots. Undo (typed confirm) restores the snapshot config and pins the previous image digest via `NYAMS_IMAGE_OVERRIDES`; it is only offered when a previous registry digest and snapshot actually exist.
- Primary switches are safer: if the new primary Arr/media server fails to start, the primary declaration rolls back to the previous one. Switching Arr primary stops the fallback's grabbing containers; whole-stack start/restart/recycle never restart fallback grabbing services, reconcile disables fallback download clients (and Prowlarr sync to them), and Seerr is deduped onto the primary — so exactly one stack grabs (data kept; explicitly starting a fallback by name is the trial/browse path, still with downloaders disabled). Legacy `ENABLED_SERVICES` migration keeps HolyArrs/Unarr/Scryer, `SERVICE_PROXIES` assignments round-trip visibly in Settings, and HolyArrs keys minted during reconcile are visible to Seerr in the same pass.

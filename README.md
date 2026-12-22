# NYAMS (Yet Another Media Server)

[![Python 3.10+](https://img.shields.io/badge/python-3.10--3.14-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform: Arch Linux / Linux / Windows](https://img.shields.io/badge/platform-Arch%20Linux%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#installation)

NYAMS is a Python CLI for installing and managing a media server stack with Podman. Arch Linux and rootless Podman are the primary target; Windows is also supported.

NYAMS began as a file copy of [A-Hendo/pyams](https://github.com/A-Hendo/pyams). It uses [rogsme/yams](https://github.com/rogsme/yams) as an upstream feature reference. The project is early in its development.

## Features

- Install and manage the stack through Podman Compose.
- Open a browser-based control center by running `nyams` with no command.
- Open the same control center automatically after `nyams install` completes.
- View service state, per-container CPU and memory use, recent activity, and live operation output.
- Start, stop, restart, pause, resume, update, remove, or destroy a service from the control center.
- Choose one media server during setup: Jellyfin, Emby, Plex, or Silo.
- Toggle each stack service on or off, and choose local or existing instances for supported apps.
- Optionally add Seerr, Unpackerr, or Recyclarr from the setup page.
- Use local or existing instances for the media server, Arr apps, download clients, Bazarr, and FlareSolverr.
- Add companion containers with a Compose `services:` block in the setup wizard.
- Route qBittorrent, and optionally Prowlarr, through Gluetun.
- Configure WireGuard or OpenVPN settings for Gluetun.
- Generate per-install API keys and configure service integrations.
- Bring setup, service links, controls, logs, and resource readings into one browser dashboard.
- Start, stop, restart, update, inspect, back up, and restore the stack.
- Use the same CLI on Linux and Windows with OS-specific Compose files.

## Included services

NYAMS configures these services in its Compose stack:

- **Media server:** choose Jellyfin, Emby, Plex, or Silo.
- **Download clients:** qBittorrent and SABnzbd.
- **Library automation:** Sonarr, Radarr, and Lidarr.
- **Indexer and subtitles:** Prowlarr and Bazarr.
- **Optional VPN and indexer proxy:** Gluetun and FlareSolverr.
- **Container updates:** Watchtower.

Jellyfin receives NYAMS's automatic first-run setup. Emby, Plex, and Silo are launched with persistent configuration and media mounts; finish their first-run setup in their web interfaces. Silo is pre-release and its configuration or migrations may change; back up its data and secret key before updating.

## Installation

### Arch Linux (recommended)

Install Podman and its Compose provider from the Arch repositories:

```bash
sudo pacman -S --needed podman podman-compose
```

NYAMS runs Podman rootless. Podman itself does not need a daemon. The Watchtower service connects through Podman's rootless API socket; enable that socket for your user:

```bash
systemctl --user enable --now podman.socket
```

If you want the user socket to start at boot when you are not logged in, enable lingering for your account:

```bash
sudo loginctl enable-linger "$USER"
```

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then clone the repository and install NYAMS:

```bash
git clone https://github.com/TheCalmBoy/nyams.git
cd nyams
uv tool install .
```

NYAMS does not install Podman for you: install Podman and a Compose provider (`podman-compose`) with your distribution's package manager first, then run `nyams doctor` to check the setup.

### Windows

Install Podman Desktop or Podman CLI, plus [uv](https://docs.astral.sh/uv/getting-started/installation/). Clone the repository and install from the checkout as shown above. Start the Podman machine yourself (Podman Desktop or `podman machine start`) before running NYAMS; NYAMS does not start it for you. NYAMS uses its Windows Compose template on Windows.

## Getting started

Run NYAMS to open the control center. On first use, choose **Configure stack** there to enter your settings; saving creates and starts the stack. `nyams install` opens the same control center. Later `nyams` runs bring the saved stack up and open it again. Configuration stays in the same browser tab, and startup output appears under Activity:

```bash
nyams
nyams install
```

The setup page asks for your user and group IDs, timezone, media server, media directory, service placement, credentials, VPN settings, and optional add-ons. It validates the values before writing the Podman Compose file. On Linux, the default IDs are taken from the current user. The media directory defaults to `~/media/nyams`; configuration and service data live under `~/.config/nyams`.

The control center has an overview, a searchable service list, live resource readings, service logs, and an activity view. Use **Configuration** to reopen the complete setup page. Changes are saved and applied to the stack, and the activity view shows command output while Podman works. Local services can be started, stopped, restarted, paused, resumed, updated, or removed. **Remove container** keeps configuration and data; **Destroy service data** first disables the service, then removes its container and its service-specific folders under `~/.config/nyams/config` and `~/.config/nyams/data`. It does not delete the media library. Extra Compose services can also be toggled and managed.

The control center listens on the dedicated port `8765` (override with `NYAMS_DASHBOARD_PORT` in `.env` or `nyams dashboard --port <port>`; if the port is taken it says so instead of silently moving). Open `http://127.0.0.1:8765/` and sign in with `NYAMS_ADMIN_USERNAME` / `NYAMS_ADMIN_PASSWORD` from `~/.config/nyams/.env` (generated on first launch if missing; failed sign-ins are rate-limited, sessions are HttpOnly cookies). There is no random token in the URL — old token bookmarks redirect to the sign-in page. Only expose it on your LAN (`NYAMS_DASHBOARD_HOST=0.0.0.0`) on a trusted home network: sign-in is plaintext HTTP. Local service web pages themselves bind to this computer only (`127.0.0.1`) by default, so open them from this computer unless you deliberately expose a service to the LAN (see Security defaults). Stop the dashboard with Ctrl+C. Run `nyams dashboard --port 8765` to open it without bringing the stack up again. Username defaults to `admin`. To autostart it at login (systemd user unit, ~25MB idle RAM): `nyams dashboard --install-autostart`; `nyams start` then also ensures it is running. Disable with `nyams dashboard --uninstall-autostart`. After upgrading nyams, restart a running dashboard (`systemctl --user restart nyams-dashboard` if autostart is on) so it picks up new code.

The dashboard layout takes visual inspiration from the [Tabler](https://github.com/tabler/tabler) open-source admin UI kit (MIT). NYAMS serves its own local HTML and CSS and does not fetch UI assets from a CDN.

NYAMS invokes `podman compose` with the `podman-compose` provider and explicitly selects its generated `podman-compose.yml` and project name. This keeps the CLI attached to Podman even when Docker Compose is also installed.

### Security defaults

NYAMS is local-first by default:

- **Loopback ports.** Every published service port in the generated Compose file is bound to `127.0.0.1`, so service web pages are reachable from this computer only, not from your LAN. To deliberately expose one service on the LAN, edit its port in the generated `podman-compose.yml` from `"127.0.0.1:8096:8096"` to `"8096:8096"` (and re-apply that edit if you re-save setup, which regenerates the file). Only do this on a trusted network, after setting a strong admin password in that service.
- **No default password.** There is no known default admin password. NYAMS generates a random per-install admin password once and stores it as `NYAMS_ADMIN_PASSWORD` in its protected `.env` file (keep it with your backups; a value you set there yourself is kept). First-run setup uses it for each app's admin sign-in. When `NYAMS_ADMIN_PASSWORD` is unset or empty, NYAMS sets no known password at all: Jellyfin's first-run wizard and each Arr app's first sign-in let you set the admin password yourself, and qBittorrent prints a temporary password to its container log. Authentication is required for local addresses too, and qBittorrent has no LAN auth whitelist.
- **Configure-once init.** Each service's first-run script runs a single time and then records a `.nyams-init-done` marker in that service's config folder (`config/<service>/.nyams-init-done`). Restarts and updates never reset your credentials or auth settings. Delete the marker to run first-run setup again. Upgrading an existing install runs the scripts one final time, which enables required authentication, removes qBittorrent's old LAN whitelist, and applies `NYAMS_ADMIN_PASSWORD` if set; to opt out of that one run, create the marker files in each service's config folder before upgrading.
- **Gluetun, FlareSolverr, and Unpackerr are not LAN services.** Gluetun's HTTP proxy, Shadowsocks, and control ports are not published at all (they are unauthenticated); FlareSolverr and Unpackerr are loopback-only like everything else.
- **Watchtower is label-scoped.** It runs with `WATCHTOWER_LABEL_ENABLE=true` and only updates containers labelled `com.centurylinklabs.watchtower.enable=true`, which NYAMS puts on its own services except Gluetun (updating Gluetun would strand services sharing its network namespace) and Watchtower itself. Other containers on the host are never touched. Watchtower still needs the Podman socket, which is equivalent to control of your rootless containers, so leave it off if you do not want automatic updates.
- **Healthchecks.** Core services (Jellyfin, Sonarr, Radarr, Lidarr, Prowlarr, Bazarr, qBittorrent, SABnzbd) carry Compose healthchecks against their local web endpoints, so `podman ps` shows real health instead of just "running".

### Image versions and reproducibility

Service images in the templates float (`:latest`, or untagged, which means the same): a fresh install gets current upstream images, and Watchtower (if you enable it) auto-updates labelled services. That is convenient, not reproducible — two installs a week apart can run different code, and an upstream change can break a working stack.

To pin services you care about, set `NYAMS_IMAGE_OVERRIDES` in the protected `.env` file to a comma-separated `service=image` list, then re-save setup in the dashboard so the generated Compose file picks it up:

```bash
NYAMS_IMAGE_OVERRIDES="sonarr=lscr.io/linuxserver/sonarr@sha256:<64-hex-digest>,jellyfin=lscr.io/linuxserver/jellyfin:10.10.7"
```

Use a digest (`@sha256:...`, from the registry or `podman image inspect`) for an exact pin; a version tag pins the release line but can still move. NYAMS validates overrides on every save: a malformed reference or unknown service name fails the save before anything is written, and an override for a disabled/external service is reported and ignored. The process environment variable of the same name takes precedence over `.env`. Note Watchtower will still try to update a pinned service to its pinned reference; leave Watchtower off for a fully frozen stack.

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

### Silo

NYAMS runs Silo's integrated container on port `8090`, using your media directory read-only. The initial account and libraries are configured in Silo's web interface. NYAMS generates and stores Silo's required encryption key in its protected `.env` file. Silo is pre-release; back up the data and key before updating. See the [Silo project README](https://github.com/Silo-Server/silo-server#readme) for current status and deployment details.

## CLI

```text
nyams
nyams install
nyams dashboard [--port 8765] [--no-browser] [--install-autostart|--uninstall-autostart]
nyams start [service ...]
nyams stop [service ...]
nyams restart [service ...]
nyams status [service ...]
nyams logs <service>
nyams update [service ...]
nyams recycle [service ...]
nyams doctor
nyams check-vpn
nyams sync-prowlarr
nyams backup [destination] [--media] [--list] [--verify <backup-file>]
nyams restore <backup-file>
nyams remove
nyams destroy
```

`remove` removes containers and networks while preserving local data. `destroy` removes the installation data and media directories after confirmation.

## Notes

- The installer generates service API keys and configures integrations among Prowlarr, Sonarr, Radarr, and Lidarr.
- Jellyfin, Sonarr, Radarr, and Lidarr use configure-once first-run scripts. There are no default credentials: set `NYAMS_ADMIN_PASSWORD` in the protected `.env` file, or set each app's admin password on first sign-in (see Security defaults).
- Optional VPN routing is configured during `nyams install`; Gluetun is omitted when VPN is disabled.
- Portainer is not bundled because its documented Podman support is limited to rootful Podman 5 on CentOS Stream 9, which does not match NYAMS's Arch Linux and rootless Podman target.
- NYAMS currently focuses on the services listed above. YAMS's optional custom-container examples (such as request managers, dashboards, and Filebrowser) are not installed automatically.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and project structure.

# NYAMS (Yet Another Media Server)

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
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
- Optionally run a simple Homepage link page for local and external services.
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
- **Optional dashboard:** Homepage, with editable local and external service links.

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

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then clone the private repository (GitHub access is required) and install NYAMS:

```bash
git clone https://github.com/TheCalmBoy/nyams.git
cd nyams
uv tool install .
```

The installer can also offer to install Podman and podman-compose when they are missing. On Arch Linux it uses `pacman`; it also recognizes apt, dnf, and zypper on other Linux distributions.

### Windows

Install Podman Desktop or Podman CLI, plus [uv](https://docs.astral.sh/uv/getting-started/installation/). Clone the repository and install from the checkout as shown above. NYAMS starts the Podman machine when needed and uses its Windows Compose template.

## Getting started

Run NYAMS to open the control center. On first use, choose **Configure stack** there to enter your settings; saving creates and starts the stack. If you run `nyams install`, the browser setup flow starts the stack and then opens the same control center. Later `nyams` runs bring the saved stack up and open it again:

```bash
nyams
nyams install
```

The setup page asks for your user and group IDs, timezone, media server, media directory, service placement, credentials, VPN settings, and optional add-ons. It validates the values before writing the Podman Compose file. On Linux, the default IDs are taken from the current user. The media directory defaults to `~/media/nyams`; configuration and service data live under `~/.config/nyams`.

The control center has an overview, a searchable service list, live resource readings, service logs, and an activity view. Use **Configuration** to reopen the complete setup page. Changes are saved and applied to the stack, and the activity view shows command output while Podman works. Local services can be started, stopped, restarted, paused, resumed, updated, or removed. **Remove container** keeps configuration and data; **Destroy service data** first disables the service, then removes its container and its service-specific folders under `~/.config/nyams/config` and `~/.config/nyams/data`. It does not delete the media library. Extra Compose services can also be toggled and managed.

The control center listens on port `8765` and prints a private, random-link URL for this computer and your LAN address. Use the LAN link from your phone; service links automatically use the dashboard's LAN address instead of `localhost`. Keep the generated dashboard link private and use it only on a trusted home network. Stop the dashboard with Ctrl+C. Run `nyams dashboard --port 8765` to open it without bringing the stack up again.

The dashboard layout takes visual inspiration from the [Tabler](https://github.com/tabler/tabler) open-source admin UI kit (MIT). NYAMS serves its own local HTML and CSS and does not fetch UI assets from a CDN.

NYAMS invokes `podman compose` with the `podman-compose` provider and explicitly selects its generated `podman-compose.yml` and project name. This keeps the CLI attached to Podman even when Docker Compose is also installed.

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

### Homepage dashboard

The installer can enable Homepage's simple link page on port `3000`. It contains links only and does not manage containers. NYAMS's management dashboard opens separately on port `8765` after setup. Homepage links include selected local services and any external service URLs entered in setup. Add other links by editing `~/.config/nyams/homepage/bookmarks.yaml` (Windows: `%APPDATA%/nyams/homepage/bookmarks.yaml`).

### Silo

NYAMS runs Silo's integrated container on port `8090`, using your media directory read-only. The initial account and libraries are configured in Silo's web interface. NYAMS generates and stores Silo's required encryption key in its protected `.env` file. Silo is pre-release; back up the data and key before updating. See the [Silo project README](https://github.com/Silo-Server/silo-server#readme) for current status and deployment details.

## CLI

```text
nyams
nyams install
nyams dashboard [--port 8765] [--no-browser]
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
nyams backup [destination] [--media]
nyams restore <backup-file>
nyams remove
nyams destroy
```

`remove` removes containers and networks while preserving local data. `destroy` removes the installation data and media directories after confirmation.

## Notes

- The installer generates service API keys and configures integrations among Prowlarr, Sonarr, Radarr, and Lidarr.
- Jellyfin, Sonarr, Radarr, and Lidarr use the current first-run scripts in the project. Review the generated service credentials and change any defaults before exposing services beyond your trusted network.
- Optional VPN routing is configured during `nyams install`; Gluetun is omitted when VPN is disabled.
- Portainer is not bundled because its documented Podman support is limited to rootful Podman 5 on CentOS Stream 9, which does not match NYAMS's Arch Linux and rootless Podman target.
- NYAMS currently focuses on the services listed above. YAMS's optional custom-container examples (such as request managers, dashboards, and Filebrowser) are not installed automatically.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and project structure.

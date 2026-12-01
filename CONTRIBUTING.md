# Contributing to NYAMS

Thanks for contributing to NYAMS. The project started from copied pyams files and uses rogsme/yams as an upstream feature reference. Keep the Podman experience, especially on Arch Linux with rootless containers, central to changes.

The GitHub repository is private, so contributors need repository access before cloning it.

## Development setup

Install Python 3.10 or later and [uv](https://docs.astral.sh/uv/getting-started/installation/), then clone the repository:

```bash
git clone https://github.com/TheCalmBoy/nyams.git
cd nyams
uv sync
```

On Arch Linux, Podman and the Compose provider are available from the official repositories:

```bash
sudo pacman -S --needed podman podman-compose
```

NYAMS runs Podman rootless. The Compose provider is selected through Podman's `podman compose` command; the CLI passes its own project name and `podman-compose.yml` explicitly. The Watchtower service uses the rootless Podman API socket. For local container work, enable it with:

```bash
systemctl --user enable --now podman.socket
```

Run the CLI from the checkout:

```bash
uv run nyams --help
```

Ruff is included in the development dependency group for formatting and linting.

## Project structure

- `src/nyams/`: CLI commands and application logic.
- `src/nyams/install.py`: installer, environment file, Compose generation, and directory setup.
- `src/nyams/containers.py`: Podman Compose lifecycle commands.
- `src/nyams/templates/`: Linux and Windows Compose templates and service initialization scripts.
- `src/nyams/config.py`: defaults and persistent configuration loading.

## Implementation guidance

- Use Python 3.10+ syntax and type hints.
- Keep Podman as the container engine; avoid Docker-specific assumptions in commands and status checks.
- Keep Linux and Windows templates aligned when changing services or volume mappings.
- Keep Homepage link-only unless an explicit integration requires API access; never mount the Podman socket for the dashboard.
- When adding remote Prowlarr support, distinguish the Prowlarr URL/API key from the app URLs that Prowlarr must be able to reach.
- Prefer paths and subprocess argument lists that work across supported platforms.
- Do not add a service to the README as automated until the installer and Compose generation actually configure it.

## Submitting changes

Create a focused branch, describe the user-visible change, and include the commands or environment used to check it. Update the README when supported services or installer behavior change.

## License

Contributions to NYAMS are licensed under the repository's MIT License.

# Contributing to NYAMS

Thanks for contributing to NYAMS. The project started from copied pyams files and uses rogsme/yams as an upstream feature reference. It is now a single Rust binary plus the dashboard UI sources in `ui/`. Keep the Podman experience, especially on Arch Linux with rootless containers, central to changes.

The GitHub repository is public; anyone can clone it and open issues or pull requests.

Read [CODEMAP.md](CODEMAP.md) before touching a crate; it maps every crate's responsibility and the build rules.

## Development setup

Install Rust/Cargo, then clone the repository:

```bash
git clone https://github.com/TheCalmBoy/nyams.git
cd nyams
cargo check --locked --workspace --all-targets
```

On Arch Linux, Rust, Podman, and the Compose provider are available from the official repositories:

```bash
sudo pacman -S --needed rust cargo podman podman-compose
```

NYAMS runs Podman rootless. The Compose provider is selected through Podman's `podman compose` command; the CLI passes its own project name and `podman-compose.yml` explicitly. NYAMS needs no Podman API socket.

Run the CLI from the checkout:

```bash
cargo run --locked --package nyams --bin nyams -- --help
```

Before submitting, run the same checks as CI (`.github/workflows/rust.yml`):

```bash
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
node ui/app.test.mjs
```

Dependencies are locked in `Cargo.lock`; if you change a `Cargo.toml`, update and commit the lockfile (CI builds with `--locked` and fails on a stale lock).

The dashboard page is generated, not committed: `crates/dashboard/build.rs` inlines `ui/index.html`, `ui/styles.css`, `ui/vendor/`, and `ui/app.js` into gitignored `ui/dist/index.html`, which the Rust code embeds. Edit the `ui/` sources and rebuild — never edit or commit `ui/dist/`.

## Project structure

- `crates/config/`: typed `.env` configuration (`nyams-config`).
- `crates/compose/`: pure, deterministic Compose generation (`nyams-compose`).
- `crates/podman/`: Podman subprocess work and parsers (`nyams-podman`).
- `crates/arr/`: Arr/Prowlarr/qBittorrent clients and the reconcile planner (`nyams-arr`).
- `crates/dashboard/`: std-only dashboard HTTP server (`nyams-dashboard`); its `build.rs` generates the embedded UI page.
- `crates/cli/`: argv parsing, help, and shell completions (`nyams-cli`).
- `crates/backup/`: deterministic tar.gz backup (`nyams-backup`).
- `crates/doctor/`: read-only health checks (`nyams-doctor`).
- `crates/nyams/`: the integration binary wiring all of the above together.
- `ui/`: Preact dashboard UI sources (no bundler, no CDN at runtime).
- `packaging/arch/`: Arch `PKGBUILD` and the dashboard systemd user unit.

Library crates never depend on each other; all cross-crate wiring lives in `crates/nyams/` (see CODEMAP.md).

## Implementation guidance

- Keep Podman as the container engine; avoid Docker-specific assumptions in commands and status checks.
- Never mount the Podman socket for the dashboard.
- When adding remote Prowlarr support, distinguish the Prowlarr URL/API key from the app URLs that Prowlarr must be able to reach.
- Prefer subprocess argument lists over shell strings.
- Do not add a service to the README as automated until the installer and Compose generation actually configure it.

## Submitting changes

Create a focused branch, describe the user-visible change, and include the commands or environment used to check it. Generated `.env`/Compose output is deterministic: keep it that way, and add a regression test for behavior changes — tests only grow, never shrink. Update the README and CODEMAP.md when supported services, installer behavior, or crate responsibilities change.

## License

Contributions to NYAMS are licensed under the repository's MIT License.

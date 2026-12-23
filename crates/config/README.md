# nyams-config (Rust rewrite, squad A)

Zero-dependency typed config module. `src/config.rs` (schema table: all 76
keys (75 Python + WATCHTOWER_OPT_IN), same defaults), `src/envfile.rs` (strict .env parser + atomic
0600 writer), `tests/config.rs` (14 tests, all passing, clippy -D warnings
clean, release tests pass).

Also `src/qbittorrent.rs`: host-local qBittorrent detection
(`detect_qbittorrent_local_config()` -> `Option<QbittorrentLocalConfig>`,
candidates `$XDG_CONFIG_HOME/qBittorrent/`, `~/.config/qBittorrent/`,
Flatpak `~/.var/app/org.qbittorrent.qBittorrent/config/qBittorrent/`).
Extracts only `WebUI\Username` / `WebUI\LocalHostAuth` / `WebUI\Port` /
`WebUI\Address`; password-hash keys are skipped before their value is
touched and never returned/logged. `bypass_localhost_auth()` is true
iff `LocalHostAuth=false` (stored inverted vs the UI checkbox);
`effective_username()`/`effective_port()` apply qBittorrent defaults
(admin/8080), `username_matches()`/`port_matches()` compare against
`.env` values. Tests: `tests/qbittorrent.rs`.

API: `Config::load(path)`, `Config::from_str(text, source, &DefaultsCtx)`,
`cfg.render()`, `cfg.save(path)` (atomic, symlink-refusing, one-time
`.env.pre-rust` backup, no-op if unchanged), `cfg.ensure_admin_password()`,
`cfg.session_ttl_hours()`, `cfg.migrate_legacy_watchtower()`,
`cfg.detected_layout()` / `detect_layout(path)`, `Config::KNOWN_KEYS`,
`is_known_key(key)`, `cfg.warnings`, `cfg.unknown`.

Dumb bugs fixed vs Python: corrupt .env = error listing every problem
(never silent defaults), bool accepts 1/yes/on/true..., port 0/99999 and
enum typos (`externl`, `banana`) are line-numbered errors, duplicate keys
error, `${}` interpolation rejected, single-quoted values literal (`$$`
escape hatch), unknown keys preserved + did-you-mean warning,
`NYAMS_ADMIN_USERNAME` ignored with note (password-only), weak password
warns but loads, secrets redacted in Debug, NYAMS_* env overrides.

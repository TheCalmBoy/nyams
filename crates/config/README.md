# nyams-config (Rust rewrite, squad A)

Zero-dependency typed config module. `src/config.rs` (schema table, same defaults) + `src/registry.rs`
(media/service registry: enabled set, primary, port allocator, LAN defaults), `src/envfile.rs` (strict .env parser + atomic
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

Media servers (XOR lifted): `MEDIA_SERVERS_ENABLED=jellyfin,ferrofin,silo`
+ `PRIMARY_MEDIA_SERVER=jellyfin` run several concurrently;
`MEDIA_SERVICE` mirrors the primary for rollback. Host ports persist in
`JELLYFIN_PORT`/`FERROFIN_PORT`/`EMBY_PORT`/`PLEX_PORT`/`SILO_PORT`:
primary (or a lone legacy server) keeps its canonical port
(8096/8096/8096/32400/8090, so single-server migration is unchanged),
Plex always keeps 32400, others cluster from 8096
(Jellyfin+Ferrofin+Silo = 8096/8097/8098). Persisted ports never move
and stay reserved while a server is disabled. `LAN_SERVICES` unset =
enabled media servers + Seerr on LAN, `none` = loopback-only.
Accessors: `effective_enabled_media_servers()`, `local_media_servers()`,
`effective_primary_media_server()`, `effective_media_server_ports()`,
`media_server_port(server)`, `effective_lan_services()`,
`set_media_servers(set, primary)`, `migrate_media_servers()`;
registry: `MEDIA_SERVER_REGISTRY`, `SERVICE_REGISTRY`,
`allocate_media_ports(...)`, `parse_lan_services(...)`.

Dumb bugs fixed vs Python: corrupt .env = error listing every problem
(never silent defaults), bool accepts 1/yes/on/true..., port 0/99999 and
enum typos (`externl`, `banana`) are line-numbered errors, duplicate keys
error, `${}` interpolation rejected, single-quoted values literal (`$$`
escape hatch), unknown keys preserved + did-you-mean warning,
`NYAMS_ADMIN_USERNAME` ignored with note (password-only), weak password
warns but loads, secrets redacted in Debug, NYAMS_* env overrides.

`MEDIA_VAAPI=auto|on|off` (default `auto`; boolean spellings normalize
to on/off, typos are load errors) controls Jellyfin/Ferrofin VAAPI
`/dev/dri` passthrough; the caller resolves `auto` against the host.
Enabling Ferrofin (alone or in the set) warns: floating
`ferrofin:latest`, one-way DB migrations, `nyams update` pre-upgrade
database-subset backup, no downgrade pin without restoring it, plus
the plugin gap and unauthenticated stream/subtitle LAN note.

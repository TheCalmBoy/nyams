# nyams-compose (squad B)

Pure compose generation for the Rust rewrite. Zero dependencies:
hand-rolled deterministic YAML emitter (`src/yaml.rs`, ~190 lines)
instead of serde_yaml — we only emit, never parse, and byte-identical
regen is a hard requirement for golden tests.

API: `render(&Config) -> Result<Rendered, Error>` — no fs/podman/clock/
env reads; all host facts arrive in `Config`. `Rendered` carries the
YAML, warnings, and `DesiredState` (layout paths, categories, service
list, LAN-exposed list) shared with API reconcile.

Catalog: jellyfin/emby/plex/silo (XOR enum), qbittorrent (+6881 tcp/udp),
sabnzbd, sonarr/radarr/lidarr, prowlarr (bridge+DNS, pasta hack deleted),
bazarr, flaresolverr (not silently deleted on external prowlarr), seerr
(bridge+loopback, host-net exemption deleted), unpackerr (webserver
unpublished), recyclarr (dead 7982 removed), watchtower (label-scoped),
gluetun (ports moved from netns tenants, health-gated depends_on),
custom services (loopback host_ip required in every port form).

Validation before any byte: port collisions incl. dashboard port,
container_name flag-injection, image overrides (unknown=error,
known-absent=warning), layout escape, PUID/PGID 0, VPN without
credentials, LAN opt-in unknown service. Errors name field+value.

Identical `${MEDIA_DIRECTORY}:/data` in every media container
(Silo `/mnt/media` and `/external-downloads` gone); external qBit
outside the media tree warns copy-not-hardlink.

Tests: 15 integration + 2 unit, clippy `-D warnings` clean.
Sample YAML verified parseable by PyYAML with invariants asserted.
Build note: /tmp tmpfs fills with parallel squads — use
`CARGO_TARGET_DIR=$HOME/.cache/nyams-impl-b-target cargo test`.

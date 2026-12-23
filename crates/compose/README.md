# nyams-compose (squad B)

Pure compose generation for the Rust rewrite. Zero dependencies:
hand-rolled deterministic YAML emitter (`src/yaml.rs`, ~190 lines)
instead of serde_yaml — we only emit, never parse, and byte-identical
regen is a hard requirement for golden tests.

API: `render(&Config) -> Result<Rendered, Error>` — no fs/podman/clock/
env reads; all host facts arrive in `Config`. `Rendered` carries the
YAML, warnings, and `DesiredState` (layout paths, categories, service
list, LAN-exposed list, enabled media servers, primary, allocated
media host ports) shared with API reconcile. Media input:
`media_services: Option<Vec<MediaService>>` (`None` = legacy
`media_service`), `primary_media_service`, `media_server_ports`
(persisted host ports, never moved). Registry: `MEDIA_SERVER_REGISTRY`,
`allocate_media_ports(...)`, `default_lan_services(...)`,
`LAN_OPT_IN_SERVICES`.

Catalog: jellyfin/ferrofin/emby/plex/silo media servers (enabled set +
primary, XOR lifted: concurrent on allocated host ports — primary
canonical, others cluster from 8096, Plex keeps 32400; a lone legacy
`media_service` renders byte-identical), qbittorrent (+6881 tcp/udp),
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

Ferrofin floats on `FERROFIN_IMAGE` (`ghcr.io/mangoleaf/ferrofin:latest`,
not pinned); any non-`:latest` Ferrofin image override warns about
one-way DB migrations / downgrade. VAAPI: `Config::vaapi_passthrough`
(caller-resolved from `MEDIA_VAAPI` auto/on/off against the host
`/dev/dri` — render never stats the host) + `vaapi_group_add`
(host numeric render/video GIDs preferred over names) emit identical
`devices: [/dev/dri:/dev/dri]` + `group_add` on Jellyfin and Ferrofin
only, both when both run. Ferrofin healthcheck is explicit
`CMD bash -c` /dev/tcp probe (image `sh` is dash, no `/dev/tcp`).

# nyams-backup (impl squad F)

Backup v2 core per `~/workspace/nyams-rust-backup-restore-destroy.md` §1.
Deps: `flate2` + `sha2` only. Ustar tar + strict gzip framing hand-rolled
(no `tar` crate in offline cache; also gives reject-by-default parsing).

API: `create_backup(BackupOptions)`, `verify_backup(path)`,
`verify_or_extract(path, Option<staging>)`, `sidecar_status`, `list_backups`.

Guarantees:
- Deterministic bytes (sorted members, uid/gid 0, caller epoch, gzip mtime 0);
  same input -> identical archive (tested).
- `.partial` + O_EXCL 0600 -> fsync -> rename -> sidecar; re-hash while
  copying, abort if a file changes mid-backup.
- Preflight: unreadable (container-owned) files abort before writing;
  escaping symlinks skipped+reported, inside symlinks stored as files;
  fifos/devices never stored.
- Verify stream-decompresses every member vs manifest (size+sha256),
  gzip CRC32/ISIZE + no trailing garbage, tar header checksums.
- Extract: regular files only, no `..`/absolute/setuid, manifest-exact
  member set, canonical-parent staging containment, `.env` forced 0600.

Not here (other squads / integration): container stop/restart StackGuard,
restore swap/snapshot retention, destroy, locking, legacy zip restore,
destination validation + free-space check (caller), `--media` tree walk
(caller passes media as part of install tree or second collect).

Build: `CARGO_TARGET_DIR=<big-disk> cargo test --offline`
(/tmp is 512M tmpfs and fills with swarm targets.)

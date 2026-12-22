import functools
import gzip
import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

import yaml
from rich.console import Console
from rich.markup import escape
from rich.prompt import Confirm
from rich.table import Table

from .config import settings
from .containers import get_install_path, start_containers, stop_containers

console: Console = Console()

# Exact relative paths excluded from backups (never substring matches:
# a file named e.g. media-database.db must be backed up).
_IGNORE_EXACT = {
    "backups",
    "tmp_backup",
    "transcoding-temp",
    "config/jellyfin/cache",
    "jellyfin/cache",
}

_SECRET_NAMES = {".env"}
_MAX_MEMBERS = 1_000_000


def _source_date_epoch() -> int | None:
    """SOURCE_DATE_EPOCH for reproducible backups, or None when unset.

    Raises ValueError when set but invalid: silently ignoring it would
    produce a non-reproducible archive the caller asked to be stable.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or not raw.strip():
        return None
    epoch = int(raw.strip())  # ValueError propagates
    if epoch < 0:
        raise ValueError("SOURCE_DATE_EPOCH must not be negative")
    return epoch


def _normalize_tarinfo(info: tarfile.TarInfo, epoch: int | None) -> tarfile.TarInfo:
    """Strip owner identity from a backup member; pin mtime under SDE.

    uid/gid/uname/gname of the machine that made a backup are neither
    needed on restore (files are recreated as the restoring user) nor
    stable across machines. File mtimes are preserved unless
    SOURCE_DATE_EPOCH is set, in which case every member and the gzip
    header use it and identical content yields identical bytes.
    """
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.pax_headers = {}
    info.mtime = epoch if epoch is not None else int(info.mtime)
    return info


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_secret_rel(rel: str) -> bool:
    name = PurePosixPath(rel).name
    return name in _SECRET_NAMES or name.endswith((".key", ".pem"))


def _walk_files(root: Path, arc_prefix: str, ignore_exact: set[str]):
    """Yield (source_path, arcname) for regular files/dirs under root.

    Symlinks and special files are skipped (never followed) and reported
    via the returned skipped list. Exact ignore paths are pruned.
    """
    skipped: list[str] = []

    def recurse(directory: Path, rel: str):
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            entry_rel = f"{rel}/{entry.name}" if rel else entry.name
            if entry_rel in ignore_exact:
                continue
            if entry.is_symlink():
                skipped.append(entry_rel)
                continue
            arcname = f"{arc_prefix}/{entry_rel}" if arc_prefix else entry_rel
            if entry.is_dir():
                yield entry, arcname
                yield from recurse(entry, entry_rel)
            elif entry.is_file():
                yield entry, arcname
            else:
                skipped.append(entry_rel)

    return recurse(root, ""), skipped


def backup_data(destination: str | None = None, include_media: bool = False) -> bool:
    """Backup configuration and optionally media data.

    Aborts (creating nothing) if containers cannot be stopped, writes the
    archive 0600 with a .sha256 sidecar, and warns that it contains
    plaintext secrets. Returns True only if the backup was created and
    containers were restarted (when they were stopped).
    """
    try:
        epoch = _source_date_epoch()
    except ValueError:
        console.print(
            "[red]SOURCE_DATE_EPOCH is set but is not a valid "
            "non-negative integer; aborting backup.[/red]"
        )
        return False
    install_path: Path = get_install_path()
    if not install_path.exists():
        console.print(
            f"[red]Installation path {escape(str(install_path))} not found. "
            "Nothing to backup.[/red]"
        )
        return False

    media_dir = settings.get("MEDIA_DIRECTORY")
    media_path = Path(media_dir) if media_dir else None
    media_inside = False
    media_rel: str | None = None
    if media_path is not None:
        try:
            media_rel = media_path.resolve().relative_to(
                install_path.resolve()
            ).as_posix()
            media_inside = True
        except ValueError:
            media_inside = False
    if include_media and (media_path is None or not media_path.exists()):
        console.print(
            f"[red]--media given but media directory "
            f"{escape(str(media_path))} does not exist. Aborting.[/red]"
        )
        return False

    console.print(
        "[yellow]Warning: the backup contains your .env with plaintext "
        "secrets (API keys, passwords, VPN credentials) and runnable "
        "config. Store it somewhere private; anyone with the file can "
        "impersonate your stack.[/yellow]"
    )

    stopped = False
    if (install_path / "podman-compose.yml").exists():
        console.print("[yellow]Stopping containers for a safe backup...[/yellow]")
        if not stop_containers():
            console.print(
                "[red]Aborting backup: containers could not be stopped, "
                "so a backup now could capture a live/corrupt database.[/red]"
            )
            return False
        stopped = True

    success = False
    try:
        backup_base_dir = (
            Path(destination) if destination else install_path / "backups"
        )
        if backup_base_dir.is_symlink():
            console.print(
                f"[red]Backup destination {escape(str(backup_base_dir))} "
                "is a symlink; refusing.[/red]"
            )
            return False
        backup_base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        backup_filename = (
            f"nyams_backup_{'full_' if include_media else ''}{timestamp}.tar.gz"
        )
        backup_file_path = backup_base_dir / backup_filename

        ignore_exact = set(_IGNORE_EXACT)
        if not include_media:
            ignore_exact.add("media")
            if media_inside and media_rel:
                ignore_exact.add(media_rel)
        # Never include the archive being written, wherever it lives.
        try:
            dest_rel = backup_base_dir.resolve().relative_to(
                install_path.resolve()
            ).as_posix()
            if dest_rel != ".":
                ignore_exact.add(dest_rel)
            else:
                # Destination is the install dir itself: exclude the
                # archive (and sidecar) being written.
                ignore_exact.add(backup_filename)
                ignore_exact.add(backup_filename + ".sha256")
        except ValueError:
            pass

        fd = os.open(
            backup_file_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        skipped: list[str] = []
        try:
            # gzip header mtime pinned (epoch, else 0) and no stored
            # filename: the header must not make identical backups differ.
            with os.fdopen(fd, "wb") as raw, gzip.GzipFile(
                filename="", mode="wb", compresslevel=9,
                fileobj=raw, mtime=epoch or 0,
            ) as gz, tarfile.open(
                fileobj=gz, mode="w", format=tarfile.PAX_FORMAT
            ) as tar:
                entries, skipped = _walk_files(install_path, "", ignore_exact)
                for source, arcname in entries:
                    tar.add(source, arcname=arcname, recursive=False,
                            filter=functools.partial(_normalize_tarinfo, epoch=epoch))
                if include_media and media_path is not None and not media_inside:
                    media_ignore: set[str] = set()
                    try:
                        dest_in_media = backup_base_dir.resolve().relative_to(
                            media_path.resolve()
                        ).as_posix()
                        media_ignore.add(
                            backup_filename
                            if dest_in_media == "."
                            else dest_in_media
                        )
                    except ValueError:
                        pass
                    entries, media_skipped = _walk_files(
                        media_path, "media", media_ignore
                    )
                    for source, arcname in entries:
                        tar.add(source, arcname=arcname, recursive=False,
                            filter=functools.partial(_normalize_tarinfo, epoch=epoch))
                    skipped.extend(f"media/{s}" for s in media_skipped)
        except BaseException:
            backup_file_path.unlink(missing_ok=True)
            raise
        os.chmod(backup_file_path, 0o600)

        if skipped:
            console.print(
                f"[yellow]Skipped {len(skipped)} symlink/special file(s) "
                f"(not followed): {escape(', '.join(skipped[:10]))}"
                f"{'...' if len(skipped) > 10 else ''}[/yellow]"
            )

        checksum = _sha256(backup_file_path)
        sidecar = backup_file_path.with_suffix(
            backup_file_path.suffix + ".sha256"
        )
        try:
            sfd = os.open(sidecar, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(sfd, "w") as f:
                f.write(f"{checksum}  {backup_filename}\n")
        except OSError as e:
            console.print(
                f"[yellow]Backup written but checksum sidecar failed: "
                f"{escape(str(e))}[/yellow]"
            )

        console.print(
            f"[green]Backup created successfully: "
            f"[bold]{escape(str(backup_file_path))}[/bold][/green]"
        )
        console.print(f"[dim]SHA256: {checksum}[/dim]")
        success = True
    except Exception as e:
        console.print(f"[red]Backup failed: {escape(str(e))}[/red]")
        success = False
    finally:
        if stopped:
            console.print("[yellow]Restarting containers...[/yellow]")
            if not start_containers():
                console.print(
                    "[red]Containers could not be restarted after backup.[/red]"
                )
                success = False
    return success


def _validate_member_name(name: str) -> str | None:
    """Normalize an archive member name, or return None if unsafe."""
    if not name or name.startswith(("/", "\\")):
        return None
    # Reject Windows drive/UNC paths too.
    if len(name) >= 2 and name[1] == ":":
        return None
    parts: list[str] = []
    for part in PurePosixPath(name.replace("\\", "/")).parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def _archive_members(backup_path: Path) -> list[tuple[str, bool, int, object]]:
    """Validate an archive without extracting it.

    Returns [(normalized_name, is_dir, mode, member_ref)]. Raises
    ValueError with a human reason on any unsafe/invalid member:
    absolute or .. paths, symlinks/hardlinks/devices/fifos, duplicates.
    """
    members: list[tuple[str, bool, int, object]] = []
    seen: set[str] = set()

    def add(name: str, is_dir: bool, mode: int, ref: object) -> None:
        normalized = _validate_member_name(name)
        if normalized is None:
            raise ValueError(f"unsafe path in archive: {name!r}")
        if normalized in seen:
            raise ValueError(f"duplicate entry in archive: {normalized!r}")
        seen.add(normalized)
        members.append((normalized, is_dir, mode, ref))
        if len(members) > _MAX_MEMBERS:
            raise ValueError("archive has too many entries")

    if zipfile.is_zipfile(backup_path):
        with zipfile.ZipFile(backup_path) as zf:
            for info in zf.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError(f"symlink in archive: {info.filename!r}")
                if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise ValueError(
                        f"special file in archive: {info.filename!r}"
                    )
                add(info.filename, info.is_dir(), mode, info)
    else:
        try:
            tar = tarfile.open(backup_path, "r:*")
        except tarfile.TarError as e:
            raise ValueError(f"not a readable tar/zip archive: {e}") from e
        with tar:
            for member in tar:
                if member.isdir():
                    add(member.name, True, member.mode, member)
                elif member.isfile():
                    add(member.name, False, member.mode, member)
                else:
                    raise ValueError(
                        f"unsafe entry type in archive: {member.name!r} "
                        "(links/devices/fifos are refused)"
                    )
    if not members:
        raise ValueError("archive is empty")
    top = {name.split("/")[0] for name, _, _, _ in members}
    if not top & {"podman-compose.yml", ".env", "config"}:
        raise ValueError(
            "archive does not look like a NYAMS backup "
            "(no podman-compose.yml/.env/config at top level)"
        )
    return members


def _checksum_status(backup_path: Path) -> tuple[bool | None, str]:
    """(True/False/None-if-no-sidecar, message) for the .sha256 sidecar."""
    sidecar = backup_path.with_suffix(backup_path.suffix + ".sha256")
    if not sidecar.exists():
        return None, "no checksum sidecar"
    try:
        expected = sidecar.read_text().split()[0].strip().lower()
    except (OSError, IndexError):
        return False, "checksum sidecar unreadable"
    actual = _sha256(backup_path)
    if actual != expected:
        return False, f"checksum mismatch (expected {expected}, got {actual})"
    return True, "checksum OK"


def verify_backup(backup_file: str) -> bool:
    """Verify a backup's checksum (if present) and archive safety/layout
    without extracting anything."""
    backup_path = Path(backup_file)
    if not backup_path.is_file():
        console.print(f"[red]Backup file {escape(backup_file)} not found.[/red]")
        return False
    ok, message = _checksum_status(backup_path)
    if ok is False:
        console.print(f"[red]Verify failed: {escape(message)}[/red]")
        return False
    console.print(f"[dim]{escape(message)}[/dim]")
    try:
        members = _archive_members(backup_path)
    except ValueError as e:
        console.print(f"[red]Verify failed: {escape(str(e))}[/red]")
        return False
    files = sum(1 for _, is_dir, _, _ in members if not is_dir)
    console.print(
        f"[green]Backup looks valid: {files} file(s), "
        f"{len(members) - files} directorie(s), no unsafe entries.[/green]"
    )
    return True


def list_backups(destination: str | None = None) -> bool:
    """List backups in the backup directory (default: <install>/backups)."""
    backup_dir = (
        Path(destination) if destination else get_install_path() / "backups"
    )
    if not backup_dir.is_dir():
        console.print(
            f"[yellow]No backup directory at {escape(str(backup_dir))}.[/yellow]"
        )
        return False
    archives = sorted(
        p
        for p in backup_dir.iterdir()
        if p.is_file()
        and not p.is_symlink()
        and p.name.startswith("nyams_backup_")
        and not p.name.endswith(".sha256")
    )
    if not archives:
        console.print(
            f"[yellow]No backups found in {escape(str(backup_dir))}.[/yellow]"
        )
        return False
    table = Table(title="NYAMS Backups", title_justify="left")
    table.add_column("File", style="cyan")
    table.add_column("Size", justify="right")
    table.add_column("Modified")
    table.add_column("Checksum")
    for archive in archives:
        st = archive.stat()
        sidecar = archive.with_suffix(archive.suffix + ".sha256")
        checksum = (
            "[green]sidecar[/green]" if sidecar.exists() else "[yellow]none[/yellow]"
        )
        table.add_row(
            escape(archive.name),
            f"{st.st_size / (1024 * 1024):.1f} MiB",
            datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
            checksum,
        )
    console.print(table)
    return True


def _extract_to_staging(backup_path: Path, staging: Path) -> None:
    """Extract a pre-validated archive into staging, refusing anything
    the validation pass would refuse (defense in depth, no symlink
    following: every parent dir is one we created)."""
    members = _archive_members(backup_path)

    def write_file(rel: str, mode: int, source) -> None:
        target = staging.joinpath(*PurePosixPath(rel).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        if _is_secret_rel(rel):
            file_mode = 0o600
        elif mode & 0o111:
            file_mode = 0o755
        else:
            file_mode = 0o644
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, file_mode)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(source, out)
        os.chmod(target, file_mode)

    if zipfile.is_zipfile(backup_path):
        with zipfile.ZipFile(backup_path) as zf:
            for rel, is_dir, mode, info in members:
                if is_dir:
                    staging.joinpath(*PurePosixPath(rel).parts).mkdir(
                        parents=True, exist_ok=True
                    )
                else:
                    with zf.open(info) as source:  # type: ignore[arg-type]
                        write_file(rel, mode, source)
    else:
        with tarfile.open(backup_path, "r:*") as tar:
            for rel, is_dir, mode, member in members:
                if is_dir:
                    staging.joinpath(*PurePosixPath(rel).parts).mkdir(
                        parents=True, exist_ok=True
                    )
                else:
                    source = tar.extractfile(member)  # type: ignore[arg-type]
                    if source is None:
                        raise ValueError(f"could not read {rel!r} from archive")
                    with source:
                        write_file(rel, mode, source)


def _validate_staged(staging: Path) -> str | None:
    compose = staging / "podman-compose.yml"
    if compose.exists():
        try:
            data = yaml.safe_load(compose.read_text())
        except Exception as e:
            return f"restored podman-compose.yml is not valid YAML: {e}"
        if not isinstance(data, dict) or not isinstance(
            data.get("services"), dict
        ):
            return "restored podman-compose.yml has no services mapping"
    elif not (staging / ".env").exists():
        return "backup contains neither podman-compose.yml nor .env"
    return None


def restore_data(backup_file: str) -> bool:
    """Restore configuration and data from a backup archive.

    The archive is fully validated and extracted to a staging directory
    first; the live install is swapped atomically only after validation,
    the previous install is kept as a snapshot, and containers are
    started only after a successful swap. On any failure the existing
    install is left untouched and nothing new is started.
    """
    install_path: Path = get_install_path()
    backup_path = Path(backup_file)

    if not backup_path.is_file():
        console.print(f"[red]Backup file {escape(backup_file)} not found.[/red]")
        return False
    if install_path.is_symlink():
        console.print(
            f"[red]Install path {escape(str(install_path))} is a symlink; "
            "refusing to restore over it.[/red]"
        )
        return False

    ok, message = _checksum_status(backup_path)
    if ok is False:
        console.print(f"[red]Refusing to restore: {escape(message)}[/red]")
        return False
    if ok is None:
        console.print(
            "[yellow]No checksum sidecar for this backup; "
            "integrity cannot be verified.[/yellow]"
        )

    # Validate before stopping anything or prompting.
    try:
        _archive_members(backup_path)
    except ValueError as e:
        console.print(f"[red]Refusing to restore: {escape(str(e))}[/red]")
        return False

    console.print(
        "[yellow]Warning: a backup is runnable configuration (.env, "
        "compose, scripts). Only restore backups you created yourself; "
        "restoring someone else's backup can run arbitrary containers "
        "and code on your machine.[/yellow]"
    )
    if not Confirm.ask(
        f"[red]This will OVERWRITE your current configuration and data in "
        f"{escape(str(install_path.resolve()))} with "
        f"{escape(backup_path.name)}. Are you sure?[/red]",
        default=False,
    ):
        console.print("[yellow]Cancelled.[/yellow]")
        return False

    parent = install_path.resolve().parent
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=".nyams-restore-staging-", dir=parent)
    )
    os.chmod(staging, 0o700)
    stopped = False
    snapshot: Path | None = None
    try:
        with console.status(f"[blue]Restoring from {escape(backup_path.name)}..."):
            _extract_to_staging(backup_path, staging)
        problem = _validate_staged(staging)
        if problem:
            console.print(f"[red]Refusing to restore: {escape(problem)}[/red]")
            return False
        env_file = staging / ".env"
        if env_file.exists():
            os.chmod(env_file, 0o600)

        if (install_path / "podman-compose.yml").exists():
            console.print(
                "[yellow]Stopping containers for a safe restore...[/yellow]"
            )
            if not stop_containers():
                console.print(
                    "[red]Aborting restore: containers could not be "
                    "stopped. Existing install untouched.[/red]"
                )
                return False
            stopped = True

        # Atomic-ish swap: move old aside (kept as snapshot), move new in.
        if install_path.exists():
            snapshot = parent / (
                f".nyams-pre-restore-"
                f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"
            )
            os.rename(install_path, snapshot)
        try:
            os.rename(staging, install_path)
        except OSError:
            if snapshot is not None and not install_path.exists():
                os.rename(snapshot, install_path)
                snapshot = None
                if stopped:
                    console.print(
                        "[yellow]Restore failed; previous install put "
                        "back, restarting it...[/yellow]"
                    )
                    start_containers()
            raise
        staging = None  # type: ignore[assignment]
        os.chmod(install_path, 0o700)
    except Exception as e:
        console.print(f"[red]Restore failed: {escape(str(e))}[/red]")
        console.print(
            "[red]Existing install was left untouched; "
            "containers were not started from the backup.[/red]"
        )
        return False
    finally:
        if staging is not None and Path(staging).exists():
            shutil.rmtree(staging, ignore_errors=True)

    console.print(
        f"[green]Restore completed successfully from "
        f"[bold]{escape(backup_path.name)}[/bold][/green]"
    )
    if snapshot is not None:
        console.print(
            f"[dim]Previous install kept at {escape(str(snapshot))} — "
            "delete it once you have verified the restore "
            "(it contains your old secrets).[/dim]"
        )

    if (install_path / "podman-compose.yml").exists():
        console.print("[yellow]Starting containers...[/yellow]")
        if not start_containers():
            console.print(
                "[red]Restore succeeded but containers failed to start.[/red]"
            )
            return False
    else:
        console.print(
            "[yellow]Restored backup has no podman-compose.yml; "
            "containers not started.[/yellow]"
        )
    return True

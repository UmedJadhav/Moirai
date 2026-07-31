#!/usr/bin/env python3
"""Validate the structure and security-relevant headers of a release archive."""

from __future__ import annotations

import argparse
import pathlib
import sys
import tarfile

OPERATIONS_FILES = (
    'README.md', 'backup_metrics.py', 'custody.py', 'moirai.service',
    'moirai-backup-metrics.service', 'moirai-backup-metrics.timer',
    'prometheus.yml', 'moirai-alerts.yml', 'alertmanager.yml',
)


class ArchiveValidationError(ValueError):
    """Raised when a release archive violates its structural contract."""


def _expected_root(archive_path: pathlib.Path) -> str:
    suffix = ".tar.gz"
    if not archive_path.name.endswith(suffix):
        raise ArchiveValidationError("archive name must end with .tar.gz")
    root = archive_path.name[: -len(suffix)]
    if not root:
        raise ArchiveValidationError("archive name must contain a root name")
    return root


def _validate_common(member: tarfile.TarInfo, expected_mtime: int) -> None:
    if member.uid != 0 or member.gid != 0:
        raise ArchiveValidationError(
            f"archive entry must be owned by uid 0 and gid 0: {member.name}"
        )
    if member.uname not in ("", "root") or member.gname not in ("", "root"):
        raise ArchiveValidationError(
            f"archive entry has unsafe owner or group names: {member.name}"
        )
    if member.mtime != expected_mtime:
        raise ArchiveValidationError(
            f"archive entry has unexpected modification time: {member.name}"
        )


def verify_archive(archive_path: pathlib.Path, expected_mtime: int) -> None:
    """Verify exact paths, types, permissions, ownership, and timestamps."""
    root = _expected_root(archive_path)
    expected_directories = {root, f"{root}/bin"}
    expected_binaries = {
        f"{root}/bin/moirai-admin",
        f"{root}/bin/moirai-server",
    }
    expected_names = expected_directories | expected_binaries
    operation_directories = {f"{root}/operations", f"{root}/operations/linux"}
    operation_files = {f"{root}/operations/linux/{name}" for name in OPERATIONS_FILES}
    current_names = expected_names | operation_directories | operation_files

    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = []
            for member in archive:
                if member.name not in current_names:
                    raise ArchiveValidationError('archive entries do not match the release layout')
                maximum = 1024 * 1024 if member.name in operation_files else 512 * 1024 * 1024
                if member.size > maximum:
                    raise ArchiveValidationError('archive entry exceeds its unpacked size bound')
                members.append(member)
                if len(members) > len(current_names):
                    raise ArchiveValidationError("archive has too many entries")
    except (OSError, tarfile.TarError) as error:
        raise ArchiveValidationError(f"archive cannot be read: {error}") from error

    names = [member.name for member in members]
    if len(names) != len(set(names)):
        raise ArchiveValidationError("archive contains duplicate entry names")
    if set(names) == current_names:
        expected_directories |= operation_directories
    elif set(names) != expected_names:
        missing = sorted(expected_names - set(names))
        unexpected = sorted(set(names) - expected_names)
        raise ArchiveValidationError(
            f"archive entries do not match the release layout; "
            f"missing={missing}, unexpected={unexpected}"
        )

    for member, name in zip(members, names):
        _validate_common(member, expected_mtime)
        if name in expected_directories:
            if member.type != tarfile.DIRTYPE:
                raise ArchiveValidationError(
                    f"archive directory entry has an unexpected type: {name}"
                )
            if member.mode != 0o755:
                raise ArchiveValidationError(
                    f"archive directory must have mode 0755: {name}"
                )
        elif name in operation_files:
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                raise ArchiveValidationError(f"operations entry must be a regular non-link file: {name}")
            if member.mode != 0o644 or not 0 < member.size <= 1024 * 1024:
                raise ArchiveValidationError(f"operations entry has invalid mode or size: {name}")
        elif name in expected_binaries:
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                raise ArchiveValidationError(
                    f"archive binary must be a regular non-link file: {name}"
                )
            if member.mode != 0o755:
                raise ArchiveValidationError(
                    f"archive binary must have mode 0755: {name}"
                )
            if member.size <= 0:
                raise ArchiveValidationError(
                    f"archive binary must not be empty: {name}"
                )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=pathlib.Path)
    parser.add_argument("source_date_epoch", type=int)
    arguments = parser.parse_args()
    if arguments.source_date_epoch < 0:
        parser.error("source_date_epoch must be non-negative")
    try:
        verify_archive(arguments.archive, arguments.source_date_epoch)
    except ArchiveValidationError as error:
        print(f"release archive verification failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

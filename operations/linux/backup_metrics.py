#!/usr/bin/env python3
"""Publish bounded, store-specific backup custody gauges for node_exporter."""

from __future__ import annotations

import argparse
import math
import os
import pathlib
import re
import stat
import tempfile
import time

from custody import CustodyError, decode_json, protected

MAX_ATTEMPTS = 4096
MAX_REPORT_BYTES = 16384
METRIC_FILE = 'moirai-backup.prom'


def timestamp(value, now):
    if (type(value) not in (int, float) or not 0 <= value <= now or
            not math.isfinite(value)):
        raise CustodyError('invalid custody timestamp')
    return value


def collect(workspace: pathlib.Path, identity: str, now: float) -> tuple[int, int]:
    """Return newest protected backup creation time and latest upload success.

    This trusts the operating account's retained reports, not arbitrary evidence.
    It does not recheck remote existence or replace periodic repository checks.
    """
    if not re.fullmatch(r'[0-9a-f]{64}', identity):
        raise CustodyError('full store identity required')
    protected(workspace, directory=True)
    newest = 0
    latest_upload = (-1, 0)
    with os.scandir(workspace) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_ATTEMPTS:
                raise CustodyError('custody workspace exceeds collection bound')
            if not entry.name.startswith('custody-'):
                continue
            attempt = protected(pathlib.Path(entry.path), directory=True)
            path = attempt / 'result.json'
            # A newly started invocation has no result yet. It must not change
            # freshness; the last complete successful record remains authoritative.
            if not path.exists() and not path.is_symlink():
                continue
            protected(path)
            with path.open('rb') as source:
                raw = source.read(MAX_REPORT_BYTES + 1)
            if len(raw) > MAX_REPORT_BYTES:
                raise CustodyError('custody report exceeds collection bound')
            report = decode_json(raw)
            if (not isinstance(report, dict) or type(report.get('schema_version')) is not int or
                    report['schema_version'] != 1 or
                    report.get('operation') not in ('upload', 'check', 'drill') or
                    report.get('status') not in ('succeeded', 'failed') or
                    report.get('workspace') != str(attempt)):
                raise CustodyError('invalid custody report')
            started = timestamp(report.get('started_at_unix_seconds'), now)
            finished = timestamp(report.get('finished_at_unix_seconds'), now)
            if finished < started:
                raise CustodyError('custody clock moved backwards')
            if report['operation'] != 'upload':
                continue
            succeeded = int(report['status'] == 'succeeded')
            # Ties choose failure independently of directory enumeration order.
            if finished > latest_upload[0] or (finished == latest_upload[0] and not succeeded):
                latest_upload = (finished, succeeded)
            if not succeeded:
                continue
            if report.get('store_identity') != identity:
                raise CustodyError('custody report belongs to another store')
            for key in ('snapshot', 'manifest_sha256'):
                if (not isinstance(report.get(key), str) or
                        not re.fullmatch(r'[0-9a-f]{64}', report[key])):
                    raise CustodyError('custody report lacks verified identity')
            created = report.get('backup_created_unix_seconds')
            if type(created) is not int:
                raise CustodyError('custody report lacks backup creation time')
            timestamp(created, started)
            newest = max(newest, created)
    return newest, latest_upload[1]


def render(now: float, healthy: bool, created: int, succeeded: int) -> str:
    values = {
        'moirai_custody_collection_success': int(healthy),
        'moirai_custody_collected_timestamp_seconds': int(now),
        'moirai_custody_backup_created_timestamp_seconds': created,
        'moirai_custody_last_upload_succeeded': succeeded,
    }
    return ''.join(f'# TYPE {name} gauge\n{name} {value}\n' for name, value in values.items())


def publish(directory: pathlib.Path, contents: str) -> None:
    """Atomically replace one fixed metrics file; never expose partial output."""
    if not directory.is_absolute() or '..' in directory.parts:
        raise CustodyError('absolute metrics directory required')
    for part in (directory, *directory.parents):
        if part.is_symlink():
            raise CustodyError('linked metrics directory rejected')
    info = directory.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_mode & 0o027):
        raise CustodyError('metrics directory must be owned and not publicly accessible or group writable')
    destination = directory / METRIC_FILE
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise CustodyError('unsafe metrics destination')
    descriptor, name = tempfile.mkstemp(prefix='.moirai-backup-', dir=directory)
    temporary = pathlib.Path(name)
    try:
        with os.fdopen(descriptor, 'w', encoding='ascii') as output:
            os.fchmod(output.fileno(), 0o640)
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def execute(workspace, identity, directory, now=None) -> int:
    now = time.time() if now is None else now
    timestamp(now, now)
    try:
        created, succeeded = collect(workspace, identity, now)
        healthy = True
    except (CustodyError, OSError):
        created, succeeded, healthy = 0, 0, False
    publish(directory, render(now, healthy, created, succeeded))
    return 0 if healthy else 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=pathlib.Path, required=True)
    parser.add_argument('--identity', required=True)
    parser.add_argument('--textfile-directory', type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        return execute(args.workspace, args.identity, args.textfile_directory)
    except (CustodyError, OSError):
        print('backup metrics publication failed')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

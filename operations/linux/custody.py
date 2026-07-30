#!/usr/bin/env python3
"""Validate and transfer immutable Moirai backups using restic; never restore in place."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time


class CustodyError(Exception):
    """An operation failed; any created workspace must be inspected."""


MAX_OUTPUT_BYTES = 16 * 1024 * 1024


def decode_json(data):
    """Reject ambiguous or non-JSON command output without disclosing it."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError('non-finite value')

    try:
        if isinstance(data, bytes):
            data = data.decode('utf-8')
        return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise CustodyError('invalid command JSON') from error


def uploaded_snapshot(output: bytes) -> str:
    """Require one final, non-dry-run summary with a full snapshot identity."""
    snapshot = None
    for line in output.splitlines():
        event = decode_json(line)
        if not isinstance(event, dict) or snapshot is not None:
            raise CustodyError('invalid backup output sequence')
        kind = event.get('message_type')
        if kind == 'summary':
            snapshot = event.get('snapshot_id')
            if (event.get('dry_run', False) is not False or
                    not isinstance(snapshot, str) or
                    re.fullmatch(r'[0-9a-f]{64}', snapshot) is None):
                raise CustodyError('backup did not create an identified snapshot')
        elif kind not in ('status', 'verbose_status'):
            raise CustodyError('unexpected backup output message')
        elif event.get('error_count', 0) != 0:
            raise CustodyError('backup reported source errors')
    if snapshot is None:
        raise CustodyError('backup summary is missing')
    return snapshot


def verify_snapshot(output: bytes, snapshot: str, backup: pathlib.Path) -> None:
    """Bind the uploaded snapshot to the exact source path and custody tag."""
    entries = decode_json(output)
    if not isinstance(entries, list) or len(entries) != 1:
        raise CustodyError('snapshot lookup is not unique')
    entry = entries[0]
    if (not isinstance(entry, dict) or entry.get('id') != snapshot or
            entry.get('paths') != [str(backup)] or
            not isinstance(entry.get('tags'), list) or 'moirai' not in entry['tags']):
        raise CustodyError('snapshot metadata does not match the upload')


def protected(path: pathlib.Path, directory: bool = False) -> pathlib.Path:
    """Require a canonical path with no links and a private owned final object."""
    if not path.is_absolute() or '..' in path.parts:
        raise CustodyError('absolute paths without parent traversal are required')
    for part in (path, *path.parents):
        if part.is_symlink():
            raise CustodyError('symbolic links are not allowed')
    info = path.stat()
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise CustodyError('input must be private and owned by the operating user')
    return path


def run(argv: list[str], timeout: int, environment: dict[str, str], cwd=None,
        *, capture: bool = False) -> bytes:
    # Child output may contain repository locations, customer metadata or secrets.
    # Leave detailed diagnostics to protected site tooling; expose fixed steps here.
    deadline = time.monotonic() + timeout
    output = bytearray()
    with subprocess.Popen(argv, env=environment, cwd=cwd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,
                          start_new_session=True) as child:
        try:
            if capture:
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(argv, timeout)
                        if not selector.select(remaining):
                            raise subprocess.TimeoutExpired(argv, timeout)
                        chunk = os.read(child.stdout.fileno(), 65536)
                        if not chunk:
                            selector.unregister(child.stdout)
                        elif len(output) + len(chunk) > MAX_OUTPUT_BYTES:
                            raise CustodyError('command output limit exceeded')
                        else:
                            output.extend(chunk)
            code = child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as error:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            raise CustodyError('command deadline exceeded') from error
        except BaseException:
            # Also reap children after output rejection or an operator interrupt.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            raise
    if code != 0:
        # In particular, restic exit 3 is a partial backup, never success.
        raise CustodyError(f'command failed with exit status {code}')
    return bytes(output)


def environment(password: pathlib.Path) -> dict[str, str]:
    result = {'PATH': '/usr/bin:/bin', 'LANG': 'C',
              'RESTIC_PASSWORD_FILE': str(protected(password))}
    # Only documented backend credentials; never inherit repository selectors,
    # password commands, arbitrary command hooks, or TLS verification overrides.
    for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                 'AWS_DEFAULT_REGION', 'AWS_SHARED_CREDENTIALS_FILE',
                 'GOOGLE_APPLICATION_CREDENTIALS', 'AZURE_ACCOUNT_NAME',
                 'AZURE_ACCOUNT_KEY', 'B2_ACCOUNT_ID', 'B2_ACCOUNT_KEY',
                 'RESTIC_REST_USERNAME', 'RESTIC_REST_PASSWORD', 'SSL_CERT_FILE'):
        if name in os.environ:
            result[name] = os.environ[name]
    return result


def execute(args) -> dict:
    if not 1 <= args.timeout <= 7200:
        raise CustodyError('timeout must be between 1 and 7200 seconds')
    for binary in (args.restic, args.admin):
        if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise CustodyError('explicit installed executable paths are required')
    repository_file = protected(args.repository_file)
    if repository_file.stat().st_size > 4096:
        raise CustodyError('repository reference is too large')
    repository = repository_file.read_text().strip()
    if not repository.startswith(('s3:https://', 'rest:https://', 'b2:', 'gs:', 'azure:')):
        raise CustodyError('an explicit remote repository using a supported backend is required')
    env = environment(args.password_file)
    restic = [str(args.restic), '--repository-file', str(repository_file), '--no-cache']
    workspace = protected(args.workspace, directory=True)
    started = time.time()
    report = {'schema_version': 1, 'operation': args.operation, 'status': 'failed',
              'started_at_unix_seconds': started}
    # Every invocation owns a new private directory. No existing evidence or
    # database is replaced, and failed/uncertain state is retained for inspection.
    attempt = pathlib.Path(tempfile.mkdtemp(prefix='custody-', dir=workspace))
    report['workspace'] = str(attempt)
    try:
        if args.operation == 'upload':
            backup = protected(args.backup, directory=True)
            run([str(args.admin), 'verify', str(backup)], args.timeout, env)
            manifest = protected(backup / 'manifest.json')
            manifest_bytes = manifest.read_bytes()
            before = hashlib.sha256(manifest_bytes).hexdigest()
            facts = decode_json(manifest_bytes)
            if (not isinstance(facts, dict) or
                    not isinstance(facts.get('store_identity'), str) or
                    not re.fullmatch(r'[0-9a-f]{64}', facts['store_identity']) or
                    type(facts.get('created_unix_seconds')) is not int or
                    not 0 <= facts['created_unix_seconds'] <= started):
                raise CustodyError('invalid backup identity or creation time')
            report.update(store_identity=facts['store_identity'],
                          backup_created_unix_seconds=facts['created_unix_seconds'])
            report['manifest_sha256'] = before
            # Only immutable validated backups belong here, never a live store.
            output = run(restic + ['backup', '--json', '--tag', 'moirai', '--', str(backup)],
                         args.timeout, env, capture=True)
            snapshot = uploaded_snapshot(output)
            # Retain the ID even if subsequent verification fails. Such a report
            # remains failed and must never advance backup-freshness monitoring.
            report.update(snapshot=snapshot, source_path=str(backup))
            metadata = run(restic + ['snapshots', '--json', snapshot],
                           args.timeout, env, capture=True)
            verify_snapshot(metadata, snapshot, backup)
            run([str(args.admin), 'verify', str(backup)], args.timeout, env)
            if hashlib.sha256(manifest.read_bytes()).hexdigest() != before:
                raise CustodyError('backup manifest changed during transfer')
        elif args.operation == 'check':
            run(restic + ['check', '--read-data'], args.timeout, env)
        else:
            if not re.fullmatch(r'[0-9a-f]{64}', args.snapshot):
                raise CustodyError('restore requires a full immutable snapshot ID')
            if not re.fullmatch(r'[0-9a-f]{64}', args.identity):
                raise CustodyError('restore requires an independently retained store identity')
            if not re.fullmatch(r'[0-9a-f]{64}', args.manifest_sha256):
                raise CustodyError('restore requires an independently retained manifest digest')
            source = pathlib.PurePosixPath(args.source_path)
            if (not source.is_absolute() or '..' in source.parts or
                    str(source) != args.source_path or source == pathlib.PurePosixPath('/')):
                raise CustodyError('source path must identify the exact backup directory')
            downloaded = attempt / 'download'
            downloaded.mkdir(mode=0o700)
            run(restic + ['restore', args.snapshot + ':' + str(source),
                           '--target', str(downloaded), '--verify'], args.timeout, env)
            run([str(args.admin), 'verify', str(downloaded)], args.timeout, env)
            manifest = protected(downloaded / 'manifest.json')
            actual_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            if actual_digest != args.manifest_sha256:
                raise CustodyError('downloaded backup does not match the retained manifest')
            run([str(args.admin), 'restore', str(downloaded),
                 str(attempt / 'database'), args.identity], args.timeout, env)
            report.update(snapshot=args.snapshot, store_identity=args.identity,
                          source_path=args.source_path, manifest_sha256=actual_digest)
        report['status'] = 'succeeded'
    except (CustodyError, OSError) as error:
        # Avoid recording sensitive child output or exception paths.
        report['failure'] = 'operation_failed'
        raise CustodyError(f'operation failed; inspect private workspace {attempt}') from error
    finally:
        report['finished_at_unix_seconds'] = time.time()
        with (attempt / 'result.json').open('x', encoding='utf-8') as output:
            os.chmod(output.name, 0o600)
            json.dump(report, output, sort_keys=True, separators=(',', ':'))
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--restic', type=pathlib.Path, required=True)
    parser.add_argument('--admin', type=pathlib.Path, required=True)
    parser.add_argument('--repository-file', type=pathlib.Path, required=True)
    parser.add_argument('--password-file', type=pathlib.Path, required=True)
    parser.add_argument('--workspace', type=pathlib.Path, required=True)
    parser.add_argument('--timeout', type=int, default=3600)
    commands = parser.add_subparsers(dest='operation', required=True)
    upload = commands.add_parser('upload')
    upload.add_argument('--backup', type=pathlib.Path, required=True)
    commands.add_parser('check')
    drill = commands.add_parser('drill')
    drill.add_argument('--snapshot', required=True)
    drill.add_argument('--source-path', required=True)
    drill.add_argument('--identity', required=True)
    drill.add_argument('--manifest-sha256', required=True)
    try:
        print(json.dumps(execute(parser.parse_args()), sort_keys=True))
        return 0
    except (CustodyError, OSError):
        print('{"status":"failed","action":"inspect_private_workspace"}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

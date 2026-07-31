#!/usr/bin/env python3
"""Bounded, isolated functional smoke; never host qualification or promotion."""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def interrupted(*_):
    raise InterruptedError('interrupted')


def utc():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    with path.open('x') as output:
        json.dump(value, output, indent=2)


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
            raise RuntimeError('owned process required forced termination')
    return process.returncode


def command(argv, environment, output, timeout=25):
    with output.open('xb') as log:
        process = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                   env=environment, start_new_session=True)
        try:
            if process.wait(timeout=timeout) != 0:
                raise RuntimeError('command failed: ' + output.name)
        finally:
            stop(process)


def ready(process, log):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('server exited before ready')
        match = re.search(r'event=ready address=(127\.0\.0\.1:[0-9]+)\s', log.read_text())
        if match:
            return match[1]
        time.sleep(.05)
    raise RuntimeError('readiness timeout')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=pathlib.Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--artifact-commit', required=True)
    parser.add_argument('--kit-commit', required=True)
    parser.add_argument('--workdir', type=pathlib.Path, required=True)
    parser.add_argument('--development', action='store_true', help='local launcher testing only; permits unverified source identities')
    args = parser.parse_args()
    valid_identity = lambda value: re.fullmatch(r'[0-9a-f]{40}', value) is not None or (args.development and value == 'unverified')
    if sys.platform != 'linux' or not all(valid_identity(value) for value in (args.artifact_commit, args.kit_commit)):
        parser.error('Linux and exact commit identifiers required')
    if not args.development and platform.machine() != 'x86_64':
        parser.error('target smoke requires native x86_64 Linux')
    binary = args.binary.resolve(strict=True)
    if re.fullmatch(r'[0-9a-f]{64}', args.sha256) is None or digest(binary) != args.sha256:
        parser.error('artifact checksum mismatch')
    if not args.workdir.is_absolute() or '..' in args.workdir.parts:
        parser.error('absolute work directory required')
    os.umask(0o077)
    args.workdir.mkdir(mode=0o700)  # Create-only; its parent must already exist.
    work = args.workdir.resolve()
    report = {'schema_version': 1, 'scope': 'local_launcher_development' if args.development else 'isolated_functional_smoke',
              'artifact_commit': args.artifact_commit, 'kit_commit': args.kit_commit,
              'binary_sha256': args.sha256, 'runner_sha256': digest(pathlib.Path(__file__)),
              'hostname': platform.node(), 'machine': platform.machine(),
              'kernel': platform.release(), 'started_at': utc(), 'status': 'failed', 'checks': []}
    write(work / 'started.json', report)
    for kind, maximum in ((resource.RLIMIT_AS, 768*1024*1024), (resource.RLIMIT_CPU, 60),
                          (resource.RLIMIT_FSIZE, 16*1024*1024), (resource.RLIMIT_NOFILE, 128),
                          (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(kind, (maximum, maximum))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(10)
    signal.signal(signal.SIGTERM, interrupted)
    child = None
    try:
        (work / 'tmp').mkdir()
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC',
               'TMPDIR': str(work / 'tmp'), 'PYTHONDONTWRITEBYTECODE': '1'}
        fixtures = ROOT / 'crates/network/tests/fixtures/tls'
        for name in ('ca.pem', 'server.cert.pem', 'server.key.pem', 'client.cert.pem', 'client.key.pem'):
            shutil.copyfile(fixtures / name, work / name)
            (work / name).chmod(0o600)
        config = {'version': 5, 'service_profile': 'saas_v1', 'bind_address': '127.0.0.1:0',
                  'database_directory': str(work / 'database'), 'durability': 'sync',
                  'security': {'mode': 'mutual_tls', 'protocol': 'tls_1_3',
                               'certificate_chain_path': str(work / 'server.cert.pem'),
                               'client_trust_root_path': str(work / 'ca.pem'),
                               'private_key_reference': 'file:' + str(work / 'server.key.pem')},
                  'limits': {'max_frame_bytes': 1048576, 'max_results': 100,
                             'stream_chunk_size': 16, 'max_connections': 4},
                  'timeouts': {'read_millis': 1500, 'write_millis': 1500,
                               'execution_millis': 5000, 'shutdown_millis': 4000},
                  'log': {'kind': 'stdout'},
                  'authorization': {'principals': {'a3441fcdcc0db531bd7b8102113ab9b062756c0ee203181f8a7a4b60b65b5be2':
                      {'role': 'operator', 'quotas': {'max_concurrent_requests': 2,
                       'max_requests_per_window': 50, 'request_window_millis': 60000,
                       'max_results_per_request': 100, 'max_response_bytes_per_request': 1048576}}}},
                  'audit': {'path': str(work / 'audit.ledger'), 'maximum_bytes': 1048576},
                  'monitoring': {'bind_address': '127.0.0.2:0', 'max_series': 256,
                                 'max_request_bytes': 4096, 'max_response_bytes': 65536,
                                 'max_connections': 2, 'read_millis': 500, 'write_millis': 500}}
        write(work / 'server.json', config)
        command([str(binary), 'check-config', str(work / 'server.json')], env, work / 'check-config.log')
        report['checks'].append('configuration')
        for cycle in range(2):
            log_path = work / ('server-%d.log' % cycle)
            with log_path.open('xb') as log:
                child = subprocess.Popen([str(binary), str(work / 'server.json')], stdout=log,
                                         stderr=subprocess.STDOUT, env=env, start_new_session=True)
                proc_fields = pathlib.Path('/proc/%d/stat' % child.pid).read_bytes().rpartition(b') ')[2].split()
                write(work / ('server-%d-process.json' % cycle),
                      {'pid': child.pid, 'start_ticks': int(proc_fields[19]), 'binary': str(binary)})
                address = ready(child, log_path)
                operator = work / ('operator-%d.json' % cycle)
                write(operator, {'schema_version': 1, 'address': address, 'server_name': 'localhost',
                                 'trusted_server_roots': str(work / 'ca.pem'),
                                 'certificate_chain': str(work / 'client.cert.pem'),
                                 'private_key': str(work / 'client.key.pem'), 'timeout_millis': 2000})
                command([sys.executable, str(ROOT / 'scripts/load/tests/real_server_cleanup.py'),
                         str(child.pid), str(binary), str(operator), str(work / 'database')],
                        env, work / ('cleanup-%d.log' % cycle))
                if stop(child) != 0:
                    raise RuntimeError('unclean server shutdown')
                child = None
                report['checks'].append('tls_cleanup_and_graceful_stop_%d' % cycle)
        report['checks'].append('lease_reacquired_after_graceful_shutdown')
        if digest(binary) != args.sha256:
            raise RuntimeError('artifact changed')
        report['status'] = 'passed'
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
    finally:
        if child is not None:
            try:
                stop(child)
            except Exception as error:
                report['status'] = 'failed'
                report['cleanup_error'] = str(error)
        report['finished_at'] = utc()
        report['logs'] = {path.name: digest(path) for path in sorted(work.glob('*.log'))}
        write(work / 'result.json', report)
    print(json.dumps(report))
    return 0 if report['status'] == 'passed' else 2


if __name__ == '__main__':
    raise SystemExit(main())

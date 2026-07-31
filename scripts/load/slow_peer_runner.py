#!/usr/bin/env python3
"""Bounded authenticated partial-frame cohorts beside independently checked traffic."""
import ipaddress
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import time

import normal_runner as normal


def configure(template, environment):
    if environment.get('MOIRAI_LOAD_SCENARIO') != 'slow_peer':
        raise ValueError('unsupported scenario')
    normal.exact(template, {'schema_version', 'duration_millis', 'rate_per_second',
        'concurrency', 'request_timeout_millis', 'max_start_lag_millis', 'queries', 'slow_peer'})
    normal.number(template['schema_version'], 4, 4)
    peers = template['slow_peer']
    normal.exact(peers, {'mode', 'connections', 'hold_millis', 'connect_timeout_millis'})
    if peers['mode'] != 'tls_partial_frame':
        raise ValueError('unsupported slow-peer mode')
    count = normal.number(int(environment['MOIRAI_LOAD_SLOW_PEER_CONNECTIONS']), 1, 64)
    normal.number(peers['connections'], count, count)
    normal.number(peers['hold_millis'], 100, 1000)
    normal.number(peers['connect_timeout_millis'], 1, 1000)
    base = dict(template)
    base.pop('slow_peer')
    base['schema_version'] = 1
    settings = dict(environment, MOIRAI_LOAD_SCENARIO='normal', MOIRAI_LOAD_SLOW_PEER_CONNECTIONS='0')
    spec, planned = normal.configure(base, settings)
    if spec['concurrency'] + count + 1 > 128 or spec['duration_millis'] < peers['hold_millis'] * 2:
        raise ValueError('insufficient bounded peer/query budget')
    if not any(q['category'] == 'read' and 1 <= q['expected_count'] <= 32 for q in spec['queries']):
        raise ValueError('a read oracle is required for the separate overlap probe')
    return spec, planned


def identity_bytes(path, private=False):
    descriptor = os.open(normal.safe_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & (0o077 if private else 0o022):
            raise ValueError('unprotected identity')
        maximum = 64 * 1024 if private else 1024 * 1024
        value = source.read(maximum + 1)
        if not value or len(value) > maximum:
            raise ValueError('invalid identity size')
        return value


def endpoint(path, work):
    config = normal.protected_json(path, 16384)
    normal.exact(config, {'schema_version', 'address', 'server_name', 'trusted_server_roots',
        'certificate_chain', 'private_key', 'timeout_millis'})
    normal.number(config['schema_version'], 1, 1)
    normal.number(config['timeout_millis'], 1, 3_600_000)
    host, port = config['address'].rsplit(':', 1)
    address = ipaddress.ip_address(host.strip('[]'))
    if address.is_unspecified or address.is_multicast:
        raise ValueError('invalid target')
    port = normal.number(int(port), 1, 65535)
    if not isinstance(config['server_name'], str) or not 1 <= len(config['server_name']) <= 253:
        raise ValueError('invalid peer name')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    roots = identity_bytes(config['trusted_server_roots'])
    chain = identity_bytes(config['certificate_chain'])
    key = identity_bytes(config['private_key'], private=True)
    if b'ENCRYPTED' in key:
        raise ValueError('encrypted identity is unsupported')
    context.load_verify_locations(cadata=roots.decode('ascii'))
    # OpenSSL needs filenames for the client identity. Load bounded private
    # snapshots in the already-owned workspace to avoid reopening mutable inputs.
    with tempfile.TemporaryDirectory(prefix='identity-', dir=work) as temporary:
        paths = []
        for filename, value in [('chain.pem', chain), ('key.pem', key)]:
            target = os.path.join(temporary, filename)
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as output:
                output.write(value)
            paths.append(target)
        context.load_cert_chain(*paths, password=lambda: b'')
    return (str(address), port), config['server_name'], context


def oracle_probe(binary, tls, spec_path, timeout, stop):
    spec = normal.protected_json(spec_path, 131072)
    query = next((q for q in spec['queries'] if q['category'] == 'read' and 1 <= q['expected_count'] <= 32), None)
    if query is None:
        raise ValueError('missing overlap oracle')
    probe = {'schema_version':1, **{key:query[key] for key in ('query','expected_count','expected_sha256')}}
    path = spec_path.parent / 'overlap-probe.json'
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, 'w') as output:
            json.dump(probe, output)
        result = normal.run_json([str(binary), 'operator', str(tls), 'slow-peer-overlap',
            'query-smoke', str(path)], timeout, stop)
        normal.exact(result, {'schema_version','request_id','operation','status','result'})
        normal.exact(result['result'], {'operation','matched'})
        if (type(result['schema_version']) is not int or result['schema_version'] != 1 or
                result['request_id'] != 'slow-peer-overlap' or result['operation'] != 'query-smoke' or
                result['status'] != 'succeeded' or result['result']['operation'] != 'query-smoke' or
                result['result']['matched'] is not True):
            raise ValueError('overlap oracle failed')
    finally:
        path.unlink()


def open_peer(target, name, context, timeout):
    deadline = time.monotonic() + timeout
    raw = socket.create_connection(target, timeout=timeout)
    try:
        raw.settimeout(max(.001, deadline - time.monotonic()))
        secured = context.wrap_socket(raw, server_hostname=name)
    except BaseException:
        raw.close()
        raise
    try:
        secured.settimeout(max(.001, deadline - time.monotonic()))
        # Exactly one byte of a four-byte frame prefix. No request can decode.
        secured.sendall(b'\x00')
        if time.monotonic() >= deadline:
            raise ValueError('peer setup deadline exceeded')
        secured.setblocking(False)
        return secured
    except BaseException:
        secured.close()
        raise


def check_pending(peer):
    try:
        peer.recv(1)
    except ssl.SSLWantReadError:
        return
    # EOF, TLS close_notify, or application data means it is no longer the
    # deliberately pending prefix we intended to hold. Never reconnect/retry it.
    raise ValueError('partial frame ended prematurely')


def run_with_peers(binary, tls, spec_path, timeout, settings):
    target, name, context = endpoint(tls, spec_path.parent)
    stop = threading.Event()
    began = threading.Event()
    answer = {}
    origin = time.monotonic_ns()
    stamp = lambda: (time.monotonic_ns() - origin) // 1000
    record = {'scope': 'authenticated_tls_partial_frame_client_holds',
        'mode': 'tls_partial_frame', 'connections': settings['connections'],
        'hold_millis': settings['hold_millis'], 'connect_timeout_millis': settings['connect_timeout_millis'],
        'opened_connections': 0, 'released_connections': 0, 'completed_cohorts': 0,
        'peak_connections': 0, 'held_during_traffic_micros': 0,
        'first_cohort_ready_micros': 0, 'traffic_started_micros': 0,
        'traffic_finished_micros': 0, 'last_released_micros': 0}
    record.update(oracle_probes=0, oracle_probe_started_micros=0,
        oracle_probe_finished_micros=0, oracle_cohort_released_micros=0)

    def traffic():
        record['traffic_started_micros'] = stamp()
        began.set()
        try:
            answer['report'] = normal.run_json([str(binary), 'traffic', str(tls), str(spec_path)], timeout, stop)
        except BaseException as error:
            answer['error'] = error
        finally:
            record['traffic_finished_micros'] = stamp()
            stop.set()

    worker = None
    peers = []
    ready = None
    deadline = time.monotonic() + timeout + 5
    try:
        while not stop.is_set():
            cohort_deadline = min(deadline, time.monotonic() + 5)
            for _ in range(settings['connections']):
                if stop.is_set():
                    break
                if time.monotonic() >= cohort_deadline or record['opened_connections'] >= 1_000_000:
                    raise ValueError('slow-peer budget exhausted')
                peers.append(open_peer(target, name, context,
                    min(settings['connect_timeout_millis'] / 1000, cohort_deadline - time.monotonic())))
                record['opened_connections'] += 1
                record['peak_connections'] = max(record['peak_connections'], len(peers))
            if len(peers) != settings['connections']:
                break
            for peer in peers:
                check_pending(peer)
            ready = stamp()
            first_cohort = worker is None
            hold_end = time.monotonic() + settings['hold_millis'] / 1000
            if worker is None:
                record['first_cohort_ready_micros'] = ready
                worker = threading.Thread(target=traffic, name='moirai-slow-peer-traffic')
                worker.start()
                if not began.wait(1):
                    raise ValueError('traffic startup deadline exceeded')
                record['oracle_probe_started_micros'] = stamp()
                remaining = hold_end - time.monotonic()
                if remaining <= 0:
                    raise ValueError('traffic startup exceeded cohort hold')
                oracle_probe(binary, tls, spec_path, remaining, stop)
                record['oracle_probe_finished_micros'] = stamp()
                record['oracle_probes'] = 1
                if time.monotonic() >= hold_end:
                    raise ValueError('overlap probe exceeded cohort hold')
            while not stop.is_set() and time.monotonic() < hold_end:
                for peer in peers:
                    check_pending(peer)
                stop.wait(min(.01, max(0, hold_end - time.monotonic())))
            for peer in peers:
                check_pending(peer)
            finished = stamp()
            end = record['traffic_finished_micros'] or finished
            record['held_during_traffic_micros'] += len(peers) * max(0,
                min(end, finished) - max(ready, record['traffic_started_micros']))
            if finished - ready >= settings['hold_millis'] * 1000:
                record['completed_cohorts'] += 1
            if first_cohort:
                record['oracle_cohort_released_micros'] = finished
            for peer in peers:
                peer.close()
                record['released_connections'] += 1
            peers.clear()
            ready = None
    finally:
        stop.set()
        for peer in peers:
            peer.close()
            record['released_connections'] += 1
        if worker is not None:
            worker.join(timeout=2)
            if worker.is_alive():
                raise ValueError('traffic cancellation did not finish')
        record['last_released_micros'] = stamp()
    if 'error' in answer:
        raise answer['error']
    return answer['report'], record


def validate_record(record, count, duration_micros, elapsed_micros):
    normal.exact(record, {'scope', 'mode', 'connections', 'hold_millis', 'connect_timeout_millis',
        'opened_connections', 'released_connections', 'completed_cohorts', 'peak_connections',
        'held_during_traffic_micros', 'first_cohort_ready_micros', 'traffic_started_micros',
        'traffic_finished_micros', 'last_released_micros', 'oracle_probes',
        'oracle_probe_started_micros', 'oracle_probe_finished_micros', 'oracle_cohort_released_micros'})
    if record['scope'] != 'authenticated_tls_partial_frame_client_holds' or record['mode'] != 'tls_partial_frame':
        raise ValueError('unsupported slow-peer observation')
    normal.number(record['connections'], count, count)
    normal.number(record['peak_connections'], count, count)
    hold = normal.number(record['hold_millis'], 100, 1000) * 1000
    normal.number(record['connect_timeout_millis'], 1, 1000)
    opened = normal.number(record['opened_connections'], count, 1_000_000)
    normal.number(record['released_connections'], opened, opened)
    cohorts = normal.number(record['completed_cohorts'], 1, opened // count)
    first = normal.number(record['first_cohort_ready_micros'], 0, elapsed_micros)
    start = normal.number(record['traffic_started_micros'], first, elapsed_micros)
    end = normal.number(record['traffic_finished_micros'], start + duration_micros, elapsed_micros)
    normal.number(record['last_released_micros'], end, elapsed_micros)
    normal.number(record['oracle_probes'], 1, 1)
    probe_start = normal.number(record['oracle_probe_started_micros'], start, end)
    probe_end = normal.number(record['oracle_probe_finished_micros'], probe_start, end)
    normal.number(record['oracle_cohort_released_micros'], probe_end, min(first + hold + 1_000_000, end))
    normal.number(record['held_during_traffic_micros'], hold * count,
        min((end - start) * count, (cohorts + 1) * (hold + 1_000_000) * count))
    return dict(record)


def execute(path, environment, **_unused):
    state = {}
    def prepare(template, env):
        spec, planned = configure(template, env)
        state['settings'] = template['slow_peer']
        return spec, planned
    def traffic(binary, tls, spec_path, timeout):
        report, state['record'] = run_with_peers(binary, tls, spec_path, timeout, state['settings'])
        return report
    def verify(report, spec, planned, elapsed):
        result = normal.reconcile(report, spec, planned, elapsed)
        record = validate_record(state['record'], state['settings']['connections'],
            spec['duration_millis'] * 1000, int(elapsed * 1_000_000))
        result.update(schema_version=4, scenario='slow_peer',
            events=['slow_peer_connections_released'], slow_peer=record)
        return result
    return normal.execute(path, environment, prepare=prepare, verify=verify, traffic=traffic)


if __name__ == '__main__':
    raise SystemExit(normal.main(execute_fn=execute, diagnostic='moirai: slow-peer workload unavailable'))

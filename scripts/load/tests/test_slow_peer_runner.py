"""Slow peer evidence, bounded failure, and cancellation contract tests."""
import copy
import json
import os
import pathlib
import ssl
import sys
import threading
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import slow_peer_runner as slow
import run as harness
import test_normal_runner as fixture


def inputs():
    template, env = fixture.template(), fixture.environment()
    template['queries'][0]['expected_count'] = 1
    template.update(schema_version=4, slow_peer={'mode':'tls_partial_frame',
        'connections':2, 'hold_millis':100, 'connect_timeout_millis':1000})
    env.update(MOIRAI_LOAD_SCENARIO='slow_peer', MOIRAI_LOAD_SLOW_PEER_CONNECTIONS='2',
        MOIRAI_LOAD_DURATION_SECONDS='1')
    return template, env


def record():
    return {'scope':'authenticated_tls_partial_frame_client_holds', 'mode':'tls_partial_frame',
        'connections':2, 'hold_millis':100, 'connect_timeout_millis':1000,
        'opened_connections':4, 'released_connections':4, 'completed_cohorts':2,
        'peak_connections':2, 'held_during_traffic_micros':400000,
        'first_cohort_ready_micros':1000, 'traffic_started_micros':1100,
        'traffic_finished_micros':1001100, 'last_released_micros':1001200,
        'oracle_probes':1, 'oracle_probe_started_micros':1200,
        'oracle_probe_finished_micros':2000, 'oracle_cohort_released_micros':101000}


def workload():
    return harness.Workload('slow_peer', 1, 1000, 4, 100, 0, 0, 2, 0, 'none', 'none')


def result():
    spec, planned = fixture.runner.configure(fixture.template(), fixture.environment())
    value = fixture.runner.reconcile(fixture.report(), spec, planned, .1)
    value.update(schema_version=4, scenario='slow_peer', events=['slow_peer_connections_released'],
        slow_peer=record(), storage_before_bytes=8, storage_after_bytes=8)
    return value


class Peer:
    def __init__(self): self.closed = False
    def recv(self, _size): raise ssl.SSLWantReadError()
    def close(self): self.closed = True


class SlowPeerTest(unittest.TestCase):
    def test_measured_evidence_is_preserved(self):
        spec, planned = slow.configure(*inputs())
        self.assertEqual(spec['schema_version'], 1)
        self.assertEqual(planned, 1000)
        value = record()
        self.assertEqual(slow.validate_record(value, 2, 1000000, 1100000), value)
        normalized = harness.validate_runner_inner(result(), workload())
        self.assertEqual(normalized['slow_peer'], value)

    def test_adapter_and_coordinator_reject_invalid_evidence(self):
        for key, invalid in [('scope','server_cleanup'), ('mode','write_backpressure'),
                ('connections',True), ('peak_connections',3), ('released_connections',3),
                ('opened_connections',1000001), ('completed_cohorts',0), ('completed_cohorts',3),
                ('hold_millis',0), ('connect_timeout_millis',1001), ('held_during_traffic_micros',1),
                ('held_during_traffic_micros',3000000), ('traffic_finished_micros',1000000),
                ('oracle_probes',0), ('oracle_probe_started_micros',0),
                ('oracle_probe_finished_micros',2000000), ('oracle_cohort_released_micros',1500),
                ('last_released_micros',1), ('traffic_started_micros',0), ('extra',0)]:
            raw = record(); raw[key] = invalid
            with self.subTest(adapter=key), self.assertRaises(ValueError):
                slow.validate_record(raw, 2, 1000000, 1100000)
            declared = result(); declared['slow_peer'] = raw
            with self.subTest(coordinator=key), self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(declared, workload())

    def test_old_event_marker_cannot_qualify(self):
        value = result(); value['schema_version'] = 1; value.pop('slow_peer')
        normalized = harness.validate_runner_inner(value, workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(), normalized, 1100)
        self.assertEqual(error.exception.code, 'slow_peer_evidence_missing')

    def test_release_cannot_exceed_observed_runner_lifetime(self):
        normalized = harness.validate_runner_inner(result(), workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(), normalized, 1000)
        self.assertEqual(error.exception.code, 'slow_peer_completion_after_runner')

    def test_unsupported_actions_and_resource_budgets_are_rejected(self):
        for key, invalid in [('SCENARIO','normal'), ('CONNECTION_CYCLES','1'),
                ('MAINTENANCE','snapshot'), ('RESTART_MODE','unclean'),
                ('SLOW_PEER_CONNECTIONS','65'), ('CONCURRENCY','128'), ('DURATION_SECONDS','.1')]:
            template, env = inputs(); env['MOIRAI_LOAD_' + key] = invalid
            with self.subTest(key=key), self.assertRaises(ValueError): slow.configure(template, env)
        for key, invalid in [('mode','handshake_stall'), ('connections',True), ('hold_millis',1001),
                ('connect_timeout_millis',0), ('extra',1)]:
            template, env = inputs(); template['slow_peer'][key] = invalid
            with self.subTest(key=key), self.assertRaises(ValueError): slow.configure(template, env)

    def test_cohorts_are_bounded_and_every_socket_is_closed(self):
        peers = []
        def opened(*_):
            peer = Peer(); peers.append(peer)
            self.assertLessEqual(sum(not p.closed for p in peers), 2)
            return peer
        def traffic(*_): time.sleep(.35); return {'ok':True}
        with patch.object(slow, 'endpoint', return_value=(None,None,None)), \
                patch.object(slow, 'open_peer', side_effect=opened), \
                patch.object(slow, 'oracle_probe'), \
                patch.object(slow.normal, 'run_json', side_effect=traffic):
            report, observed = slow.run_with_peers('bin','tls',pathlib.Path('/spec'),1,inputs()[0]['slow_peer'])
        self.assertEqual(report, {'ok':True})
        self.assertTrue(all(p.closed for p in peers))
        self.assertEqual(observed['released_connections'], len(peers))
        slow.validate_record(observed, 2, 300000, 1000000)

    def test_premature_peer_disconnect_cancels_traffic_and_releases_peers(self):
        peers = []
        started = threading.Event()
        def opened(*_): peer=Peer(); peers.append(peer); return peer
        def traffic(_argv, _timeout, stop):
            started.set()
            self.assertTrue(stop.wait(1))
            raise ValueError('cancelled')
        def pending(_):
            if started.is_set(): raise ValueError('peer closed')
        before = time.monotonic()
        with patch.object(slow, 'endpoint', return_value=(None,None,None)), \
                patch.object(slow, 'open_peer', side_effect=opened), \
                patch.object(slow, 'oracle_probe'), \
                patch.object(slow, 'check_pending', side_effect=pending), \
                patch.object(slow.normal, 'run_json', side_effect=traffic), self.assertRaises(ValueError):
            slow.run_with_peers('bin','tls',pathlib.Path('/spec'),600,inputs()[0]['slow_peer'])
        self.assertLess(time.monotonic()-before, 2)
        self.assertTrue(all(p.closed for p in peers))

    def test_setup_failure_closes_already_opened_peers(self):
        peer = Peer()
        with patch.object(slow, 'endpoint', return_value=(None,None,None)), \
                patch.object(slow, 'open_peer', side_effect=[peer, OSError('unavailable')]), \
                self.assertRaises(OSError):
            slow.run_with_peers('bin','tls',pathlib.Path('/spec'),600,inputs()[0]['slow_peer'])
        self.assertTrue(peer.closed)

    def test_identity_files_are_bounded_regular_and_protected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            path = root / 'identity'
            os.mkfifo(path)
            with self.assertRaises(ValueError): slow.identity_bytes(str(path))
            path.unlink()
            for data, mode, private in [(b'key',0o644,True), (b'cert',0o666,False),
                    (b'x'*(64*1024+1),0o600,True), (b'x'*(1024*1024+1),0o644,False), (b'',0o600,False)]:
                path.write_bytes(data); path.chmod(mode)
                with self.subTest(mode=mode,private=private), self.assertRaises(ValueError):
                    slow.identity_bytes(str(path),private)
            path.write_bytes(b'key'); path.chmod(0o600)
            self.assertEqual(slow.identity_bytes(str(path),True),b'key')
            link=root/'link';link.symlink_to(path)
            with self.assertRaises(ValueError): slow.identity_bytes(str(link),True)

    def test_endpoint_rejects_bad_timeout_and_encrypted_or_malformed_identity_before_network(self):
        fixtures = pathlib.Path(__file__).resolve().parents[3] / 'crates/network/tests/fixtures/tls'
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary).resolve()
            key=root/'key.pem';key.write_bytes((fixtures/'client.key.pem').read_bytes());key.chmod(0o600)
            config={'schema_version':1,'address':'127.0.0.1:443','server_name':'localhost',
                'trusted_server_roots':str(fixtures/'ca.pem'),
                'certificate_chain':str(fixtures/'client.cert.pem'),'private_key':str(key),'timeout_millis':1000}
            path=root/'tls.json'
            for invalid in [0,True,3_600_001]:
                config['timeout_millis']=invalid;path.write_text(json.dumps(config));path.chmod(0o600)
                with self.assertRaises(ValueError): slow.endpoint(path,root)
            config['timeout_millis']=1000;path.write_text(json.dumps(config))
            for data in [b'-----BEGIN ENCRYPTED PRIVATE KEY-----', b'invalid key']:
                key.write_bytes(data)
                with patch.object(slow.socket,'create_connection') as connect, self.assertRaises((ValueError,ssl.SSLError)):
                    slow.endpoint(path,root)
                connect.assert_not_called()
                self.assertFalse(list(root.glob('identity-*')))

    def test_delayed_traffic_thread_starts_before_the_oracle(self):
        thread_class = threading.Thread
        def delayed_thread(*, target, name):
            def delayed(): time.sleep(.03); target()
            return thread_class(target=delayed,name=name)
        def traffic(*_): time.sleep(.35); return {'ok':True}
        with patch.object(slow,'endpoint',return_value=(None,None,None)), \
                patch.object(slow,'open_peer',side_effect=lambda *_:Peer()), \
                patch.object(slow,'oracle_probe'), \
                patch.object(slow.normal,'run_json',side_effect=traffic), \
                patch.object(slow.threading,'Thread',side_effect=delayed_thread):
            _, observed=slow.run_with_peers('bin','tls',pathlib.Path('/spec'),1,inputs()[0]['slow_peer'])
        self.assertGreaterEqual(observed['traffic_started_micros']-observed['first_cohort_ready_micros'],30000)
        slow.validate_record(observed,2,300000,1000000)

    def test_oracle_requires_exact_success_and_removes_transient_query(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary).resolve();path=root/'traffic.json'
            template=fixture.template();template['queries'][0]['expected_count']=1
            path.write_text(json.dumps(template));path.chmod(0o600)
            valid={'schema_version':1,'request_id':'slow-peer-overlap','operation':'query-smoke',
                'status':'succeeded','result':{'operation':'query-smoke','matched':True}}
            for field, invalid in [('status','predicate_failed'), ('schema_version',True),
                    ('result',{'operation':'query-smoke','matched':1})]:
                report=copy.deepcopy(valid);report[field]=invalid
                with patch.object(slow.normal,'run_json',return_value=report),self.assertRaises(ValueError):
                    slow.oracle_probe('bin','tls',path,1,threading.Event())
                self.assertFalse((root/'overlap-probe.json').exists())
            with patch.object(slow.normal,'run_json',return_value=valid):
                slow.oracle_probe('bin','tls',path,1,threading.Event())
            self.assertFalse((root/'overlap-probe.json').exists())

    def test_closed_output_pipes_do_not_hide_a_cancellation(self):
        stop=threading.Event()
        timer=threading.Timer(.1,stop.set);timer.start()
        started=time.monotonic()
        try:
            with self.assertRaises(ValueError):
                slow.normal.run_json([sys.executable,'-c',
                    'import os,time; os.close(1); os.close(2); time.sleep(30)'],30,stop)
        finally:
            timer.cancel();timer.join()
        self.assertLess(time.monotonic()-started,2)


if __name__ == '__main__': unittest.main()

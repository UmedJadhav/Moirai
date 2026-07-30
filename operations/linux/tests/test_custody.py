"""Failure and isolation contracts for the Linux backup custody adapter."""

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'custody.py'
SPEC = importlib.util.spec_from_file_location('custody', SOURCE)
custody = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(custody)


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.backup = self.root / 'backup'
        self.backup.mkdir(mode=0o700)
        self.manifest = self.backup / 'manifest.json'
        self.manifest.write_text(json.dumps({'store_identity': 'b' * 64, 'created_unix_seconds': 100}))
        self.manifest.chmod(0o600)
        self.repository = self.root / 'repository'
        self.repository.write_text('s3:https://example.invalid/backup\n')
        self.repository.chmod(0o600)
        self.password = self.root / 'password'
        self.password.write_text('test-only-secret')
        self.password.chmod(0o600)
        self.args = argparse.Namespace(
            operation='upload', restic=pathlib.Path(sys.executable),
            admin=pathlib.Path(sys.executable), repository_file=self.repository,
            password_file=self.password, workspace=self.root, timeout=1,
            backup=self.backup, snapshot='a' * 64, identity='b' * 64,
            source_path='/backup',
            manifest_sha256=hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
        )

    def reports(self):
        return [json.loads(path.read_text()) for path in self.root.glob('custody-*/result.json')]

    def summary(self):
        return json.dumps({'message_type': 'summary', 'snapshot_id': self.args.snapshot}).encode() + b'\n'

    def metadata(self):
        return json.dumps([{'id': self.args.snapshot, 'paths': [str(self.backup)],
                            'tags': ['moirai']}]).encode()

    def successful_run(self, argv, *args, **kwargs):
        if 'backup' in argv:
            self.assertTrue(kwargs['capture'])
            self.assertIn('--json', argv)
            return self.summary()
        if 'snapshots' in argv:
            self.assertEqual(argv[-1], self.args.snapshot)
            return self.metadata()
        return b''

    def download_run(self, argv, *args, **kwargs):
        if '--target' in argv:
            target = pathlib.Path(argv[argv.index('--target') + 1]) / 'manifest.json'
            target.write_bytes(self.manifest.read_bytes())
            target.chmod(0o600)
        return b''

    def test_upload_brackets_transfer_with_database_validation(self):
        with mock.patch.object(custody, 'run', side_effect=self.successful_run) as run:
            report = custody.execute(self.args)
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(calls[0][1], 'verify')
        self.assertIn('backup', calls[1])
        self.assertIn('snapshots', calls[2])
        self.assertEqual(calls[3][1], 'verify')
        self.assertEqual(report['status'], 'succeeded')
        self.assertEqual(len(report['manifest_sha256']), 64)
        self.assertEqual(report['snapshot'], self.args.snapshot)
        self.assertEqual(report['source_path'], str(self.backup))
        self.assertEqual(report['store_identity'], self.args.identity)
        self.assertEqual(report['backup_created_unix_seconds'], 100)
        self.assertEqual(self.reports()[0], report)
        self.assertEqual((pathlib.Path(report['workspace']) / 'result.json').stat().st_mode & 0o777, 0o600)

    def test_failed_upload_retains_failure_and_does_not_verify_success(self):
        with mock.patch.object(custody, 'run', side_effect=[None, custody.CustodyError('partial')]) as run:
            with self.assertRaises(custody.CustodyError):
                custody.execute(self.args)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(self.reports()[0]['status'], 'failed')

    def test_invalid_backup_facts_fail_before_remote_upload(self):
        for changes in [{'store_identity': 'invalid'}, {'created_unix_seconds': True},
                        {'created_unix_seconds': -1}, {'created_unix_seconds': 10 ** 20}]:
            document = {'store_identity': self.args.identity, 'created_unix_seconds': 100}
            document.update(changes)
            self.manifest.write_text(json.dumps(document))
            with self.subTest(changes=changes), mock.patch.object(custody, 'run') as run:
                with self.assertRaises(custody.CustodyError):
                    custody.execute(self.args)
                self.assertEqual(run.call_count, 1)

    def test_manifest_mutation_is_not_reported_as_success(self):
        def mutate(argv, *args, **kwargs):
            if 'backup' in argv:
                self.manifest.write_text('{"changed":true}\n')
            return self.successful_run(argv, *args, **kwargs)
        with mock.patch.object(custody, 'run', side_effect=mutate):
            with self.assertRaises(custody.CustodyError):
                custody.execute(self.args)
        self.assertEqual(self.reports()[0]['status'], 'failed')

    def test_readback_failure_retains_snapshot_but_never_success(self):
        with mock.patch.object(custody, 'run', side_effect=[b'', self.summary(), b'[]']):
            with self.assertRaises(custody.CustodyError):
                custody.execute(self.args)
        report = self.reports()[0]
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['snapshot'], self.args.snapshot)

    def test_summary_rejects_missing_ambiguous_partial_and_non_json_output(self):
        invalid = [b'', b'not json', b'[]', b'null', b'\xff',
                   b'{"message_type":"summary"}',
                   b'{"message_type":"summary","snapshot_id":"latest"}',
                   self.summary() + self.summary(),
                   self.summary() + b'{"message_type":"status"}\n',
                   b'{"message_type":"error"}\n' + self.summary(),
                   b'{"message_type":"future"}\n' + self.summary(),
                   b'{"message_type":"status","error_count":1}\n' + self.summary(),
                   b'{"message_type":"status","percent_done":NaN}\n' + self.summary(),
                   b'{"message_type":"status","message_type":"status"}\n' + self.summary()]
        for value in (True, 'false', 0, None):
            invalid.append(json.dumps({'message_type': 'summary', 'dry_run': value,
                                       'snapshot_id': self.args.snapshot}).encode())
        for output in invalid:
            with self.subTest(output=output), self.assertRaises(custody.CustodyError):
                custody.uploaded_snapshot(output)

    def test_summary_accepts_progress_and_full_final_identity(self):
        self.assertEqual(custody.uploaded_snapshot(
            b'{"message_type":"status"}\n{"message_type":"verbose_status"}\n' + self.summary()),
            self.args.snapshot)

    def test_snapshot_metadata_requires_exact_unique_source_and_identity(self):
        entry = json.loads(self.metadata())[0]
        invalid = [[], {}, [entry, entry], [None]]
        for key, value in [('id', 'b' * 64), ('paths', ['/other']),
                           ('paths', [str(self.backup), '/extra']),
                           ('tags', 'moirai'), ('tags', [])]:
            invalid.append([dict(entry, **{key: value})])
        for output in invalid:
            with self.subTest(output=output), self.assertRaises(custody.CustodyError):
                custody.verify_snapshot(json.dumps(output).encode(), self.args.snapshot, self.backup)

    def test_unsafe_input_prevents_child_processes(self):
        for mode in (0o644, 0o666):
            with self.subTest(mode=mode):
                self.password.chmod(mode)
                with mock.patch.object(custody, 'run') as run:
                    with self.assertRaises(custody.CustodyError):
                        custody.execute(self.args)
                    run.assert_not_called()

    def test_symbolic_link_is_rejected(self):
        linked = self.root / 'linked'
        linked.symlink_to(self.password)
        self.args.password_file = linked
        with self.assertRaises(custody.CustodyError):
            custody.execute(self.args)

    def test_environment_removes_repository_and_password_command_overrides(self):
        with mock.patch.dict(os.environ, {'RESTIC_REPOSITORY': 'other',
                                         'RESTIC_PASSWORD_COMMAND': 'arbitrary',
                                         'AWS_SESSION_TOKEN': 'token'}):
            env = custody.environment(self.password)
        self.assertNotIn('RESTIC_REPOSITORY', env)
        self.assertNotIn('RESTIC_PASSWORD_COMMAND', env)
        self.assertEqual(env['AWS_SESSION_TOKEN'], 'token')

    def test_drill_requires_full_snapshot_and_independent_identity(self):
        self.args.operation = 'drill'
        for key, value in [('snapshot', 'latest'), ('identity', 'unknown'),
                           ('manifest_sha256', 'unknown'),
                           ('source_path', '/../live')]:
            old = getattr(self.args, key)
            setattr(self.args, key, value)
            with self.subTest(key=key), mock.patch.object(custody, 'run') as run:
                with self.assertRaises(custody.CustodyError):
                    custody.execute(self.args)
                run.assert_not_called()
            setattr(self.args, key, old)

    def test_drill_uses_new_workspace_and_never_promotes_restored_database(self):
        self.args.operation = 'drill'
        with mock.patch.object(custody, 'run', side_effect=self.download_run) as run:
            first = custody.execute(self.args)
            second = custody.execute(self.args)
        self.assertNotEqual(first['workspace'], second['workspace'])
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn('--verify', commands[0])
        self.assertEqual(commands[1][1], 'verify')
        self.assertEqual(commands[2][1], 'restore')
        self.assertEqual(commands[2][-1], self.args.identity)
        self.assertEqual(pathlib.Path(commands[2][-2]).parent, pathlib.Path(first['workspace']))
        self.assertEqual(len(commands), 6)
        self.assertEqual(first['manifest_sha256'], self.args.manifest_sha256)

    def test_drill_rejects_other_backup_before_database_restoration(self):
        self.args.operation = 'drill'
        self.args.manifest_sha256 = 'f' * 64
        with mock.patch.object(custody, 'run', side_effect=self.download_run) as run:
            with self.assertRaises(custody.CustodyError):
                custody.execute(self.args)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(self.reports()[0]['status'], 'failed')

    def test_check_reads_data(self):
        self.args.operation = 'check'
        with mock.patch.object(custody, 'run') as run:
            custody.execute(self.args)
        self.assertEqual(run.call_args.args[0][-2:], ['check', '--read-data'])

    def test_nonzero_including_partial_backup_is_failure(self):
        for code in (1, 3, 10):
            with self.subTest(code=code):
                with self.assertRaises(custody.CustodyError):
                    custody.run([sys.executable, '-c', f'raise SystemExit({code})'], 5, {})

    def test_child_timeout_is_bounded(self):
        with self.assertRaisesRegex(custody.CustodyError, 'deadline'):
            custody.run([sys.executable, '-c', 'import time; time.sleep(30)'], 1, {})

    def test_capture_handles_multiple_chunks_without_leaking_stderr(self):
        output = custody.run([sys.executable, '-c',
                              'import os; os.write(2, b"secret"); os.write(1, b"x" * 100000)'],
                             5, {}, capture=True)
        self.assertEqual(output, b'x' * 100000)

    def test_capture_rejects_output_over_bound_and_partial_exit(self):
        with mock.patch.object(custody, 'MAX_OUTPUT_BYTES', 100):
            with self.assertRaisesRegex(custody.CustodyError, 'output limit'):
                custody.run([sys.executable, '-c', 'import os; os.write(1, b"x" * 101)'],
                            5, {}, capture=True)
            self.assertEqual(custody.run([sys.executable, '-c', 'import os; os.write(1, b"x" * 100)'],
                                        5, {}, capture=True), b'x' * 100)
        with self.assertRaises(custody.CustodyError):
            custody.run([sys.executable, '-c', 'print("valid output"); raise SystemExit(3)'],
                        5, {}, capture=True)

    def test_capture_deadline_covers_open_and_closed_stdout(self):
        for command in ['import time; time.sleep(30)',
                        'import os,time; os.close(1); time.sleep(30)',
                        'import os,time; [(os.write(1,b"x"),time.sleep(.1)) for _ in range(300)]',
                        'import os,time; pid=os.fork(); time.sleep(30) if pid == 0 else None']:
            with self.subTest(command=command), self.assertRaisesRegex(custody.CustodyError, 'deadline'):
                custody.run([sys.executable, '-c', command], 1, {}, capture=True)

    def test_cli_rejects_missing_arguments(self):
        result = subprocess.run([sys.executable, str(SOURCE)], capture_output=True)
        self.assertEqual(result.returncode, 2)


if __name__ == '__main__':
    unittest.main()

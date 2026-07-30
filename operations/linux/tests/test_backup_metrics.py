"""Store binding, fail-closed freshness and atomic publication contracts."""

import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1]
with mock.patch.object(sys, 'path', [str(SOURCE), *sys.path]):
    SPEC = importlib.util.spec_from_file_location('backup_metrics', SOURCE / 'backup_metrics.py')
    metrics = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(metrics)


class BackupMetricsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.workspace = self.root / 'custody'
        self.workspace.mkdir(mode=0o700)
        self.output = self.root / 'metrics'
        self.output.mkdir(mode=0o750)
        self.identity = 'a' * 64
        self.now = 100000

    def report(self, name='one', **changes):
        attempt = self.workspace / ('custody-' + name)
        attempt.mkdir(mode=0o700)
        report = dict(schema_version=1, operation='upload', status='succeeded',
                      workspace=str(attempt), started_at_unix_seconds=90000,
                      finished_at_unix_seconds=91000, store_identity=self.identity,
                      snapshot='b' * 64, manifest_sha256='c' * 64,
                      backup_created_unix_seconds=80000)
        report.update(changes)
        path = attempt / 'result.json'
        path.write_text(json.dumps(report))
        path.chmod(0o600)
        return path

    def collect(self):
        return metrics.collect(self.workspace, self.identity, self.now)

    def test_freshness_uses_backup_time_not_latest_transfer(self):
        self.report('new')
        self.report('old', backup_created_unix_seconds=1, finished_at_unix_seconds=99000)
        self.assertEqual(self.collect(), (80000, 1))

    def test_failure_does_not_erase_prior_backup_or_advance_freshness(self):
        self.report('success')
        self.report('failure', status='failed', finished_at_unix_seconds=99000,
                    backup_created_unix_seconds=99000)
        self.assertEqual(self.collect(), (80000, 0))

    def test_completion_ties_choose_failure(self):
        self.report('failure', status='failed')
        self.report('success')
        self.assertEqual(self.collect(), (80000, 0))

    def test_empty_pending_and_non_upload_records_cannot_establish_backup(self):
        (self.workspace / 'custody-pending').mkdir(mode=0o700)
        self.report('drill', operation='drill')
        self.report('check', operation='check')
        self.assertEqual(self.collect(), (0, 0))

    def test_invalid_identity_times_and_schema_fail_closed(self):
        for number, changes in enumerate([
            {'store_identity': 'd' * 64}, {'snapshot': 'latest'},
            {'manifest_sha256': None}, {'backup_created_unix_seconds': None},
            {'backup_created_unix_seconds': True}, {'backup_created_unix_seconds': 95000},
            {'finished_at_unix_seconds': 100001}, {'finished_at_unix_seconds': 89999},
            {'finished_at_unix_seconds': 10 ** 1000}, {'schema_version': True},
            {'started_at_unix_seconds': float('nan')}, {'operation': 'unknown'},
            {'workspace': '/different'}, {'status': 'unknown'},
        ]):
            path = self.report(str(number), **changes)
            with self.subTest(changes=changes), self.assertRaises(metrics.CustodyError):
                self.collect()
            path.unlink()
            path.parent.rmdir()

    def test_symlink_and_public_record_are_rejected(self):
        path = self.report()
        path.chmod(0o644)
        with self.assertRaises(metrics.CustodyError):
            self.collect()
        path.unlink()
        path.symlink_to(self.root / 'missing')
        with self.assertRaises(metrics.CustodyError):
            self.collect()

    def test_record_size_attempt_count_and_duplicate_keys_are_bounded(self):
        path = self.report()
        with mock.patch.object(metrics, 'MAX_REPORT_BYTES', 5), self.assertRaises(metrics.CustodyError):
            self.collect()
        with mock.patch.object(metrics, 'MAX_ATTEMPTS', 0), self.assertRaises(metrics.CustodyError):
            self.collect()
        path.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaises(metrics.CustodyError):
            self.collect()

    def test_invalid_collection_replaces_old_success_with_failure_gauges(self):
        path = self.report()
        self.assertEqual(metrics.execute(self.workspace, self.identity, self.output, self.now), 0)
        path.write_text('corrupt')
        self.assertEqual(metrics.execute(self.workspace, self.identity, self.output, self.now), 2)
        contents = (self.output / metrics.METRIC_FILE).read_text()
        self.assertIn('moirai_custody_collection_success 0\n', contents)
        self.assertIn('moirai_custody_backup_created_timestamp_seconds 0\n', contents)
        self.assertNotIn(self.identity, contents)
        self.assertNotIn(str(self.workspace), contents)

    def test_atomic_publication_and_private_group_readable_modes(self):
        metrics.publish(self.output, 'old\n')
        target = self.output / metrics.METRIC_FILE
        with mock.patch.object(metrics.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                metrics.publish(self.output, 'new\n')
        self.assertEqual(target.read_text(), 'old\n')
        self.assertEqual(list(self.output.iterdir()), [target])
        metrics.publish(self.output, 'new\n')
        self.assertEqual(target.read_text(), 'new\n')
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_unsafe_output_does_not_overwrite_symlink_target(self):
        unrelated = self.root / 'unrelated'
        unrelated.write_text('preserve')
        (self.output / metrics.METRIC_FILE).symlink_to(unrelated)
        with self.assertRaises(metrics.CustodyError):
            metrics.publish(self.output, 'new')
        self.assertEqual(unrelated.read_text(), 'preserve')
        (self.output / metrics.METRIC_FILE).unlink()
        self.output.chmod(0o777)
        with self.assertRaises(metrics.CustodyError):
            metrics.publish(self.output, 'new')

    def test_cli_publishes_only_fixed_metrics_and_fails_closed(self):
        path = self.report()
        command = [sys.executable, str(SOURCE / 'backup_metrics.py'),
                   '--workspace', str(self.workspace), '--identity', self.identity,
                   '--textfile-directory', str(self.output)]
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'')
        self.assertIn('moirai_custody_collection_success 1\n',
                      (self.output / metrics.METRIC_FILE).read_text())
        path.write_text('invalid')
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn('moirai_custody_collection_success 0\n',
                      (self.output / metrics.METRIC_FILE).read_text())


if __name__ == '__main__':
    unittest.main()

"""Resource sampling tests, including native Linux process accounting."""

import importlib.util
import os
import pathlib
import json
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "linux_resource_sample.py"
SPEC = importlib.util.spec_from_file_location("linux_resource_sample", SCRIPT)
SAMPLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SAMPLER)


class ResourceSampleTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name).resolve()
        self.data = self.root / "data"
        self.data.mkdir()
        (self.data / "wal").write_bytes(b"12345")
        (self.data / "nested").mkdir()
        (self.data / "nested/snapshot").write_bytes(b"123")
        self.binary = self.root / "server"
        self.binary.write_bytes(b"fixture")
        self.binary.chmod(0o755)
        self.proc = self.root / "proc"
        process = self.proc / "42"
        (process / "fd").mkdir(parents=True)
        (process / "fd/0").symlink_to("/dev/null")
        (process / "exe").symlink_to(self.binary)
        fields = [b"0"] * 22
        fields[0] = b"S"
        for index, value in ((11, 17), (12, 3), (17, 4), (19, 123), (21, 10)):
            fields[index] = str(value).encode()
        (process / "stat").write_bytes(b"42 (a name with ) parens) " + b" ".join(fields))

    def sample(self):
        return SAMPLER.sample(42, 123, self.binary, self.data, proc=self.proc)

    def test_exact_schema_and_accounting(self):
        result = self.sample()
        self.assertEqual(result, {"schema_version": 1, "kind": "moirai-resource-sample",
            "rss_bytes": 10 * os.sysconf("SC_PAGE_SIZE"),
            "cpu_millis": 20000 // os.sysconf("SC_CLK_TCK"),
            "open_file_descriptors": 1, "worker_threads": 4, "storage_bytes": 8})

    def test_wrong_generation_and_executable_are_rejected(self):
        with self.assertRaises(SAMPLER.SampleError):
            SAMPLER.sample(42, 124, self.binary, self.data, proc=self.proc)
        other = self.root / "other"
        other.write_bytes(b"wrong")
        with self.assertRaises(SAMPLER.SampleError):
            SAMPLER.sample(42, 123, other, self.data, proc=self.proc)

    def test_process_replacement_during_storage_scan_rejects_sample(self):
        original = SAMPLER.storage_size

        def replace(*args):
            size = original(*args)
            path = self.proc / "42/stat"
            path.write_bytes(path.read_bytes().replace(b"123", b"124"))
            return size

        with mock.patch.object(SAMPLER, "storage_size", side_effect=replace):
            with self.assertRaises(SAMPLER.SampleError):
                self.sample()

    def test_links_and_special_storage_entries_are_rejected(self):
        link = self.data / "link"
        link.symlink_to(self.binary)
        with self.assertRaises(SAMPLER.SampleError):
            self.sample()
        link.unlink()
        os.mkfifo(link)
        with self.assertRaises(SAMPLER.SampleError):
            self.sample()

    def test_limits_and_deadline(self):
        with self.assertRaises(SAMPLER.SampleError):
            SAMPLER.storage_size(self.data, time.monotonic() - 1)
        with self.assertRaises(SAMPLER.SampleError):
            SAMPLER.storage_size(self.data, time.monotonic() + 1, entry_limit=1)
        for pid in (0, -1, True, 2**31):
            with self.subTest(pid=pid), self.assertRaises(SAMPLER.SampleError):
                SAMPLER.sample(pid, 123, self.binary, self.data, proc=self.proc)

    def test_malformed_and_oversized_process_metadata(self):
        path = self.proc / "42/stat"
        for raw in (b"invalid", b"x" * 16385, path.read_bytes().replace(b"123", b"-1")):
            path.write_bytes(raw)
            with self.assertRaises(SAMPLER.SampleError):
                self.sample()

    def test_untrusted_executable_and_linked_input_are_rejected(self):
        self.binary.chmod(0o777)
        with self.assertRaises(SAMPLER.SampleError):
            self.sample()
        self.binary.chmod(0o755)
        link = self.root / "alias"
        link.symlink_to(self.data)
        with self.assertRaises(SAMPLER.SampleError):
            SAMPLER.sample(42, 123, self.binary, link, proc=self.proc)

    def test_directory_replacement_during_traversal_is_rejected(self):
        original = os.open
        replaced = False

        def replace(path, flags, *args, **kwargs):
            nonlocal replaced
            if path == "nested" and not replaced:
                replaced = True
                (self.data / "nested").rename(self.data / "old-nested")
                (self.data / "nested").mkdir()
            return original(path, flags, *args, **kwargs)

        with mock.patch.object(SAMPLER.os, "open", side_effect=replace):
            with self.assertRaises(SAMPLER.SampleError):
                self.sample()
        self.assertTrue(replaced)

    def test_excessive_depth_is_rejected(self):
        path = self.data
        for _ in range(33):
            path = path / "d"
            path.mkdir()
        with self.assertRaises(SAMPLER.SampleError):
            self.sample()

    def test_cli_failure_has_no_partial_sample_or_path_disclosure(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--pid", "0",
            "--start-ticks", "0", "--executable", str(self.binary),
            "--data-directory", str(self.data)], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"moirai: resource sample unavailable\n")

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux procfs")
    def test_native_process_sample(self):
        pid = os.getpid()
        generation = SAMPLER.process_stat(pathlib.Path(f"/proc/{pid}/stat"), pid)[3]
        result = SAMPLER.sample(pid, generation, pathlib.Path(sys.executable).resolve(), self.data)
        self.assertGreater(result["rss_bytes"], 0)
        self.assertGreater(result["open_file_descriptors"], 0)
        self.assertGreaterEqual(result["worker_threads"], 1)
        self.assertEqual(result["storage_bytes"], 8)
        completed = subprocess.run([sys.executable, str(SCRIPT), "--pid", str(pid),
            "--start-ticks", str(generation), "--executable", str(pathlib.Path(sys.executable).resolve()),
            "--data-directory", str(self.data)], capture_output=True, timeout=5)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(set(json.loads(completed.stdout)), set(result))
        self.assertEqual(json.loads(completed.stdout)["storage_bytes"], 8)


if __name__ == "__main__":
    unittest.main()

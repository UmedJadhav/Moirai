#!/usr/bin/env python3
"""Adversarial tests for release archive validation."""

from __future__ import annotations

import io
import pathlib
import tarfile
import tempfile
import unittest

from verify_archive import ArchiveValidationError, OPERATIONS_FILES, verify_archive


EPOCH = 1_700_000_000
ROOT = "moirai-1.2.3-x86_64-unknown-linux-gnu"


class ArchiveVerifierTests(unittest.TestCase):
    def make_archive(self, mutation=None, operations=False) -> pathlib.Path:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        archive_path = pathlib.Path(temporary_directory.name) / f"{ROOT}.tar.gz"
        entries = [
            self.entry(ROOT, tarfile.DIRTYPE, 0o755),
            self.entry(f"{ROOT}/bin", tarfile.DIRTYPE, 0o755),
            self.entry(f"{ROOT}/bin/moirai-admin", tarfile.REGTYPE, 0o755),
            self.entry(f"{ROOT}/bin/moirai-server", tarfile.REGTYPE, 0o755),
        ]
        if operations:
            entries.extend([
                self.entry(f'{ROOT}/operations', tarfile.DIRTYPE, 0o755),
                self.entry(f'{ROOT}/operations/linux', tarfile.DIRTYPE, 0o755),
            ])
            entries.extend(self.entry(f'{ROOT}/operations/linux/{name}', tarfile.REGTYPE, 0o644)
                           for name in OPERATIONS_FILES)
        if mutation is not None:
            mutation(entries)
        with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
            for entry in entries:
                if entry.isfile():
                    payload = entry.name.encode("utf-8")
                    entry.size = len(payload)
                    archive.addfile(entry, io.BytesIO(payload))
                else:
                    archive.addfile(entry)
        return archive_path

    @staticmethod
    def entry(name: str, entry_type: bytes, mode: int) -> tarfile.TarInfo:
        entry = tarfile.TarInfo(name)
        entry.type = entry_type
        entry.mode = mode
        entry.uid = 0
        entry.gid = 0
        entry.mtime = EPOCH
        return entry

    def assert_rejected(self, mutation, message: str) -> None:
        with self.assertRaisesRegex(ArchiveValidationError, message):
            verify_archive(self.make_archive(mutation), EPOCH)

    def test_accepts_expected_archive(self) -> None:
        verify_archive(self.make_archive(), EPOCH)

    def test_accepts_complete_operations_kit(self):
        verify_archive(self.make_archive(operations=True), EPOCH)

    def test_operations_inventory_is_exact_and_non_executable(self):
        for mutation in [lambda entries: entries.pop(),
                         lambda entries: entries.append(entries[-1]),
                         lambda entries: setattr(entries[-1], 'mode', 0o755),
                         lambda entries: setattr(entries[-1], 'type', tarfile.SYMTYPE),
                         lambda entries: setattr(entries[-1], 'type', tarfile.LNKTYPE),
                         lambda entries: setattr(entries[-1], 'name', f'{ROOT}/operations/linux/../evil'),
                         lambda entries: setattr(entries[-1], 'uid', 1000)]:
            with self.subTest(mutation=mutation), self.assertRaises(ArchiveValidationError):
                verify_archive(self.make_archive(mutation, operations=True), EPOCH)

    def test_oversized_headers_are_rejected_before_reading_declared_payload(self):
        for path, size in [('operations/linux/custody.py', 1024 * 1024 + 1),
                           ('bin/moirai-server', 512 * 1024 * 1024 + 1)]:
            archive_path = self.make_archive()
            with tarfile.open(archive_path, mode='w:gz') as archive:
                entry = self.entry(f'{ROOT}/{path}', tarfile.REGTYPE, 0o644)
                entry.size = size
                archive.addfile(entry)
            self.assertLess(archive_path.stat().st_size, 4096)
            with self.assertRaisesRegex(ArchiveValidationError, 'unpacked size bound'):
                verify_archive(archive_path, EPOCH)

    def test_builder_and_deployer_share_the_exact_operations_inventory(self):
        import ast
        import re
        root = pathlib.Path(__file__).resolve().parents[1]
        module = ast.parse((root / 'deployment/deploy.py').read_text())
        inventory = next(ast.literal_eval(node.value) for node in module.body
                         if isinstance(node, ast.Assign) and
                         any(isinstance(name, ast.Name) and name.id == 'OPERATIONS_FILES' for name in node.targets))
        self.assertEqual(inventory, OPERATIONS_FILES)
        build = (root / 'release/build-bundle.sh').read_text()
        loop = re.search(r'for operations_file in (.*?); do', build, re.S).group(1)
        self.assertEqual(tuple(loop.replace('\\', '').split()), OPERATIONS_FILES)

    def test_rejects_symlink_binary(self) -> None:
        def mutate(entries):
            entries[-1].type = tarfile.SYMTYPE
            entries[-1].linkname = "moirai-admin"

        self.assert_rejected(mutate, "regular non-link file")

    def test_rejects_hardlink_binary(self) -> None:
        def mutate(entries):
            entries[-1].type = tarfile.LNKTYPE
            entries[-1].linkname = f"{ROOT}/bin/moirai-admin"

        self.assert_rejected(mutate, "regular non-link file")

    def test_rejects_fifo_binary(self) -> None:
        self.assert_rejected(
            lambda entries: setattr(entries[-1], "type", tarfile.FIFOTYPE),
            "regular non-link file",
        )

    def test_rejects_non_executable_binary(self) -> None:
        self.assert_rejected(
            lambda entries: setattr(entries[-1], "mode", 0o644),
            "mode 0755",
        )

    def test_rejects_non_root_ownership(self) -> None:
        self.assert_rejected(
            lambda entries: setattr(entries[-1], "uid", 1000),
            "owned by uid 0 and gid 0",
        )

    def test_rejects_misleading_owner_name(self) -> None:
        self.assert_rejected(
            lambda entries: setattr(entries[-1], "uname", "builder"),
            "unsafe owner or group names",
        )

    def test_rejects_non_directory_root(self) -> None:
        self.assert_rejected(
            lambda entries: setattr(entries[0], "type", tarfile.REGTYPE),
            "directory entry has an unexpected type",
        )

    def test_rejects_unexpected_entry(self) -> None:
        def mutate(entries):
            entries.append(self.entry(f"{ROOT}/README", tarfile.REGTYPE, 0o644))

        self.assert_rejected(mutate, "entries do not match")


if __name__ == "__main__":
    unittest.main()

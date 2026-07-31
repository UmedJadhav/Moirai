#!/usr/bin/env python3
"""Deterministic tests for clean-build release-bundle comparison."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "compare_bundles.py"
REPOSITORY_ROOT = SCRIPT.parents[2]
SPEC = importlib.util.spec_from_file_location("compare_bundles", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "1.2.3"
TARGET = "x86_64-unknown-linux-gnu"
EPOCH = 1_700_000_000


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class BundleComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)

    def make_bundle(
        self,
        name: str,
        *,
        archive_payload: bytes = b"release-archive",
        commit: str = COMMIT,
        extra_metadata: dict[str, object] | None = None,
    ) -> pathlib.Path:
        bundle = self.root / name
        bundle.mkdir()
        archive_name = f"moirai-{VERSION}-{TARGET}.tar.gz"
        server_name = f"moirai-server-{VERSION}.cdx.json"
        admin_name = f"moirai-admin-{VERSION}.cdx.json"
        subjects = {
            archive_name: archive_payload,
            server_name: b'{"component":"server"}\n',
            admin_name: b'{"component":"admin"}\n',
        }
        for subject_name, value in subjects.items():
            (bundle / subject_name).write_bytes(value)
        metadata: dict[str, object] = {
            "schema_version": 1,
            "version": VERSION,
            "commit": commit,
            "target": TARGET,
            "source_date_epoch": EPOCH,
            "tools": {
                "rustc": "rustc 1.85.0",
                "cargo": "cargo 1.85.0",
                "cargo_cyclonedx": "cargo-cyclonedx 0.5.9",
            },
            "subjects": [
                {"name": subject_name, "sha256": digest(value)}
                for subject_name, value in sorted(subjects.items())
            ],
        }
        if extra_metadata:
            metadata.update(extra_metadata)
        metadata_bytes = (json.dumps(metadata, separators=(",", ":")) + "\n").encode()
        (bundle / "BUILD-METADATA.json").write_bytes(metadata_bytes)
        checksums = {
            "BUILD-METADATA.json": digest(metadata_bytes),
            **{subject_name: digest(value) for subject_name, value in subjects.items()},
        }
        manifest = "".join(
            f"{subject_digest}  {subject_name}\n"
            for subject_name, subject_digest in sorted(checksums.items())
        )
        (bundle / "SHA256SUMS").write_text(manifest, encoding="ascii")
        return bundle

    def make_verified_bundle(
        self, name: str, *, server_payload: bytes = b"server"
    ) -> pathlib.Path:
        bundle = self.root / name
        bundle.mkdir()
        root = f"moirai-{VERSION}-{TARGET}"
        archive_name = f"{root}.tar.gz"
        archive_path = bundle / archive_name
        with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
            for member_name, member_type, mode, payload in [
                (root, tarfile.DIRTYPE, 0o755, None),
                (f"{root}/bin", tarfile.DIRTYPE, 0o755, None),
                (f"{root}/bin/moirai-admin", tarfile.REGTYPE, 0o755, b"admin"),
                (f"{root}/bin/moirai-server", tarfile.REGTYPE, 0o755, server_payload),
            ]:
                member = tarfile.TarInfo(member_name)
                member.type = member_type
                member.mode = mode
                member.uid = 0
                member.gid = 0
                member.mtime = EPOCH
                if payload is None:
                    archive.addfile(member)
                else:
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))

        subjects: dict[str, bytes] = {archive_name: archive_path.read_bytes()}
        for package, component in [
            ("moirai-server", "server"),
            ("moirai-backup", "admin"),
        ]:
            sbom_name = f"moirai-{component}-{VERSION}.cdx.json"
            sbom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": package}},
                "components": [{"name": package, "version": VERSION}],
                "dependencies": [{"ref": package, "dependsOn": []}],
            }
            value = (json.dumps(sbom, separators=(",", ":")) + "\n").encode()
            (bundle / sbom_name).write_bytes(value)
            subjects[sbom_name] = value

        metadata = {
            "schema_version": 1,
            "version": VERSION,
            "commit": COMMIT,
            "target": TARGET,
            "source_date_epoch": EPOCH,
            "tools": {
                "rustc": "rustc 1.85.0",
                "cargo": "cargo 1.85.0",
                "cargo_cyclonedx": "cargo-cyclonedx 0.5.9",
            },
            "subjects": [
                {"name": subject_name, "sha256": digest(value)}
                for subject_name, value in sorted(subjects.items())
            ],
        }
        metadata_bytes = (json.dumps(metadata, separators=(",", ":")) + "\n").encode()
        (bundle / "BUILD-METADATA.json").write_bytes(metadata_bytes)
        checksums = {
            "BUILD-METADATA.json": digest(metadata_bytes),
            **{subject_name: digest(value) for subject_name, value in subjects.items()},
        }
        (bundle / "SHA256SUMS").write_text(
            "".join(
                f"{subject_digest}  {subject_name}\n"
                for subject_name, subject_digest in sorted(checksums.items())
            ),
            encoding="ascii",
        )
        return bundle

    @staticmethod
    def replace_metadata(bundle: pathlib.Path, value: bytes) -> None:
        metadata = bundle / "BUILD-METADATA.json"
        metadata.write_bytes(value)
        checksums = (bundle / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        checksums[0] = f"{digest(value)}  BUILD-METADATA.json"
        (bundle / "SHA256SUMS").write_text(
            "\n".join(checksums) + "\n", encoding="ascii"
        )

    @staticmethod
    def no_op_verifier(_bundle: pathlib.Path) -> None:
        return None

    def test_identical_bundles_publish_canonical_create_only_evidence(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        report = self.root / "comparison.json"

        self.assertTrue(
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        )
        value = report.read_bytes()
        parsed = json.loads(value)
        self.assertEqual(parsed["result"], "matched")
        self.assertEqual(parsed["identity"]["commit"], COMMIT)
        self.assertEqual(len(parsed["subjects"]), 4)
        self.assertEqual(
            [tool["name"] for tool in parsed["verification_tools"]],
            ["compare_bundles.py", "verify-bundle.sh", "verify_archive.py"],
        )
        self.assertTrue(
            all(len(tool["sha256"]) == 64 for tool in parsed["verification_tools"])
        )
        expected_tools = {
            "compare_bundles.py": SCRIPT,
            "verify-bundle.sh": SCRIPT.with_name("verify-bundle.sh"),
            "verify_archive.py": SCRIPT.with_name("verify_archive.py"),
        }
        self.assertEqual(
            {tool["name"]: tool["sha256"] for tool in parsed["verification_tools"]},
            {name: digest(path.read_bytes()) for name, path in expected_tools.items()},
        )
        self.assertTrue(all(subject["match"] for subject in parsed["subjects"]))
        self.assertEqual(value, COMPARE._canonical_bytes(parsed))
        self.assertEqual(report.stat().st_mode & 0o777, 0o400)

        with self.assertRaisesRegex(COMPARE.ComparisonError, "already exists"):
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        self.assertEqual(report.read_bytes(), value)

    def test_different_subjects_publish_diagnostic_evidence(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second", archive_payload=b"different-archive")
        report = self.root / "comparison.json"

        self.assertFalse(
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        )
        parsed = json.loads(report.read_bytes())
        self.assertEqual(parsed["result"], "different")
        differences = [subject["name"] for subject in parsed["subjects"] if not subject["match"]]
        self.assertEqual(
            differences,
            [
                "BUILD-METADATA.json",
                f"moirai-{VERSION}-{TARGET}.tar.gz",
            ],
        )

    def test_candidate_identity_must_match_and_no_report_is_published(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second", commit="f" * 40)
        report = self.root / "comparison.json"

        with self.assertRaisesRegex(COMPARE.ComparisonError, "same release candidate"):
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        self.assertFalse(report.exists())

    def test_tampering_is_rejected_before_comparison(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        archive = next(second.glob("*.tar.gz"))
        archive.write_bytes(b"tampered")

        with self.assertRaisesRegex(COMPARE.ComparisonError, "digest does not match"):
            COMPARE._compare_bundles_with(
                first, second, self.root / "comparison.json", self.no_op_verifier
            )

    def test_checksum_manifest_rejects_duplicates_unsafe_names_and_noncanonical_order(self) -> None:
        mutations = {
            "duplicate": lambda lines: lines + [lines[0]],
            "unsafe": lambda lines: [lines[0].split("  ")[0] + "  ../escape"] + lines[1:],
            "order": lambda lines: list(reversed(lines)),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                bundle = self.make_bundle(label)
                manifest = bundle / "SHA256SUMS"
                lines = manifest.read_text(encoding="ascii").splitlines()
                manifest.write_text("\n".join(mutate(lines)) + "\n", encoding="ascii")
                with self.assertRaises(COMPARE.ComparisonError):
                    COMPARE._snapshot_bundle(bundle)

    def test_metadata_rejects_unknown_and_duplicate_fields(self) -> None:
        unknown = self.make_bundle("unknown", extra_metadata={"unexpected": True})
        with self.assertRaisesRegex(COMPARE.ComparisonError, "fields do not match"):
            COMPARE._snapshot_bundle(unknown)

        duplicate = self.make_bundle("duplicate")
        metadata_path = duplicate / "BUILD-METADATA.json"
        metadata = metadata_path.read_text(encoding="utf-8")
        metadata_path.write_text(
            metadata.replace('{"schema_version":1', '{"schema_version":1,"schema_version":1'),
            encoding="utf-8",
        )
        checksum_path = duplicate / "SHA256SUMS"
        checksums = checksum_path.read_text(encoding="ascii").splitlines()
        checksums[0] = f"{digest(metadata_path.read_bytes())}  BUILD-METADATA.json"
        checksum_path.write_text("\n".join(checksums) + "\n", encoding="ascii")
        with self.assertRaisesRegex(COMPARE.ComparisonError, "duplicate JSON field"):
            COMPARE._snapshot_bundle(duplicate)

    def test_symlinked_subject_and_bundle_are_rejected(self) -> None:
        bundle = self.make_bundle("bundle")
        archive = next(bundle.glob("*.tar.gz"))
        saved = self.root / "saved-archive"
        archive.rename(saved)
        archive.symlink_to(saved)
        with self.assertRaisesRegex(COMPARE.ComparisonError, "regular non-link"):
            COMPARE._snapshot_bundle(bundle)

        linked_bundle = self.root / "linked-bundle"
        linked_bundle.symlink_to(bundle, target_is_directory=True)
        with self.assertRaisesRegex(COMPARE.ComparisonError, "directory, not a link"):
            COMPARE._snapshot_bundle(linked_bundle)
        with self.assertRaisesRegex(COMPARE.ComparisonError, "must not be a symbolic link"):
            COMPARE._resolve_bundle_directory(linked_bundle, "bundle")

    def test_external_verifier_runs_for_both_inputs_and_failure_stops_publication(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        seen: list[pathlib.Path] = []

        def verifier(bundle: pathlib.Path) -> None:
            seen.append(bundle)
            if bundle == second.resolve():
                raise COMPARE.ComparisonError("release bundle verification failed")

        with self.assertRaisesRegex(COMPARE.ComparisonError, "verification failed"):
            COMPARE._compare_bundles_with(first, second, self.root / "comparison.json", verifier)
        self.assertEqual(seen, [first.resolve(), second.resolve()])
        self.assertFalse((self.root / "comparison.json").exists())

    def test_bundle_replacement_during_external_verification_is_rejected(self) -> None:
        first = self.make_bundle("first")
        replacement = self.make_bundle("replacement")
        second = self.make_bundle("second")
        saved = self.root / "saved-first"

        def verifier(bundle: pathlib.Path) -> None:
            if bundle == first.resolve():
                first.rename(saved)
                replacement.rename(first)

        with self.assertRaisesRegex(COMPARE.ComparisonError, "changed during external"):
            COMPARE._compare_bundles_with(
                first, second, self.root / "comparison.json", verifier
            )
        self.assertFalse((self.root / "comparison.json").exists())

    def test_first_bundle_replacement_during_second_verification_is_rejected(self) -> None:
        first = self.make_bundle("first")
        replacement = self.make_bundle("replacement")
        second = self.make_bundle("second")
        saved = self.root / "saved-first"

        def verifier(bundle: pathlib.Path) -> None:
            if bundle == second.resolve():
                first.rename(saved)
                replacement.rename(first)

        with self.assertRaisesRegex(COMPARE.ComparisonError, "changed after external"):
            COMPARE._compare_bundles_with(
                first, second, self.root / "comparison.json", verifier
            )
        self.assertFalse((self.root / "comparison.json").exists())

    def test_output_parent_is_bound_before_bundle_verification(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        reports = self.root / "reports"
        reports.mkdir()
        moved = self.root / "reports-authorized"

        def verifier(bundle: pathlib.Path) -> None:
            if bundle == first.resolve():
                reports.rename(moved)
                reports.mkdir()

        with self.assertRaisesRegex(COMPARE.ComparisonError, "parent changed"):
            COMPARE._compare_bundles_with(
                first, second, reports / "comparison.json", verifier
            )
        self.assertFalse((reports / "comparison.json").exists())
        self.assertFalse((moved / "comparison.json").exists())

    def test_output_parent_replacement_before_descriptor_open_is_rejected(self) -> None:
        reports = self.root / "reports"
        reports.mkdir()
        moved = self.root / "reports-before-open"
        report = reports / "comparison.json"
        real_open = os.open
        replaced = False

        def replace_before_open(path: object, flags: int, *args: object, **options: object) -> int:
            nonlocal replaced
            if pathlib.Path(path) == reports and not replaced:
                replaced = True
                reports.rename(moved)
                reports.mkdir()
            return real_open(path, flags, *args, **options)

        with mock.patch.object(COMPARE.os, "open", side_effect=replace_before_open):
            with self.assertRaisesRegex(COMPARE.ComparisonError, "during authorization"):
                COMPARE._authorize_report_destination(report)
        self.assertFalse(report.exists())
        self.assertFalse((moved / "comparison.json").exists())

    def test_output_parent_replacement_after_containment_resolution_is_rejected(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        reports = self.root / "reports"
        reports.mkdir()
        moved = self.root / "reports-contained"
        real_identity = COMPARE._directory_device_inode

        def replace_after_identity(path: pathlib.Path, label: str) -> tuple[int, int]:
            identity = real_identity(path, label)
            if label == "report parent":
                reports.rename(moved)
                reports.mkdir()
            return identity

        with mock.patch.object(
            COMPARE, "_directory_device_inode", side_effect=replace_after_identity
        ):
            with self.assertRaisesRegex(
                COMPARE.ComparisonError, "containment authorization"
            ):
                COMPARE._compare_bundles_with(
                    first,
                    second,
                    reports / "comparison.json",
                    self.no_op_verifier,
                )
        self.assertFalse((reports / "comparison.json").exists())
        self.assertFalse((moved / "comparison.json").exists())

    def test_report_cannot_be_published_inside_an_input_bundle(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        with self.assertRaisesRegex(COMPARE.ComparisonError, "outside both bundles"):
            COMPARE._compare_bundles_with(
                first, second, first / "comparison.json", self.no_op_verifier
            )

    @mock.patch.object(COMPARE, "_directory_device_inode")
    def test_distinct_paths_with_the_same_device_and_inode_are_rejected(
        self, identity: mock.Mock
    ) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        identity.return_value = (7, 11)
        with self.assertRaisesRegex(COMPARE.ComparisonError, "distinct directories"):
            COMPARE._compare_bundles_with(
                first, second, self.root / "comparison.json", self.no_op_verifier
            )

    @mock.patch.object(COMPARE.subprocess, "run")
    def test_external_verifier_is_bounded_and_fail_closed(self, run: mock.Mock) -> None:
        run.return_value = subprocess.CompletedProcess([], 1, "", "failure")
        with self.assertRaisesRegex(COMPARE.ComparisonError, "verification failed"):
            COMPARE._run_verifier(self.root / "bundle")
        arguments, options = run.call_args
        self.assertEqual(arguments[0][0], "bash")
        self.assertEqual(options["timeout"], 300)
        self.assertIs(options["stdin"], subprocess.DEVNULL)
        self.assertIs(options["stdout"], subprocess.DEVNULL)
        self.assertIs(options["stderr"], subprocess.DEVNULL)

    def test_cli_distinguishes_match_difference_and_invalid_input(self) -> None:
        arguments = ["compare_bundles.py", "first", "second", "report"]
        cases = [
            (True, None, 0),
            (False, None, 1),
            (None, COMPARE.ComparisonError("invalid"), 2),
            (None, OSError("filesystem"), 2),
            (None, UnicodeError("encoding"), 2),
            (None, subprocess.TimeoutExpired("verifier", 1), 2),
        ]
        for result, error, expected in cases:
            with self.subTest(expected=expected):
                behavior = {"return_value": result}
                if error is not None:
                    behavior = {"side_effect": error}
                with (
                    mock.patch.object(sys, "argv", arguments),
                    mock.patch.object(COMPARE, "compare_bundles", **behavior),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                ):
                    self.assertEqual(COMPARE.main(), expected)

    @unittest.skipUnless(
        all(shutil.which(command) for command in ("bash", "jq", "python3", "shasum")),
        "release verifier dependencies are unavailable",
    )
    def test_real_bundle_verifier_and_snapshot_accept_complete_fixture(self) -> None:
        bundle = self.make_verified_bundle("verified")
        COMPARE._run_verifier(bundle)
        snapshot = COMPARE._snapshot_bundle(bundle)
        self.assertEqual(snapshot["identity"]["commit"], COMMIT)
        self.assertEqual(len(snapshot["checksums"]), 4)

    @unittest.skipUnless(
        all(shutil.which(command) for command in ("bash", "jq", "python3", "shasum")),
        "release verifier dependencies are unavailable",
    )
    def test_black_box_status_one_means_a_complete_difference_report(self) -> None:
        first = self.make_verified_bundle("first")
        matched = self.root / "matched"
        shutil.copytree(first, matched)
        different = self.make_verified_bundle("different", server_payload=b"changed-server")
        invalid = self.root / "invalid"
        shutil.copytree(first, invalid)
        next(invalid.glob("*.tar.gz")).write_bytes(b"tampered")

        cases = [
            (matched, "matched.json", 0, "matched"),
            (different, "different.json", 1, "different"),
            (invalid, "invalid.json", 2, None),
        ]
        for second, report_name, expected_status, expected_result in cases:
            with self.subTest(expected_status=expected_status):
                report = self.root / report_name
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), str(first), str(second), str(report)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(result.returncode, expected_status)
                if expected_result is None:
                    self.assertFalse(report.exists())
                else:
                    value = report.read_bytes()
                    parsed = json.loads(value)
                    self.assertEqual(parsed["result"], expected_result)
                    self.assertEqual(value, COMPARE._canonical_bytes(parsed))
                    if expected_status == 1:
                        self.assertTrue(
                            any(not subject["match"] for subject in parsed["subjects"])
                        )

    @unittest.skipUnless(
        hasattr(os, "symlink")
        and all(shutil.which(command) for command in ("bash", "jq", "python3", "shasum")),
        "release verifier dependencies or symbolic links are unavailable",
    )
    def test_symlinked_comparator_uses_exact_verifiers_from_a_hostile_working_directory(
        self,
    ) -> None:
        first = self.make_verified_bundle("first")
        second = self.root / "second"
        shutil.copytree(first, second)
        launcher = self.root / "linked-comparator.py"
        launcher.symlink_to(SCRIPT)
        hostile = self.root / "hostile-working-directory"
        hostile.mkdir()
        report = self.root / "comparison.json"

        result = subprocess.run(
            [sys.executable, str(launcher), str(first), str(second), str(report)],
            cwd=hostile,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(report.read_bytes())
        self.assertEqual(parsed["result"], "matched")
        self.assertEqual(
            {tool["name"]: tool["sha256"] for tool in parsed["verification_tools"]},
            {
                "compare_bundles.py": digest(SCRIPT.read_bytes()),
                "verify-bundle.sh": digest(SCRIPT.with_name("verify-bundle.sh").read_bytes()),
                "verify_archive.py": digest(SCRIPT.with_name("verify_archive.py").read_bytes()),
            },
        )

    @unittest.skipUnless(
        all(shutil.which(command) for command in ("bash", "jq", "python3", "shasum")),
        "release verifier dependencies are unavailable",
    )
    def test_relative_bundles_cannot_be_substituted_after_verifier_changes_directory(
        self,
    ) -> None:
        source = self.make_verified_bundle("source")
        hostile = self.root / "hostile-working-directory"
        hostile.mkdir()
        with tempfile.TemporaryDirectory(
            prefix=".relative-bundle-surrogate-", dir=REPOSITORY_ROOT
        ) as surrogate_raw:
            surrogate = pathlib.Path(surrogate_raw)
            relative_root = surrogate.name
            caller_root = hostile / relative_root
            caller_root.mkdir()
            caller_first = caller_root / "first"
            caller_second = caller_root / "second"
            shutil.copytree(source, caller_first)
            shutil.copytree(source, caller_second)

            surrogate_first = surrogate / "first"
            surrogate_second = surrogate / "second"
            shutil.copytree(source, surrogate_first)
            shutil.copytree(source, surrogate_second)
            surrogate_archive = next(surrogate_first.glob("*.tar.gz"))
            surrogate_archive.write_bytes(b"invalid same-name surrogate")
            self.assertNotEqual(
                next(caller_first.glob("*.tar.gz")).read_bytes(),
                surrogate_archive.read_bytes(),
            )

            report = self.root / "relative-comparison.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    f"{relative_root}/first",
                    f"{relative_root}/second",
                    str(report),
                ],
                cwd=hostile,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed = json.loads(report.read_bytes())
            self.assertEqual(parsed["result"], "matched")

    @unittest.skipUnless(
        all(shutil.which(command) for command in ("bash", "jq", "python3", "shasum")),
        "release verifier dependencies are unavailable",
    )
    def test_black_box_malformed_json_and_nul_path_exit_two_without_traceback(self) -> None:
        first = self.make_verified_bundle("first")
        base = self.root / "base"
        shutil.copytree(first, base)
        nested = self.root / "nested"
        shutil.copytree(base, nested)
        self.replace_metadata(nested, b"[" * 2000 + b"0" + b"]" * 2000)
        oversized = self.root / "oversized-integer"
        shutil.copytree(base, oversized)
        metadata = (oversized / "BUILD-METADATA.json").read_bytes()
        metadata = metadata.replace(str(EPOCH).encode(), b"9" * 5000, 1)
        self.replace_metadata(oversized, metadata)

        for malformed, report_name in [
            (nested, "nested-report.json"),
            (oversized, "integer-report.json"),
        ]:
            with self.subTest(report_name=report_name):
                report = self.root / report_name
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), str(first), str(malformed), str(report)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse(report.exists())

        nul_code = (
            "import runpy,sys;"
            f"sys.argv=[{str(SCRIPT)!r},{str(first)!r},{str(base)!r},'bad\\x00report'];"
            f"runpy.run_path({str(SCRIPT)!r},run_name='__main__')"
        )
        nul_result = subprocess.run(
            [sys.executable, "-c", nul_code],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(nul_result.returncode, 2)
        self.assertNotIn("Traceback", nul_result.stderr)

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links are unavailable")
    def test_output_symlink_is_never_replaced(self) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        target = self.root / "target"
        target.write_bytes(b"preserve")
        report = self.root / "comparison.json"
        report.symlink_to(target)
        with self.assertRaisesRegex(COMPARE.ComparisonError, "already exists"):
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        self.assertEqual(target.read_bytes(), b"preserve")

    @mock.patch.object(COMPARE.os, "link")
    def test_output_creation_race_preserves_foreign_file_and_cleans_temporary(
        self, link: mock.Mock
    ) -> None:
        first = self.make_bundle("first")
        second = self.make_bundle("second")
        report = self.root / "comparison.json"

        def race(_source: str, destination: str, **options: object) -> None:
            descriptor = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
                dir_fd=options["dst_dir_fd"],
            )
            try:
                os.write(descriptor, b"preserve")
            finally:
                os.close(descriptor)
            raise FileExistsError

        link.side_effect = race
        with self.assertRaisesRegex(COMPARE.ComparisonError, "already exists"):
            COMPARE._compare_bundles_with(first, second, report, self.no_op_verifier)
        self.assertEqual(report.read_bytes(), b"preserve")
        self.assertEqual(
            [path for path in self.root.iterdir() if path.name.startswith(".comparison")],
            [],
        )

    def test_parent_replacement_cannot_redirect_successful_publication(self) -> None:
        reports = self.root / "reports"
        reports.mkdir()
        moved = self.root / "reports-moved"
        report = reports / "comparison.json"
        real_link = os.link

        def replace_parent(
            source: str, destination: str, **options: object
        ) -> None:
            reports.rename(moved)
            reports.mkdir()
            real_link(source, destination, **options)

        with mock.patch.object(COMPARE.os, "link", side_effect=replace_parent):
            with self.assertRaisesRegex(COMPARE.ComparisonError, "publication is uncertain"):
                COMPARE._publish_create_only(report, b"evidence\n")
        self.assertFalse(report.exists())
        self.assertEqual((moved / "comparison.json").read_bytes(), b"evidence\n")

    def test_prepublication_write_sync_chmod_and_link_failures_leave_no_artifact(self) -> None:
        for operation in ("write", "fsync", "fchmod", "link"):
            with self.subTest(operation=operation):
                parent = self.root / f"failure-{operation}"
                parent.mkdir()
                report = parent / "comparison.json"
                with mock.patch.object(
                    COMPARE.os, operation, side_effect=OSError(f"{operation} failed")
                ):
                    with self.assertRaisesRegex(
                        COMPARE.ComparisonError, "publication failed"
                    ):
                        COMPARE._publish_create_only(report, b"evidence\n")
                self.assertFalse(report.exists())
                self.assertEqual(list(parent.iterdir()), [])

    def test_postlink_directory_sync_failure_preserves_complete_evidence(self) -> None:
        parent = self.root / "sync-failure"
        parent.mkdir()
        report = parent / "comparison.json"
        with mock.patch.object(
            COMPARE.os,
            "fsync",
            side_effect=[None, None, OSError("directory sync failed")],
        ):
            with self.assertRaisesRegex(COMPARE.ComparisonError, "publication is uncertain"):
                COMPARE._publish_create_only(report, b"evidence\n")
        self.assertEqual(report.read_bytes(), b"evidence\n")
        self.assertEqual(list(parent.iterdir()), [report])

    def test_postlink_unlink_failure_preserves_evidence_and_reports_cleanup(self) -> None:
        parent = self.root / "unlink-failure"
        parent.mkdir()
        report = parent / "comparison.json"
        with mock.patch.object(
            COMPARE.os, "unlink", side_effect=OSError("unlink failed")
        ):
            with self.assertRaisesRegex(COMPARE.ComparisonError, "cleanup failed"):
                COMPARE._publish_create_only(report, b"evidence\n")
        self.assertEqual(report.read_bytes(), b"evidence\n")
        temporary = [path for path in parent.iterdir() if path != report]
        self.assertEqual(len(temporary), 1)
        self.assertEqual(temporary[0].read_bytes(), b"evidence\n")

    def test_prepublication_cleanup_failure_is_explicit_and_preserves_no_report(self) -> None:
        parent = self.root / "cleanup-failure"
        parent.mkdir()
        report = parent / "comparison.json"
        with (
            mock.patch.object(COMPARE.os, "write", side_effect=OSError("write failed")),
            mock.patch.object(COMPARE.os, "unlink", side_effect=OSError("cleanup failed")),
        ):
            with self.assertRaisesRegex(COMPARE.ComparisonError, "cleanup failed"):
                COMPARE._publish_create_only(report, b"evidence\n")
        self.assertFalse(report.exists())
        temporary = list(parent.iterdir())
        self.assertEqual(len(temporary), 1)
        self.assertEqual(temporary[0].read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()

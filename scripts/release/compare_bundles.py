#!/usr/bin/env python3
"""Compare two verified release bundles and publish canonical evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
from collections.abc import Callable
from typing import Any


SCHEMA_VERSION = 1
REPORT_KIND = "moirai-clean-build-comparison"
TARGET = "x86_64-unknown-linux-gnu"
MAX_CHECKSUM_BYTES = 16 * 1024
MAX_METADATA_BYTES = 64 * 1024
MAX_SBOM_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_VERIFIER_BYTES = 1024 * 1024
MAX_TOOL_VALUE_BYTES = 1024
SAFE_NAME = re.compile(r"^[A-Za-z0-9._+-]+$")
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
COMPARATOR_PATH = pathlib.Path(__file__).resolve(strict=True)
VERIFIER_DIRECTORY = COMPARATOR_PATH.parent
BUNDLE_VERIFIER_PATH = VERIFIER_DIRECTORY / "verify-bundle.sh"
ARCHIVE_VERIFIER_PATH = VERIFIER_DIRECTORY / "verify_archive.py"


class ComparisonError(ValueError):
    """Raised when inputs cannot produce trustworthy comparison evidence."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ComparisonError(f"duplicate JSON field: {key}")
        value[key] = item
    return value


def _exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise ComparisonError(f"{label} fields do not match the schema")


def _inspect_regular(
    path: pathlib.Path, maximum: int, label: str, *, capture: bool
) -> tuple[bytes | None, str, tuple[int, int, int, int]]:
    try:
        before = path.lstat()
    except OSError as error:
        raise ComparisonError(f"cannot inspect {label}") from error
    if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
        raise ComparisonError(f"{label} must be a regular non-link file")
    if before.st_size > maximum:
        raise ComparisonError(f"{label} exceeds its size limit")

    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ComparisonError(f"cannot open {label}") from error
    try:
        opened = os.fstat(descriptor)
        identity = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
        expected_identity = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        )
        if identity != expected_identity or not stat.S_ISREG(opened.st_mode):
            raise ComparisonError(f"{label} changed while it was opened")
        chunks: list[bytes] | None = [] if capture else None
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            if chunks is not None:
                chunks.append(chunk)
            hasher.update(chunk)
            total += len(chunk)
            if total > maximum:
                raise ComparisonError(f"{label} exceeds its size limit")
        after = os.fstat(descriptor)
        after_identity = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        )
        if after_identity != identity:
            raise ComparisonError(f"{label} changed while it was read")
        return (
            b"".join(chunks) if chunks is not None else None,
            hasher.hexdigest(),
            identity,
        )
    finally:
        os.close(descriptor)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _parse_checksums(value: bytes) -> dict[str, str]:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise ComparisonError("checksum manifest is not ASCII") from error
    if not text.endswith("\n"):
        raise ComparisonError("checksum manifest is not canonical")
    records: dict[str, str] = {}
    for line in text.splitlines():
        fields = line.split("  ")
        if (
            len(fields) != 2
            or HEX_64.fullmatch(fields[0]) is None
            or SAFE_NAME.fullmatch(fields[1]) is None
            or fields[1] in records
        ):
            raise ComparisonError("checksum manifest contains an invalid record")
        records[fields[1]] = fields[0]
    if len(records) != 4 or list(records) != sorted(records):
        raise ComparisonError("checksum manifest membership or ordering is invalid")
    if "BUILD-METADATA.json" not in records:
        raise ComparisonError("checksum manifest omits build metadata")
    return records


def _parse_metadata(value: bytes) -> dict[str, Any]:
    try:
        metadata = json.loads(value, object_pairs_hook=_strict_object)
    except ComparisonError:
        raise
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ComparisonError("build metadata is invalid JSON") from error
    if not isinstance(metadata, dict):
        raise ComparisonError("build metadata must be an object")
    _exact_keys(
        metadata,
        {
            "schema_version",
            "version",
            "commit",
            "target",
            "source_date_epoch",
            "tools",
            "subjects",
        },
        "build metadata",
    )
    if metadata["schema_version"] != 1 or isinstance(metadata["schema_version"], bool):
        raise ComparisonError("unsupported build metadata schema")
    if not isinstance(metadata["version"], str) or SAFE_NAME.fullmatch(metadata["version"]) is None:
        raise ComparisonError("build version is invalid")
    if not isinstance(metadata["commit"], str) or HEX_40.fullmatch(metadata["commit"]) is None:
        raise ComparisonError("build commit is invalid")
    if metadata["target"] != TARGET:
        raise ComparisonError("build target is unsupported")
    epoch = metadata["source_date_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ComparisonError("build timestamp is invalid")

    tools = metadata["tools"]
    if not isinstance(tools, dict):
        raise ComparisonError("build tools must be an object")
    _exact_keys(tools, {"rustc", "cargo", "cargo_cyclonedx"}, "build tools")
    for value in tools.values():
        if (
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > MAX_TOOL_VALUE_BYTES
            or any(character in value for character in "\r\n\0")
        ):
            raise ComparisonError("build tool identity is invalid")

    subjects = metadata["subjects"]
    if not isinstance(subjects, list) or len(subjects) != 3:
        raise ComparisonError("build subject membership is invalid")
    seen: set[str] = set()
    for subject in subjects:
        if not isinstance(subject, dict):
            raise ComparisonError("build subject must be an object")
        _exact_keys(subject, {"name", "sha256"}, "build subject")
        name = subject["name"]
        digest = subject["sha256"]
        if (
            not isinstance(name, str)
            or SAFE_NAME.fullmatch(name) is None
            or name in seen
            or not isinstance(digest, str)
            or HEX_64.fullmatch(digest) is None
        ):
            raise ComparisonError("build subject is invalid")
        seen.add(name)
    return metadata


def _subject_limit(name: str) -> int:
    if name == "BUILD-METADATA.json":
        return MAX_METADATA_BYTES
    if name.endswith(".tar.gz"):
        return MAX_ARCHIVE_BYTES
    if name.endswith(".cdx.json"):
        return MAX_SBOM_BYTES
    raise ComparisonError("checksum manifest names an unsupported subject")


def _run_verifier(bundle: pathlib.Path) -> None:
    try:
        result = subprocess.run(
            ["bash", str(BUNDLE_VERIFIER_PATH), str(bundle)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=300,
            env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C", "TZ": "UTC"},
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ComparisonError("release bundle verifier could not complete") from error
    if result.returncode != 0:
        raise ComparisonError("release bundle verification failed")


def _verification_tools_snapshot() -> dict[str, Any]:
    tools = [
        ("compare_bundles.py", COMPARATOR_PATH),
        ("verify-bundle.sh", BUNDLE_VERIFIER_PATH),
        ("verify_archive.py", ARCHIVE_VERIFIER_PATH),
    ]
    reported = []
    identities = {}
    for name, path in tools:
        _value, digest, identity = _inspect_regular(
            path, MAX_VERIFIER_BYTES, "verification tool", capture=False
        )
        reported.append({"name": name, "sha256": digest})
        identities[name] = identity
    return {"reported": reported, "_filesystem_identity": identities}


def _snapshot_bundle(bundle: pathlib.Path) -> dict[str, Any]:
    try:
        metadata = bundle.lstat()
    except OSError as error:
        raise ComparisonError("cannot inspect bundle directory") from error
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise ComparisonError("bundle path must be a directory, not a link")
    directory_identity = (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
    )
    try:
        entries = list(bundle.iterdir())
    except OSError as error:
        raise ComparisonError("cannot enumerate bundle directory") from error
    if len(entries) != 5 or any(entry.name in {"", ".", ".."} for entry in entries):
        raise ComparisonError("bundle directory membership is invalid")

    checksum_bytes, _checksum_digest, checksum_identity = _inspect_regular(
        bundle / "SHA256SUMS",
        MAX_CHECKSUM_BYTES,
        "checksum manifest",
        capture=True,
    )
    assert checksum_bytes is not None
    checksums = _parse_checksums(checksum_bytes)
    if {entry.name for entry in entries} != set(checksums) | {"SHA256SUMS"}:
        raise ComparisonError("bundle directory differs from checksum membership")

    metadata_bytes: bytes | None = None
    file_identities = {"SHA256SUMS": checksum_identity}
    for name, expected in checksums.items():
        if name == "BUILD-METADATA.json":
            value, actual, identity = _inspect_regular(
                bundle / name, _subject_limit(name), "bundle subject", capture=True
            )
            assert value is not None
            metadata_bytes = value
        else:
            _value, actual, identity = _inspect_regular(
                bundle / name, _subject_limit(name), "bundle subject", capture=False
            )
        if actual != expected:
            raise ComparisonError("bundle subject digest does not match")
        file_identities[name] = identity

    assert metadata_bytes is not None
    metadata_value = _parse_metadata(metadata_bytes)
    declared = {subject["name"]: subject["sha256"] for subject in metadata_value["subjects"]}
    if declared != {name: digest for name, digest in checksums.items() if name != "BUILD-METADATA.json"}:
        raise ComparisonError("build metadata and checksum subjects disagree")
    return {
        "identity": {
            "version": metadata_value["version"],
            "commit": metadata_value["commit"],
            "target": metadata_value["target"],
            "source_date_epoch": metadata_value["source_date_epoch"],
        },
        "tools": metadata_value["tools"],
        "checksums": checksums,
        "checksum_manifest_sha256": _sha256(checksum_bytes),
        "_filesystem_identity": {
            "directory": directory_identity,
            "files": file_identities,
        },
    }


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _parent_path_identity(path: pathlib.Path) -> tuple[int, int]:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ComparisonError("cannot inspect report parent") from error
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise ComparisonError("report parent must be a directory, not a link")
    return (metadata.st_dev, metadata.st_ino)


def _authorize_report_destination(
    path: pathlib.Path, expected_identity: tuple[int, int] | None = None
) -> tuple[int, tuple[int, int]]:
    parent = path.parent
    if path.name in {"", ".", ".."}:
        raise ComparisonError("comparison report name is invalid")
    path_identity = _parent_path_identity(parent)
    if expected_identity is not None and path_identity != expected_identity:
        raise ComparisonError("report parent changed after containment authorization")
    authorized_identity = expected_identity or path_identity
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_flags |= getattr(os, "O_CLOEXEC", 0)
    directory_flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        parent_descriptor = os.open(parent, directory_flags)
    except OSError as error:
        raise ComparisonError("cannot open report parent") from error
    try:
        opened_parent = os.fstat(parent_descriptor)
        parent_identity = (opened_parent.st_dev, opened_parent.st_ino)
        if parent_identity != authorized_identity or not stat.S_ISDIR(opened_parent.st_mode):
            raise ComparisonError("report parent changed during authorization")
        try:
            os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except ValueError as error:
            raise ComparisonError("comparison report path is invalid") from error
        else:
            raise ComparisonError("comparison report already exists")
        return parent_descriptor, parent_identity
    except BaseException:
        os.close(parent_descriptor)
        raise


def _require_authorized_parent(
    path: pathlib.Path, parent_descriptor: int, expected_identity: tuple[int, int]
) -> None:
    try:
        opened = os.fstat(parent_descriptor)
    except OSError as error:
        raise ComparisonError("cannot inspect authorized report parent") from error
    if (
        not stat.S_ISDIR(opened.st_mode)
        or (opened.st_dev, opened.st_ino) != expected_identity
        or _parent_path_identity(path.parent) != expected_identity
    ):
        raise ComparisonError("report parent changed after authorization")


def _publish_to_authorized_parent(
    path: pathlib.Path,
    value: bytes,
    parent_descriptor: int,
    parent_identity: tuple[int, int],
) -> None:
    _require_authorized_parent(path, parent_descriptor, parent_identity)
    temporary_name: str | None = None
    published = False
    try:
        try:
            os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except ValueError as error:
            raise ComparisonError("comparison report path is invalid") from error
        else:
            raise ComparisonError("comparison report already exists")
        for _attempt in range(32):
            candidate = f".{path.name}.tmp-{secrets.token_hex(12)}"
            try:
                descriptor = os.open(
                    candidate,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=parent_descriptor,
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue
        else:
            raise ComparisonError("cannot allocate comparison report temporary file")
        try:
            os.fchmod(descriptor, 0o600)
            offset = 0
            while offset < len(value):
                written = os.write(descriptor, value[offset:])
                if written == 0:
                    raise ComparisonError("comparison report write made no progress")
                offset += written
            os.fsync(descriptor)
            os.fchmod(descriptor, 0o400)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.link(
            temporary_name,
            path.name,
            src_dir_fd=parent_descriptor,
            dst_dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        published = True
        os.unlink(temporary_name, dir_fd=parent_descriptor)
        temporary_name = None
        try:
            os.fsync(parent_descriptor)
            current_parent = path.parent.lstat()
        except OSError as error:
            raise ComparisonError("comparison report publication is uncertain") from error
        if (current_parent.st_dev, current_parent.st_ino) != parent_identity:
            raise ComparisonError("comparison report publication is uncertain")
    except FileExistsError as error:
        raise ComparisonError("comparison report already exists") from error
    except OSError as error:
        if published:
            raise ComparisonError("comparison report publication is uncertain") from error
        raise ComparisonError("comparison report publication failed") from error
    finally:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_descriptor)
            except FileNotFoundError:
                pass
            except OSError as error:
                if published:
                    raise ComparisonError(
                        "comparison report publication is uncertain and temporary cleanup failed"
                    ) from error
                raise ComparisonError("comparison report temporary cleanup failed") from error


def _publish_create_only(path: pathlib.Path, value: bytes) -> None:
    parent_descriptor, parent_identity = _authorize_report_destination(path)
    try:
        _publish_to_authorized_parent(path, value, parent_descriptor, parent_identity)
    finally:
        try:
            os.close(parent_descriptor)
        except OSError as error:
            raise ComparisonError("cannot close authorized report parent") from error


def _directory_device_inode(path: pathlib.Path, label: str) -> tuple[int, int]:
    try:
        metadata = path.stat()
    except OSError as error:
        raise ComparisonError(f"cannot inspect {label}") from error
    if not stat.S_ISDIR(metadata.st_mode):
        raise ComparisonError(f"{label} must be a directory")
    return (metadata.st_dev, metadata.st_ino)


def _resolve_bundle_directory(path: pathlib.Path, label: str) -> pathlib.Path:
    try:
        supplied = path.lstat()
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise ComparisonError(f"cannot resolve {label}") from error
    if stat.S_ISLNK(supplied.st_mode):
        raise ComparisonError(f"{label} must not be a symbolic link")
    _directory_device_inode(resolved, label)
    return resolved


def _compare_bundles_with(
    first: pathlib.Path,
    second: pathlib.Path,
    output: pathlib.Path,
    verifier: Callable[[pathlib.Path], None],
) -> bool:
    """Verify and compare two bundles, publishing a create-only report."""
    try:
        output_parent = output.parent.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise ComparisonError("comparison path cannot be resolved") from error
    first_resolved = _resolve_bundle_directory(first, "first bundle")
    second_resolved = _resolve_bundle_directory(second, "second bundle")
    if first_resolved == second_resolved or _directory_device_inode(
        first_resolved, "first bundle"
    ) == _directory_device_inode(second_resolved, "second bundle"):
        raise ComparisonError("clean-build inputs must be distinct directories")
    for bundle in (first_resolved, second_resolved):
        if output_parent == bundle or bundle in output_parent.parents:
            raise ComparisonError("comparison report must be outside both bundles")

    output_parent_identity = _directory_device_inode(output_parent, "report parent")
    parent_descriptor, parent_identity = _authorize_report_destination(
        output, output_parent_identity
    )
    try:
        verification_tools_before = _verification_tools_snapshot()
        first_before = _snapshot_bundle(first_resolved)
        verifier(first_resolved)
        first_snapshot = _snapshot_bundle(first_resolved)
        if first_before != first_snapshot:
            raise ComparisonError("first bundle changed during external verification")
        second_before = _snapshot_bundle(second_resolved)
        verifier(second_resolved)
        second_snapshot = _snapshot_bundle(second_resolved)
        if second_before != second_snapshot:
            raise ComparisonError("second bundle changed during external verification")

        first_final = _snapshot_bundle(first_resolved)
        second_final = _snapshot_bundle(second_resolved)
        if first_snapshot != first_final:
            raise ComparisonError("first bundle changed after external verification")
        if second_snapshot != second_final:
            raise ComparisonError("second bundle changed after external verification")
        verification_tools_final = _verification_tools_snapshot()
        if verification_tools_before != verification_tools_final:
            raise ComparisonError("verification tools changed during comparison")

        if first_final["identity"] != second_final["identity"]:
            raise ComparisonError("bundles do not identify the same release candidate")
        if set(first_final["checksums"]) != set(second_final["checksums"]):
            raise ComparisonError("bundle subject membership differs")

        subjects = []
        matched = True
        for name in sorted(first_final["checksums"]):
            first_digest = first_final["checksums"][name]
            second_digest = second_final["checksums"][name]
            equal = first_digest == second_digest
            matched = matched and equal
            subjects.append(
                {
                    "first_sha256": first_digest,
                    "match": equal,
                    "name": name,
                    "second_sha256": second_digest,
                }
            )
        report = {
            "first": {
                "checksum_manifest_sha256": first_final["checksum_manifest_sha256"],
                "tools": first_final["tools"],
            },
            "identity": first_final["identity"],
            "kind": REPORT_KIND,
            "result": "matched" if matched else "different",
            "schema_version": SCHEMA_VERSION,
            "second": {
                "checksum_manifest_sha256": second_final["checksum_manifest_sha256"],
                "tools": second_final["tools"],
            },
            "subjects": subjects,
            "verification_tools": verification_tools_final["reported"],
        }
        _publish_to_authorized_parent(
            output,
            _canonical_bytes(report),
            parent_descriptor,
            parent_identity,
        )
        return matched
    finally:
        try:
            os.close(parent_descriptor)
        except OSError as error:
            raise ComparisonError("cannot close authorized report parent") from error


def compare_bundles(first: pathlib.Path, second: pathlib.Path, output: pathlib.Path) -> bool:
    """Compare two bundles using the repository's exact bounded verifier."""
    return _compare_bundles_with(first, second, output, _run_verifier)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first_bundle", type=pathlib.Path)
    parser.add_argument("second_bundle", type=pathlib.Path)
    parser.add_argument("report", type=pathlib.Path)
    arguments = parser.parse_args()
    try:
        matched = compare_bundles(
            arguments.first_bundle, arguments.second_bundle, arguments.report
        )
    except (ValueError, RecursionError, OSError, subprocess.SubprocessError) as error:
        print(f"release bundle comparison failed: {error}", file=sys.stderr)
        return 2
    if not matched:
        print("release bundle comparison found differing subjects", file=sys.stderr)
        return 1
    print(f"release bundles match; evidence written to {arguments.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

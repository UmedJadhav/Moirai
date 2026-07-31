#!/usr/bin/env python3
"""Create and validate bounded, integrity-verifiable evidence bundles."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
from typing import Any, NamedTuple

SCHEMA_VERSION = 2
AUTHORITATIVE_CATALOG = pathlib.Path(__file__).with_name("readiness-catalog.json")
EXPECTED_WORK_ITEM_IDS = (
    *(f"R0.{item}" for item in range(1, 4)),
    *(f"R1.{item}" for item in range(1, 4)),
    *(f"R2.{item}" for item in range(1, 6)),
    *(f"R3.{item}" for item in range(1, 5)),
    *(f"R4.{item}" for item in range(1, 4)),
    *(f"R5.{item}" for item in range(1, 4)),
    *(f"R6.{item}" for item in range(1, 4)),
    *(f"R7.{item}" for item in range(1, 4)),
    *(f"R8.{item}" for item in range(1, 4)),
)
MAX_JSON_BYTES = 1024 * 1024
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024
MAX_RETAINED_OUTPUT_BYTES = 1024 * 1024 * 1024
MAX_EVIDENCE_FILES = 512
MAX_RECORDS = 256
MAX_STRING_BYTES = 16 * 1024
MAX_PATH_BYTES = 1024
MAX_JSON_DEPTH = 64

COMMIT_RE = re.compile(r"[0-9a-f]{40,64}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
ID_RE = re.compile(r"[A-Z][A-Z0-9]*(?:[.-][A-Z0-9]+)+")
UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
RESULTS = {"passed", "failed", "inconclusive"}
STATUSES = {"active", "implemented", "not_started", "decision_required"}


class EvidenceError(Exception):
    """A fail-closed evidence validation error."""


class FileIdentity(NamedTuple):
    """Filesystem identity and mutation-sensitive metadata for an open file."""

    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int


class EvidenceSnapshot(NamedTuple):
    """Exact filesystem objects used to validate an evidence directory."""

    root: FileIdentity
    files: tuple[tuple[str, FileIdentity, str], ...]


def descriptor_identity(descriptor: int) -> FileIdentity:
    metadata = os.fstat(descriptor)
    return FileIdentity(
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def exact_object(value: Any, fields: set[str], context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{context} must be an object")
    actual = set(value)
    if actual != fields:
        raise EvidenceError(
            f"{context} fields differ: missing={sorted(fields - actual)}, "
            f"unknown={sorted(actual - fields)}"
        )
    return value


def nonempty_string(
    value: Any,
    context: str,
    maximum: int = MAX_STRING_BYTES,
) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise EvidenceError(f"{context} must be a non-empty string")
    if len(value.encode("utf-8")) > maximum:
        raise EvidenceError(f"{context} exceeds {maximum} UTF-8 bytes")
    return value


def strict_json_loads(data: str | bytes, context: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise EvidenceError(f"{context} contains duplicate field: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=reject_duplicates)
    except RecursionError as error:
        raise EvidenceError(f"{context} exceeds JSON nesting limit") from error
    stack = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise EvidenceError(f"{context} exceeds JSON nesting limit")
        if isinstance(current, dict):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)
    return value


def canonical_bytes(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")


def read_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def absolute_path(path: pathlib.Path, context: str) -> pathlib.Path:
    candidate = path if path.is_absolute() else pathlib.Path.cwd() / path
    if ".." in candidate.parts or "." in candidate.parts:
        raise EvidenceError(f"{context} path must be lexically canonical")
    return candidate


def open_directory(path: pathlib.Path, context: str) -> int:
    absolute = absolute_path(path, context)
    flags = read_flags() | getattr(os, "O_DIRECTORY", 0)
    try:
        current = os.open(absolute.anchor or "/", flags)
    except OSError as error:
        raise EvidenceError(f"cannot open {context} root") from error
    try:
        for component in absolute.parts[1:]:
            following = os.open(component, flags, dir_fd=current)
            os.close(current)
            current = following
        if not stat.S_ISDIR(os.fstat(current).st_mode):
            raise EvidenceError(f"{context} must be a directory")
        return current
    except BaseException as error:
        try:
            os.close(current)
        except OSError:
            pass
        if isinstance(error, EvidenceError):
            raise
        raise EvidenceError(
            f"cannot traverse {context} without symbolic links"
        ) from error


def open_regular(path: pathlib.Path, context: str) -> int:
    absolute = absolute_path(path, context)
    if absolute.name in {"", ".", ".."}:
        raise EvidenceError(f"{context} path is invalid")
    parent = open_directory(absolute.parent, f"{context} parent")
    try:
        descriptor = os.open(absolute.name, read_flags(), dir_fd=parent)
    except OSError as error:
        raise EvidenceError(
            f"cannot open {context} without following a symbolic link"
        ) from error
    finally:
        os.close(parent)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise EvidenceError(f"{context} must be a regular file")
    return descriptor


def read_descriptor(descriptor: int, maximum: int, context: str) -> bytes:
    before = descriptor_identity(descriptor)
    if before.size > maximum:
        raise EvidenceError(f"{context} exceeds {maximum} bytes")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > maximum:
            raise EvidenceError(f"{context} exceeds {maximum} bytes")
    data = b"".join(chunks)
    if descriptor_identity(descriptor) != before:
        raise EvidenceError(f"{context} changed while being read")
    return data


def read_file(path: pathlib.Path, maximum: int, context: str) -> bytes:
    descriptor = open_regular(path, context)
    try:
        return read_descriptor(descriptor, maximum, context)
    finally:
        os.close(descriptor)


def read_file_snapshot(
    path: pathlib.Path,
    maximum: int,
    context: str,
) -> tuple[bytes, FileIdentity, str]:
    descriptor = open_regular(path, context)
    try:
        data = read_descriptor(descriptor, maximum, context)
        return (
            data,
            descriptor_identity(descriptor),
            hashlib.sha256(data).hexdigest(),
        )
    finally:
        os.close(descriptor)


def read_json(path: pathlib.Path, context: str) -> tuple[Any, bytes]:
    data = read_file(path, MAX_JSON_BYTES, context)
    try:
        return strict_json_loads(data, context), data
    except (UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"cannot decode {context}: {error}") from error


def hash_descriptor(descriptor: int, maximum: int, context: str) -> str:
    before = descriptor_identity(descriptor)
    if before.size > maximum:
        raise EvidenceError(f"{context} exceeds {maximum} bytes")
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > maximum:
            raise EvidenceError(f"{context} exceeds {maximum} bytes")
        digest.update(chunk)
    result = digest.hexdigest()
    if descriptor_identity(descriptor) != before:
        raise EvidenceError(f"{context} changed while being hashed")
    return result


def file_snapshot(
    path: pathlib.Path,
    maximum: int,
    context: str,
) -> tuple[FileIdentity, str]:
    descriptor = open_regular(path, context)
    try:
        digest = hash_descriptor(descriptor, maximum, context)
        return descriptor_identity(descriptor), digest
    finally:
        os.close(descriptor)


def directory_identity(path: pathlib.Path, context: str) -> FileIdentity:
    descriptor = open_directory(path, context)
    try:
        return descriptor_identity(descriptor)
    finally:
        os.close(descriptor)


def sha256_file(path: pathlib.Path, maximum: int, context: str) -> str:
    descriptor = open_regular(path, context)
    try:
        return hash_descriptor(descriptor, maximum, context)
    finally:
        os.close(descriptor)


def canonical_relative(value: Any, context: str) -> pathlib.PurePosixPath:
    text = nonempty_string(value, context, MAX_PATH_BYTES)
    candidate = pathlib.PurePosixPath(text)
    if (
        not candidate.parts
        or candidate.is_absolute()
        or text != candidate.as_posix()
        or ".." in candidate.parts
        or "." in candidate.parts
        or "\\" in text
    ):
        raise EvidenceError(
            f"{context} must be a lexically canonical relative POSIX path"
        )
    return candidate


def open_beneath(
    root_descriptor: int,
    relative: pathlib.PurePosixPath,
    context: str,
) -> int:
    current = os.dup(root_descriptor)
    try:
        for component in relative.parts[:-1]:
            following = os.open(
                component,
                read_flags() | getattr(os, "O_DIRECTORY", 0),
                dir_fd=current,
            )
            os.close(current)
            current = following
        descriptor = os.open(
            relative.parts[-1],
            read_flags(),
            dir_fd=current,
        )
    except OSError as error:
        raise EvidenceError(
            f"cannot open {context} beneath evidence root: {error}"
        ) from error
    finally:
        os.close(current)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise EvidenceError(f"{context} must be a regular file")
    return descriptor


def bounded_directory_names(
    descriptor: int,
    maximum: int,
    context: str,
) -> list[str]:
    names: list[str] = []
    try:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > maximum:
                    raise EvidenceError(f"{context} exceeds {maximum} entries")
    except OSError as error:
        raise EvidenceError(f"cannot enumerate {context}: {error}") from error
    return names


def git_state(repository: pathlib.Path) -> str:
    descriptor = open_directory(repository, "repository")
    pinned_identity = descriptor_identity(descriptor)
    git_environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("GIT_")
    }
    git_environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
        }
    )

    def verify_path() -> None:
        if directory_identity(repository, "repository") != pinned_identity:
            raise EvidenceError("repository path changed while inspecting state")

    def enter_pinned_repository() -> None:
        # This callback must remain limited to the async-signal-safe fchdir call.
        # git_state is a synchronous CLI boundary and must not be moved into a
        # threaded embedding while subprocess pre-execution callbacks are used.
        os.fchdir(descriptor)

    def run_git(*arguments: str) -> str:
        return subprocess.run(
            ["git", *arguments],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
            env=git_environment,
            pass_fds=(descriptor,),
            preexec_fn=enter_pinned_repository,
        ).stdout

    def verify_work_tree() -> None:
        reported = run_git("rev-parse", "--show-toplevel").strip()
        verify_path()
        if not reported:
            raise EvidenceError("repository has no reported work tree")
        if directory_identity(pathlib.Path(reported), "reported repository root") != pinned_identity:
            raise EvidenceError("Git work tree differs from the inspected repository")

    def read_object_format() -> str:
        object_format = run_git("rev-parse", "--show-object-format").strip()
        if object_format not in {"sha1", "sha256"}:
            raise EvidenceError("Git repository object format is unsupported")
        return object_format

    def verify_index_flags() -> None:
        entries = run_git("ls-files", "-v", "-z").split("\0")
        for entry in entries:
            if not entry:
                continue
            if len(entry) < 3 or entry[1] != " ":
                raise EvidenceError("Git index entry has an invalid machine-readable form")
            tag = entry[0]
            if tag.islower() or tag == "S":
                raise EvidenceError(
                    "Git index contains assume-unchanged or skip-worktree entries"
                )

    def verify_raw_tracked_tree(object_format: str) -> None:
        entries = run_git("ls-files", "--stage", "-z").split("\0")
        for entry in entries:
            if not entry:
                continue
            try:
                metadata, path = entry.split("\t", 1)
                mode, expected, stage = metadata.split(" ")
            except ValueError as error:
                raise EvidenceError(
                    "Git index entry has an invalid staged form"
                ) from error
            if stage != "0" or mode not in {"100644", "100755", "120000"}:
                raise EvidenceError(
                    "Git index contains an unsupported tracked entry"
                )
            relative = canonical_relative(path, "tracked repository path")
            if mode == "120000":
                current = os.dup(descriptor)
                try:
                    for component in relative.parts[:-1]:
                        following = os.open(
                            component,
                            read_flags() | getattr(os, "O_DIRECTORY", 0),
                            dir_fd=current,
                        )
                        os.close(current)
                        current = following
                    before = os.stat(
                        relative.parts[-1],
                        dir_fd=current,
                        follow_symlinks=False,
                    )
                    if not stat.S_ISLNK(before.st_mode):
                        raise EvidenceError(
                            "tracked symbolic link changed filesystem type"
                        )
                    target = os.fsencode(
                        os.readlink(relative.parts[-1], dir_fd=current)
                    )
                    after = os.stat(
                        relative.parts[-1],
                        dir_fd=current,
                        follow_symlinks=False,
                    )
                    if (
                        before.st_dev,
                        before.st_ino,
                        before.st_size,
                        before.st_mtime_ns,
                        before.st_ctime_ns,
                    ) != (
                        after.st_dev,
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                        after.st_ctime_ns,
                    ):
                        raise EvidenceError(
                            "tracked symbolic link changed while being read"
                        )
                    header = f"blob {len(target)}\0".encode("ascii")
                    link_digest = hashlib.new(object_format)
                    link_digest.update(header)
                    link_digest.update(target)
                    actual = link_digest.hexdigest()
                except OSError as error:
                    raise EvidenceError(
                        f"cannot inspect tracked symbolic link: {error}"
                    ) from error
                finally:
                    os.close(current)
            else:
                tracked = open_beneath(descriptor, relative, "tracked repository file")
                try:
                    metadata = os.fstat(tracked)
                    executable = bool(metadata.st_mode & 0o111)
                    if executable != (mode == "100755"):
                        raise EvidenceError("tracked file mode differs from the index")
                    before = descriptor_identity(tracked)
                    if before.size > MAX_ARTIFACT_BYTES:
                        raise EvidenceError(
                            "tracked repository file exceeds the supported size"
                        )
                    digest = hashlib.new(object_format)
                    digest.update(f"blob {before.size}\0".encode("ascii"))
                    while True:
                        chunk = os.read(tracked, 1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                    if descriptor_identity(tracked) != before:
                        raise EvidenceError(
                            "tracked repository file changed while being read"
                        )
                    actual = digest.hexdigest()
                finally:
                    os.close(tracked)
            if actual != expected:
                raise EvidenceError("repository has uncommitted tracked content")

    try:
        verify_path()
        verify_work_tree()
        verify_path()
        object_format = read_object_format()
        verify_path()
        verify_index_flags()
        verify_path()
        verify_raw_tracked_tree(object_format)
        verify_path()
        commit = run_git("rev-parse", "HEAD").strip()
        verify_path()
        dirty = run_git(
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.fileMode=true",
            "-c",
            "core.symlinks=true",
            "-c",
            "core.ignoreCase=false",
            "-c",
            "core.precomposeUnicode=false",
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        )
        verify_path()
        verify_index_flags()
        verify_path()
        verify_raw_tracked_tree(object_format)
        verify_path()
        confirmed_commit = run_git("rev-parse", "HEAD").strip()
        verify_path()
        if read_object_format() != object_format:
            raise EvidenceError("Git object format changed while inspecting state")
        verify_path()
        verify_work_tree()
        verify_path()
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"cannot inspect repository: {error}") from error
    finally:
        os.close(descriptor)
    if not COMMIT_RE.fullmatch(commit):
        raise EvidenceError("repository HEAD is not a full hexadecimal commit")
    if confirmed_commit != commit:
        raise EvidenceError("repository HEAD changed while inspecting state")
    if dirty:
        raise EvidenceError("repository has uncommitted or untracked content")
    return commit


def validate_utc(value: Any, context: str) -> dt.datetime:
    text = nonempty_string(value, context, 64)
    if not UTC_RE.fullmatch(text):
        raise EvidenceError(
            f"{context} must be an RFC 3339 UTC timestamp ending in Z"
        )
    try:
        parsed = dt.datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as error:
        raise EvidenceError(f"{context} is not RFC 3339 UTC") from error
    if parsed.tzinfo != dt.timezone.utc:
        raise EvidenceError(f"{context} must be UTC")
    return parsed


def validate_catalog(
    value: Any,
) -> tuple[list[str], dict[str, tuple[str, str]], str]:
    catalog = exact_object(
        value,
        {
            "schema_version",
            "promotion_item_id",
            "required_categories",
            "work_items",
        },
        "readiness catalog",
    )
    if (
        type(catalog["schema_version"]) is not int
        or catalog["schema_version"] != SCHEMA_VERSION
    ):
        raise EvidenceError("unsupported readiness schema_version")
    categories = catalog["required_categories"]
    if not isinstance(categories, list) or not categories or len(categories) > 64:
        raise EvidenceError("required_categories must be a non-empty bounded array")
    checked_categories = [
        nonempty_string(item, "category", 128) for item in categories
    ]
    if len(set(checked_categories)) != len(checked_categories):
        raise EvidenceError("required_categories contains duplicates")
    work_items = catalog["work_items"]
    if (
        not isinstance(work_items, list)
        or not work_items
        or len(work_items) > MAX_RECORDS
    ):
        raise EvidenceError("work_items must be a non-empty bounded array")
    mapping: dict[str, tuple[str, str]] = {}
    for index, raw in enumerate(work_items):
        item = exact_object(
            raw,
            {"id", "category", "status"},
            f"work_items[{index}]",
        )
        identifier = nonempty_string(item["id"], "work item id", 128)
        if not ID_RE.fullmatch(identifier):
            raise EvidenceError(f"invalid work item id: {identifier}")
        category = nonempty_string(item["category"], "work item category", 128)
        status = nonempty_string(item["status"], "work item status", 128)
        if category not in checked_categories:
            raise EvidenceError(f"work item {identifier} has an unknown category")
        if status not in STATUSES:
            raise EvidenceError(f"work item {identifier} has an unknown status")
        if identifier in mapping:
            raise EvidenceError(f"duplicate work item id: {identifier}")
        mapping[identifier] = (category, status)
    covered = {category for category, _ in mapping.values()}
    missing = sorted(set(checked_categories) - covered)
    if missing:
        raise EvidenceError(f"required categories have no work items: {missing}")
    promotion_item_id = nonempty_string(
        catalog["promotion_item_id"],
        "promotion_item_id",
        128,
    )
    if promotion_item_id not in mapping:
        raise EvidenceError("promotion_item_id is not a work item")
    if mapping[promotion_item_id][1] != "not_started":
        raise EvidenceError("promotion work item must remain not_started")
    return checked_categories, mapping, promotion_item_id


def canonical_catalog(
    path: pathlib.Path,
    *,
    allow_test_catalog: bool = False,
) -> tuple[
    Any,
    list[str],
    dict[str, tuple[str, str]],
    str,
    tuple[FileIdentity, str],
]:
    authoritative_identity: tuple[int, int] | None = None
    if not allow_test_catalog:
        try:
            authoritative = AUTHORITATIVE_CATALOG.lstat()
        except OSError as error:
            raise EvidenceError("cannot inspect authoritative readiness catalog") from error
        authoritative_identity = (authoritative.st_dev, authoritative.st_ino)
    data, catalog_identity, catalog_digest = read_file_snapshot(
        path,
        MAX_JSON_BYTES,
        "readiness catalog",
    )
    if not allow_test_catalog:
        if (
            not stat.S_ISREG(authoritative.st_mode)
            or (catalog_identity.device, catalog_identity.inode)
            != authoritative_identity
        ):
            raise EvidenceError(
                "readiness catalog must be the authoritative repository catalog"
            )
    try:
        value = strict_json_loads(data, "readiness catalog")
    except (UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"cannot decode readiness catalog: {error}") from error
    categories, work_items, promotion_item_id = validate_catalog(value)
    expected = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    if data != expected:
        raise EvidenceError("readiness catalog is not canonical JSON")
    if not allow_test_catalog:
        if tuple(work_items) != EXPECTED_WORK_ITEM_IDS:
            raise EvidenceError(
                "authoritative readiness catalog membership differs from R0.1-R8.3"
            )
        if promotion_item_id != "R8.3":
            raise EvidenceError("authoritative promotion item must be R8.3")
    return (
        value,
        categories,
        work_items,
        promotion_item_id,
        (catalog_identity, catalog_digest),
    )


RECORD_FIELDS = {
    "work_item_id",
    "commit",
    "artifact_sha256",
    "environment",
    "procedure",
    "started_at_utc",
    "finished_at_utc",
    "result",
    "retained_output",
}


def validate_record(
    raw: Any,
    context: str,
    root_descriptor: int,
    commit: str,
    artifact: str,
    environment: str,
    snapshots: list[tuple[str, FileIdentity, str]] | None = None,
) -> dict[str, Any]:
    record = exact_object(raw, RECORD_FIELDS, context)
    identifier = nonempty_string(
        record["work_item_id"],
        f"{context}.work_item_id",
        128,
    )
    if (
        record["commit"] != commit
        or record["artifact_sha256"] != artifact
        or record["environment"] != environment
    ):
        raise EvidenceError(f"{context} release identity is inconsistent")
    nonempty_string(record["procedure"], f"{context}.procedure")
    started = validate_utc(record["started_at_utc"], f"{context}.started_at_utc")
    finished = validate_utc(
        record["finished_at_utc"],
        f"{context}.finished_at_utc",
    )
    if started > finished:
        raise EvidenceError(f"{context} starts after it finishes")
    if finished > dt.datetime.now(dt.timezone.utc):
        raise EvidenceError(f"{context} finishes in the future")
    result = nonempty_string(record["result"], f"{context}.result", 32)
    if result not in RESULTS:
        raise EvidenceError(f"{context}.result is unknown")
    output = exact_object(
        record["retained_output"],
        {"path", "sha256"},
        f"{context}.retained_output",
    )
    if (
        not isinstance(output["sha256"], str)
        or not DIGEST_RE.fullmatch(output["sha256"])
    ):
        raise EvidenceError(f"{context}.retained_output.sha256 is invalid")
    output_path = canonical_relative(
        output["path"],
        f"{context}.retained_output.path",
    )
    descriptor = open_beneath(
        root_descriptor,
        output_path,
        f"{context}.retained_output.path",
    )
    try:
        actual = hash_descriptor(
            descriptor,
            MAX_RETAINED_OUTPUT_BYTES,
            f"{context} retained output",
        )
        output_identity = descriptor_identity(descriptor)
    finally:
        os.close(descriptor)
    if actual != output["sha256"]:
        raise EvidenceError(f"{context} retained output digest mismatch")
    if snapshots is not None:
        snapshots.append((output_path.as_posix(), output_identity, actual))
    return record


def load_records(
    root_path: pathlib.Path,
    commit: str,
    artifact: str,
    environment: str,
) -> list[dict[str, Any]]:
    records, _snapshot = load_records_snapshot(
        root_path,
        commit,
        artifact,
        environment,
    )
    return records


def load_records_snapshot(
    root_path: pathlib.Path,
    commit: str,
    artifact: str,
    environment: str,
) -> tuple[list[dict[str, Any]], EvidenceSnapshot]:
    root = open_directory(root_path, "evidence root")
    try:
        root_identity = descriptor_identity(root)
        names = bounded_directory_names(
            root,
            MAX_EVIDENCE_FILES,
            "evidence root",
        )
        record_names = sorted(
            name for name in names if name.endswith(".evidence.json")
        )
        if not record_names or len(record_names) > MAX_RECORDS:
            raise EvidenceError("evidence record count is outside the supported range")
        records: list[dict[str, Any]] = []
        snapshots: list[tuple[str, FileIdentity, str]] = []
        for name in record_names:
            record_path = canonical_relative(name, "evidence record path")
            descriptor = open_beneath(root, record_path, f"evidence record {name}")
            try:
                data = read_descriptor(
                    descriptor,
                    MAX_JSON_BYTES,
                    f"evidence record {name}",
                )
                record_identity = descriptor_identity(descriptor)
            finally:
                os.close(descriptor)
            snapshots.append((name, record_identity, hashlib.sha256(data).hexdigest()))
            raw = strict_json_loads(data, name)
            records.append(
                validate_record(
                    raw,
                    name,
                    root,
                    commit,
                    artifact,
                    environment,
                    snapshots,
                )
            )
        return records, EvidenceSnapshot(root_identity, tuple(sorted(snapshots)))
    finally:
        os.close(root)


def revalidate_evidence_snapshot(
    root_path: pathlib.Path,
    snapshot: EvidenceSnapshot,
) -> None:
    root = open_directory(root_path, "evidence root")
    try:
        if descriptor_identity(root) != snapshot.root:
            raise EvidenceError("evidence root changed during validation")
        for relative_name, expected_identity, expected_digest in snapshot.files:
            relative = canonical_relative(relative_name, "evidence snapshot path")
            descriptor = open_beneath(root, relative, "evidence snapshot path")
            try:
                actual_digest = hash_descriptor(
                    descriptor,
                    MAX_RETAINED_OUTPUT_BYTES,
                    "evidence snapshot file",
                )
                actual_identity = descriptor_identity(descriptor)
            finally:
                os.close(descriptor)
            if (
                actual_identity != expected_identity
                or actual_digest != expected_digest
            ):
                raise EvidenceError("evidence input identity changed during validation")
    finally:
        os.close(root)


def validate_mapping(
    categories: list[str],
    work_items: dict[str, tuple[str, str]],
    records: list[dict[str, Any]],
    promotion_item_id: str,
) -> None:
    seen: set[str] = set()
    covered: set[str] = set()
    for record in records:
        identifier = record["work_item_id"]
        if identifier in seen:
            raise EvidenceError(f"duplicate evidence work item id: {identifier}")
        if identifier not in work_items:
            raise EvidenceError(f"evidence references unknown work item: {identifier}")
        if identifier == promotion_item_id:
            raise EvidenceError(
                "promotion evidence belongs in the promotion envelope"
            )
        seen.add(identifier)
        covered.add(work_items[identifier][0])
    missing_items = sorted(set(work_items) - {promotion_item_id} - seen)
    if missing_items:
        raise EvidenceError(f"work items lack evidence: {missing_items}")
    covered.add(work_items[promotion_item_id][0])
    missing_categories = sorted(set(categories) - covered)
    if missing_categories:
        raise EvidenceError(f"required categories lack evidence: {missing_categories}")


MANIFEST_FIELDS = {
    "schema_version",
    "kind",
    "commit",
    "artifact_sha256",
    "environment",
    "promotion_item_id",
    "required_categories",
    "work_items",
    "evidence",
}
ENVELOPE_FIELDS = {"schema_version", "kind", "manifest_sha256", "manifest"}


def _bundle_parent_identity(path: pathlib.Path) -> tuple[int, int]:
    descriptor = open_directory(path, "bundle parent")
    try:
        metadata = os.fstat(descriptor)
        return (metadata.st_dev, metadata.st_ino)
    finally:
        os.close(descriptor)


def _verify_published_bundle(
    name: str,
    parent_descriptor: int,
    expected_identity: tuple[int, int],
    expected_size: int,
    expected_digest: str,
) -> None:
    try:
        descriptor = os.open(name, read_flags(), dir_fd=parent_descriptor)
    except OSError as error:
        raise EvidenceError("published bundle cannot be reopened") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or (metadata.st_dev, metadata.st_ino) != expected_identity
            or metadata.st_size != expected_size
        ):
            raise EvidenceError("published bundle identity changed")
        if hash_descriptor(descriptor, expected_size, "published bundle") != expected_digest:
            raise EvidenceError("published bundle content changed")
    finally:
        os.close(descriptor)


def publish_file(output: pathlib.Path, data: bytes) -> None:
    parent = output.parent
    if output.name in {"", ".", ".."}:
        raise EvidenceError("bundle output name is invalid")
    parent_identity = _bundle_parent_identity(parent)
    parent_descriptor = open_directory(parent, "bundle parent")
    temporary_name: str | None = None
    descriptor = -1
    published = False
    published_identity: tuple[int, int] | None = None
    expected_digest = hashlib.sha256(data).hexdigest()
    try:
        opened_parent = os.fstat(parent_descriptor)
        if (
            not stat.S_ISDIR(opened_parent.st_mode)
            or (opened_parent.st_dev, opened_parent.st_ino) != parent_identity
        ):
            raise EvidenceError("bundle parent changed during authorization")
        try:
            os.stat(output.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise EvidenceError("bundle output already exists")
        for _attempt in range(32):
            candidate = f".{output.name}.tmp-{secrets.token_hex(12)}"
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
            raise EvidenceError("cannot allocate bundle temporary file")
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset:])
            if written == 0:
                raise EvidenceError("bundle write made no progress")
            offset += written
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o400)
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        published_identity = (metadata.st_dev, metadata.st_ino)
        os.close(descriptor)
        descriptor = -1
        try:
            os.link(
                temporary_name,
                output.name,
                src_dir_fd=parent_descriptor,
                dst_dir_fd=parent_descriptor,
                follow_symlinks=False,
            )
        except FileExistsError as error:
            raise EvidenceError("bundle output already exists") from error
        published = True
        _verify_published_bundle(
            output.name,
            parent_descriptor,
            published_identity,
            len(data),
            expected_digest,
        )
        os.unlink(temporary_name, dir_fd=parent_descriptor)
        temporary_name = None
        os.fsync(parent_descriptor)
        if _bundle_parent_identity(parent) != parent_identity:
            raise EvidenceError("bundle parent changed after publication")
        _verify_published_bundle(
            output.name,
            parent_descriptor,
            published_identity,
            len(data),
            expected_digest,
        )
    except BaseException as error:
        if published and published_identity is not None:
            try:
                _verify_published_bundle(
                    output.name,
                    parent_descriptor,
                    published_identity,
                    len(data),
                    expected_digest,
                )
                os.unlink(output.name, dir_fd=parent_descriptor)
                os.fsync(parent_descriptor)
            except (OSError, EvidenceError) as cleanup_error:
                raise EvidenceError(
                    "bundle publication outcome is indeterminate"
                ) from cleanup_error
        raise
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_descriptor)
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                if published:
                    raise EvidenceError(
                        "bundle publication outcome is indeterminate and temporary cleanup failed"
                    ) from cleanup_error
                raise EvidenceError("bundle temporary cleanup failed") from cleanup_error
        try:
            os.close(parent_descriptor)
        except OSError as close_error:
            raise EvidenceError("cannot close authorized bundle parent") from close_error


def manifest_for(
    commit: str,
    artifact: str,
    environment: str,
    promotion_item_id: str,
    categories: list[str],
    work_items: dict[str, tuple[str, str]],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "moirai-release-evidence-manifest",
        "commit": commit,
        "artifact_sha256": artifact,
        "environment": environment,
        "promotion_item_id": promotion_item_id,
        "required_categories": categories,
        "work_items": [
            {
                "id": identifier,
                "category": work_items[identifier][0],
                "status": work_items[identifier][1],
            }
            for identifier in work_items
        ],
        "evidence": sorted(records, key=lambda record: record["work_item_id"]),
    }


def _generate(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> dict[str, Any]:
    repository = pathlib.Path(args.repository)
    artifact_path = pathlib.Path(args.artifact)
    catalog_path = pathlib.Path(args.readiness)
    evidence_root = pathlib.Path(args.evidence_root)
    environment = nonempty_string(args.environment, "environment", 512)
    repository_identity = directory_identity(repository, "repository")
    commit = git_state(repository)
    artifact_identity, artifact = file_snapshot(
        artifact_path,
        MAX_ARTIFACT_BYTES,
        "release artifact",
    )
    (
        _,
        categories,
        work_items,
        promotion_item_id,
        catalog_snapshot,
    ) = canonical_catalog(
        catalog_path,
        allow_test_catalog=allow_test_catalog,
    )
    catalog_identity, catalog_digest = catalog_snapshot
    records, evidence_snapshot = load_records_snapshot(
        evidence_root,
        commit,
        artifact,
        environment,
    )
    validate_mapping(categories, work_items, records, promotion_item_id)
    manifest = manifest_for(
        commit,
        artifact,
        environment,
        promotion_item_id,
        categories,
        work_items,
        records,
    )
    manifest_data = canonical_bytes(manifest)
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "kind": "moirai-release-evidence-bundle",
        "manifest_sha256": hashlib.sha256(manifest_data).hexdigest(),
        "manifest": manifest,
    }
    bundle_data = canonical_bytes(envelope)
    if len(bundle_data) > MAX_BUNDLE_BYTES:
        raise EvidenceError(f"bundle exceeds {MAX_BUNDLE_BYTES} bytes")
    if git_state(repository) != commit:
        raise EvidenceError("repository changed during evidence collection")
    if directory_identity(repository, "repository") != repository_identity:
        raise EvidenceError("repository path changed during evidence collection")
    if file_snapshot(artifact_path, MAX_ARTIFACT_BYTES, "release artifact") != (
        artifact_identity,
        artifact,
    ):
        raise EvidenceError("release artifact changed during evidence collection")
    if file_snapshot(catalog_path, MAX_JSON_BYTES, "readiness catalog") != (
        catalog_identity,
        catalog_digest,
    ):
        raise EvidenceError("readiness catalog changed during evidence collection")
    confirmed_records, confirmed_snapshot = load_records_snapshot(
        evidence_root,
        commit,
        artifact,
        environment,
    )
    if confirmed_records != records or confirmed_snapshot != evidence_snapshot:
        raise EvidenceError("evidence inputs changed during evidence collection")
    publish_file(pathlib.Path(args.output), bundle_data)
    try:
        if git_state(repository) != commit:
            raise EvidenceError("repository changed during bundle publication")
        if directory_identity(repository, "repository") != repository_identity:
            raise EvidenceError("repository path changed during bundle publication")
        if file_snapshot(artifact_path, MAX_ARTIFACT_BYTES, "release artifact") != (
            artifact_identity,
            artifact,
        ):
            raise EvidenceError("release artifact changed during bundle publication")
        if file_snapshot(catalog_path, MAX_JSON_BYTES, "readiness catalog") != (
            catalog_identity,
            catalog_digest,
        ):
            raise EvidenceError("readiness catalog changed during bundle publication")
        published_records, published_snapshot = load_records_snapshot(
            evidence_root,
            commit,
            artifact,
            environment,
        )
        if published_records != records or published_snapshot != evidence_snapshot:
            raise EvidenceError("evidence inputs changed during bundle publication")
    except (EvidenceError, OSError) as error:
        raise EvidenceError(
            "bundle publication outcome is indeterminate because an input changed"
        ) from error
    return manifest


def generate(args: argparse.Namespace) -> dict[str, Any]:
    return _generate(args, allow_test_catalog=False)


def _generate_for_test(args: argparse.Namespace) -> dict[str, Any]:
    """Generate with a synthetic catalog for isolated unit tests only."""
    return _generate(args, allow_test_catalog=True)


def _validate(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> dict[str, Any]:
    repository = pathlib.Path(args.repository)
    artifact_path = pathlib.Path(args.artifact)
    catalog_path = pathlib.Path(args.readiness)
    evidence_root = pathlib.Path(args.evidence_root)
    bundle_path = pathlib.Path(args.bundle)
    repository_identity = directory_identity(repository, "repository")
    (
        catalog_value,
        categories,
        work_items,
        promotion_item_id,
        catalog_snapshot,
    ) = canonical_catalog(
        catalog_path,
        allow_test_catalog=allow_test_catalog,
    )
    catalog_identity, catalog_digest = catalog_snapshot
    bundle_data, bundle_identity, bundle_digest = read_file_snapshot(
        bundle_path,
        MAX_BUNDLE_BYTES,
        "evidence bundle",
    )
    envelope = exact_object(
        strict_json_loads(bundle_data, "bundle"),
        ENVELOPE_FIELDS,
        "bundle",
    )
    if (
        type(envelope["schema_version"]) is not int
        or envelope["schema_version"] != SCHEMA_VERSION
        or envelope["kind"] != "moirai-release-evidence-bundle"
    ):
        raise EvidenceError("unsupported evidence bundle")
    if canonical_bytes(envelope) != bundle_data:
        raise EvidenceError("bundle is not in canonical encoding")
    manifest = exact_object(envelope["manifest"], MANIFEST_FIELDS, "manifest")
    manifest_data = canonical_bytes(manifest)
    expected = envelope["manifest_sha256"]
    if (
        not isinstance(expected, str)
        or not DIGEST_RE.fullmatch(expected)
        or hashlib.sha256(manifest_data).hexdigest() != expected
    ):
        raise EvidenceError("bundle integrity checksum mismatch")
    if (
        type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != SCHEMA_VERSION
        or manifest["kind"] != "moirai-release-evidence-manifest"
    ):
        raise EvidenceError("unsupported evidence manifest")
    manifest_catalog = {
        "schema_version": manifest["schema_version"],
        "promotion_item_id": manifest["promotion_item_id"],
        "required_categories": manifest["required_categories"],
        "work_items": manifest["work_items"],
    }
    if manifest_catalog != catalog_value:
        raise EvidenceError(
            "manifest readiness mapping differs from the canonical catalog"
        )
    commit = git_state(repository)
    if manifest["commit"] != commit:
        raise EvidenceError("manifest commit does not match repository HEAD")
    artifact_identity, artifact = file_snapshot(
        artifact_path,
        MAX_ARTIFACT_BYTES,
        "release artifact",
    )
    if manifest["artifact_sha256"] != artifact:
        raise EvidenceError("manifest artifact digest mismatch")
    environment = nonempty_string(
        manifest["environment"],
        "manifest.environment",
        512,
    )
    raw_records = manifest["evidence"]
    if (
        not isinstance(raw_records, list)
        or not raw_records
        or len(raw_records) > MAX_RECORDS
    ):
        raise EvidenceError("manifest.evidence count is outside the supported range")
    root = open_directory(evidence_root, "evidence root")
    record_snapshots: list[tuple[str, FileIdentity, str]] = []
    try:
        root_identity = descriptor_identity(root)
        records = [
            validate_record(
                raw,
                f"evidence[{index}]",
                root,
                commit,
                artifact,
                environment,
                record_snapshots,
            )
            for index, raw in enumerate(raw_records)
        ]
    finally:
        os.close(root)
    validate_mapping(categories, work_items, records, promotion_item_id)
    if git_state(repository) != commit:
        raise EvidenceError("repository changed during evidence validation")
    if directory_identity(repository, "repository") != repository_identity:
        raise EvidenceError("repository path changed during evidence validation")
    if file_snapshot(artifact_path, MAX_ARTIFACT_BYTES, "release artifact") != (
        artifact_identity,
        artifact,
    ):
        raise EvidenceError("release artifact changed during evidence validation")
    if file_snapshot(catalog_path, MAX_JSON_BYTES, "readiness catalog") != (
        catalog_identity,
        catalog_digest,
    ):
        raise EvidenceError("readiness catalog changed during evidence validation")
    if file_snapshot(bundle_path, MAX_BUNDLE_BYTES, "evidence bundle") != (
        bundle_identity,
        bundle_digest,
    ):
        raise EvidenceError("evidence bundle changed during evidence validation")
    initial_snapshot = EvidenceSnapshot(
        root_identity,
        tuple(sorted(record_snapshots)),
    )
    revalidate_evidence_snapshot(evidence_root, initial_snapshot)
    return manifest


def validate(args: argparse.Namespace) -> dict[str, Any]:
    return _validate(args, allow_test_catalog=False)


def _validate_for_test(args: argparse.Namespace) -> dict[str, Any]:
    """Validate with a synthetic catalog for isolated unit tests only."""
    return _validate(args, allow_test_catalog=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    create = commands.add_parser("generate")
    create.add_argument("--repository", required=True)
    create.add_argument("--artifact", required=True)
    create.add_argument("--environment", required=True)
    create.add_argument("--readiness", required=True)
    create.add_argument("--evidence-root", required=True)
    create.add_argument("--output", required=True)
    check = commands.add_parser("validate")
    check.add_argument("--repository", required=True)
    check.add_argument("--artifact", required=True)
    check.add_argument("--readiness", required=True)
    check.add_argument("--evidence-root", required=True)
    check.add_argument("--bundle", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        manifest = generate(args) if args.command == "generate" else validate(args)
    except (EvidenceError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print(
            json.dumps({"valid": False, "error": str(error)}, sort_keys=True),
            file=sys.stderr,
        )
        return 2
    print(
        json.dumps(
            {
                "valid": True,
                "commit": manifest["commit"],
                "records": len(manifest["evidence"]),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

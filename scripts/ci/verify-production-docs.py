#!/usr/bin/env python3
"""Validate the bounded production-documentation set and its local links."""

from __future__ import annotations

import os
import pathlib
import re
import sys
from dataclasses import dataclass


ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCUMENT_ROOT = pathlib.Path("docs/production")
INDEX = DOCUMENT_ROOT / "README.md"
MAX_DOCUMENTS = 64
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_LINKS = 2_048
MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(([^)\n]+)\)")
REQUIRED_DOCUMENTS = (
    "README.md",
    "audit-custody.md",
    "audit-reconciliation.md",
    "backup-restore.md",
    "benchmarking.md",
    "capacity.md",
    "compatibility.md",
    "completion-checklist.md",
    "configuration-compatibility.md",
    "deployment.md",
    "incident-response.md",
    "limits.md",
    "load-testing.md",
    "namespaces.md",
    "objectives.md",
    "observability.md",
    "protocol.md",
    "release-evidence.md",
    "rollback.md",
    "security.md",
    "server-operations.md",
    "storage-filesystem.md",
    "supply-chain.md",
    "supported-envelope.md",
    "threat-model.md",
    "transactions.md",
    "upgrades.md",
    "v1-decision.md",
)


class DocumentationError(RuntimeError):
    """A stable production-document validation failure."""


@dataclass(frozen=True)
class ValidationReport:
    documents: int
    local_links: int


def _regular_file(root: pathlib.Path, relative: pathlib.Path) -> pathlib.Path:
    if relative.is_absolute() or ".." in relative.parts:
        raise DocumentationError(f"unsafe documentation path: {relative}")
    path = root / relative
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise DocumentationError(f"missing documentation file: {relative}") from error
    if path.is_symlink() or not path.is_file():
        raise DocumentationError(f"documentation entry is not a regular file: {relative}")
    if metadata.st_size > MAX_DOCUMENT_BYTES:
        raise DocumentationError(f"documentation file exceeds byte limit: {relative}")
    return path


def _read_document(root: pathlib.Path, relative: pathlib.Path) -> str:
    path = _regular_file(root, relative)
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise DocumentationError(f"documentation file is not UTF-8: {relative}") from error


def _link_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    return target.split(maxsplit=1)[0]


def validate(root: pathlib.Path) -> ValidationReport:
    """Validate required membership, bounded files, and all local Markdown links."""
    document_directory = root / DOCUMENT_ROOT
    if document_directory.is_symlink() or not document_directory.is_dir():
        raise DocumentationError("production documentation directory is unavailable")

    entries = sorted(document_directory.iterdir(), key=lambda path: path.name)
    if len(entries) > MAX_DOCUMENTS:
        raise DocumentationError("production documentation entry limit exceeded")
    unexpected = [path.name for path in entries if not path.is_file() or path.is_symlink()]
    if unexpected:
        raise DocumentationError(f"non-regular production documentation entry: {unexpected[0]}")

    for name in REQUIRED_DOCUMENTS:
        _regular_file(root, DOCUMENT_ROOT / name)

    index = _read_document(root, INDEX)
    for name in REQUIRED_DOCUMENTS:
        if name == "README.md":
            continue
        expected = f"]({name})"
        if index.count(expected) == 0:
            raise DocumentationError(f"index must link required document: {name}")

    local_links = 0
    markdown_documents = [path for path in entries if path.suffix == ".md"]
    for document in markdown_documents:
        relative_document = document.relative_to(root)
        contents = _read_document(root, relative_document)
        for match in MARKDOWN_LINK.finditer(contents):
            target = _link_target(match.group(1))
            if not target or target.startswith(("https://", "http://", "mailto:")):
                continue
            local_links += 1
            if local_links > MAX_LINKS:
                raise DocumentationError("production documentation link limit exceeded")
            path_text = target.split("#", 1)[0]
            if not path_text:
                continue
            if "\\" in path_text or "%" in path_text:
                raise DocumentationError(f"non-canonical local link in {relative_document}")
            candidate = pathlib.Path(path_text)
            if candidate.is_absolute():
                raise DocumentationError(f"absolute local link in {relative_document}")
            normalized = pathlib.Path(os.path.normpath(document.parent / candidate))
            try:
                relative_target = normalized.relative_to(root)
            except ValueError as error:
                raise DocumentationError(
                    f"local link escapes repository in {relative_document}"
                ) from error
            _regular_file(root, relative_target)

    return ValidationReport(documents=len(markdown_documents), local_links=local_links)


def main() -> int:
    try:
        report = validate(ROOT)
    except DocumentationError as error:
        print(f"production documentation invalid: {error}", file=sys.stderr)
        return 1
    print(
        "production documentation valid: "
        f"{report.documents} documents, {report.local_links} local links"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

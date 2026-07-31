#!/usr/bin/env python3
"""Read-only, bounded resource sample for one explicitly selected Linux process."""

import argparse
import json
import os
import pathlib
import re
import stat
import sys
import time


class SampleError(Exception):
    """No complete sample can be reported."""


def check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise SampleError("sampling deadline exceeded")


def process_stat(path, pid):
    with path.open("rb") as source:
        raw = source.read(16385)
    prefix, separator, tail = raw.rpartition(b") ")
    fields = tail.split()
    if (len(raw) > 16384 or not separator or
            prefix.split(b" ", 1)[0] != str(pid).encode() or len(fields) < 22 or
            fields[0] in (b"Z", b"X", b"x")):
        raise SampleError("invalid process state")
    values = []
    for index in (11, 12, 17, 19, 21):
        if re.fullmatch(rb"[0-9]{1,20}", fields[index]) is None:
            raise SampleError("invalid process accounting")
        values.append(int(fields[index]))
    return values  # user ticks, system ticks, threads, start ticks, RSS pages


def storage_size(directory, deadline, entry_limit=100000):
    """Count logical bytes, not allocated disk blocks; never follow links."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    count = 0

    def walk(fd, device, depth):
        nonlocal count
        check_deadline(deadline)
        if depth > 32:
            raise SampleError("storage depth exceeded")
        total = 0
        with os.scandir(fd) as entries:
            for entry in entries:
                check_deadline(deadline)
                count += 1
                if count > entry_limit:
                    raise SampleError("storage entry limit exceeded")
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device:
                    raise SampleError("storage crosses filesystem boundary")
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
                elif stat.S_ISDIR(info.st_mode):
                    child = os.open(entry.name, flags, dir_fd=fd)
                    try:
                        observed = os.fstat(child)
                        if (observed.st_dev, observed.st_ino) != (info.st_dev, info.st_ino):
                            raise SampleError("storage directory changed")
                        total += walk(child, device, depth + 1)
                    finally:
                        os.close(child)
                else:
                    raise SampleError("unsupported storage entry")
        return total

    root = os.open(directory, flags)
    try:
        before = os.fstat(root)
        result = walk(root, before.st_dev, 0)
        after = directory.lstat()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise SampleError("storage root changed")
        return result
    finally:
        os.close(root)


def sample(pid, start_ticks, executable, directory, *, proc=pathlib.Path("/proc"),
           timeout=3):
    if type(pid) is not int or not 1 <= pid <= 2**31 - 1:
        raise SampleError("invalid process selector")
    if type(start_ticks) is not int or not 0 <= start_ticks < 2**64:
        raise SampleError("invalid process generation")
    if type(timeout) is not int or not 1 <= timeout <= 30:
        raise SampleError("invalid sampling timeout")
    for path in (executable, directory):
        if not path.is_absolute() or ".." in path.parts:
            raise SampleError("absolute input paths required")
        if any(part.is_symlink() for part in (path, *path.parents)):
            raise SampleError("input path contains links")
    expected = executable.stat()
    if not stat.S_ISREG(expected.st_mode) or expected.st_mode & 0o022:
        raise SampleError("unsafe executable")
    deadline = time.monotonic() + timeout
    process = proc / str(pid)

    def observe():
        check_deadline(deadline)
        values = process_stat(process / "stat", pid)
        identity = (process / "exe").stat()
        if (values[3] != start_ticks or
                (identity.st_dev, identity.st_ino) != (expected.st_dev, expected.st_ino)):
            raise SampleError("process identity mismatch")
        return values

    values = observe()
    descriptors = 0
    with os.scandir(process / "fd") as entries:
        for entry in entries:
            check_deadline(deadline)
            descriptors += 1
            if descriptors > 100000 or not entry.name.isdecimal():
                raise SampleError("descriptor enumeration exceeded bounds")
    size = storage_size(directory, deadline)
    observe()
    current = executable.stat()
    if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns,
            current.st_ctime_ns) != (expected.st_dev, expected.st_ino, expected.st_size,
                                    expected.st_mtime_ns, expected.st_ctime_ns):
        raise SampleError("executable changed")
    check_deadline(deadline)
    return {"schema_version": 1, "kind": "moirai-resource-sample",
            "rss_bytes": values[4] * os.sysconf("SC_PAGE_SIZE"),
            "cpu_millis": (values[0] + values[1]) * 1000 // os.sysconf("SC_CLK_TCK"),
            "open_file_descriptors": descriptors, "worker_threads": values[2],
            "storage_bytes": size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--start-ticks", type=int, required=True)
    parser.add_argument("--executable", type=pathlib.Path, required=True)
    parser.add_argument("--data-directory", type=pathlib.Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=3)
    args = parser.parse_args()
    try:
        if sys.platform != "linux":
            raise SampleError("Linux required")
        result = sample(args.pid, args.start_ticks, args.executable,
                        args.data_directory, timeout=args.timeout_seconds)
    except (SampleError, OSError, ValueError):
        print("moirai: resource sample unavailable", file=sys.stderr)
        return 2
    try:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Observe cleanup of one explicitly selected, non-restarted Linux service."""

import ctypes
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time

import linux_resource_sample as resources
import normal_runner as common


def child_count(process, deadline):
    """Count direct children of every thread; fail on incomplete enumeration."""
    children = set()
    threads = 0
    with os.scandir(process / "task") as entries:
        for entry in entries:
            resources.check_deadline(deadline)
            threads += 1
            if threads > 100000 or not entry.name.isdecimal():
                raise ValueError("invalid task enumeration")
            with (pathlib.Path(entry.path) / "children").open("rb") as source:
                raw = source.read(65537)
            if len(raw) > 65536:
                raise ValueError("child enumeration exceeded limit")
            for token in raw.split():
                if re.fullmatch(rb"[1-9][0-9]{0,9}", token) is None:
                    raise ValueError("invalid child identity")
                children.add(common.number(int(token), 1, 2**31 - 1))
            if len(children) > 100000:
                raise ValueError("child count exceeded limit")
    if threads == 0:
        raise ValueError("missing process threads")
    resources.check_deadline(deadline)
    return len(children)


def require_cgroup_v2(descriptor):
    """Check the opened filesystem, not a caller-supplied pathname label."""
    # Linux statfs starts with a native long filesystem type. Reserve more than
    # the ABI structure size and keep native-long alignment on both architectures.
    buffer = (ctypes.c_long * 64)()
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.fstatfs
    call.argtypes = (ctypes.c_int, ctypes.c_void_p)
    call.restype = ctypes.c_int
    if call(descriptor, ctypes.byref(buffer)) != 0:
        raise OSError(ctypes.get_errno(), "filesystem observation failed")
    if buffer[0] != 0x63677270:
        raise ValueError("cgroup v2 filesystem required")


def cgroup_members(directory, pid, deadline):
    """Observe all process members, including nested and reparented work."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    members = set()
    directories = 0

    def read_file(fd, name, maximum):
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(descriptor, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("invalid cgroup control file")
            raw = source.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError("cgroup observation exceeded limit")
        return raw

    def walk(fd, device, depth):
        nonlocal directories
        resources.check_deadline(deadline)
        directories += 1
        if depth > 32 or directories > 4096:
            raise ValueError("cgroup traversal exceeded limit")
        if read_file(fd, "cgroup.type", 64) != b"domain\n":
            raise ValueError("domain cgroup required")
        for token in read_file(fd, "cgroup.procs", 1048576).split():
            if re.fullmatch(rb"[1-9][0-9]{0,9}", token) is None:
                raise ValueError("invalid cgroup process")
            member = common.number(int(token), 1, 2**31 - 1)
            # cgroup.procs may repeat a PID during a concurrent migration. A
            # moving membership cannot establish a clean observation.
            if member in members:
                raise ValueError("unstable cgroup membership")
            members.add(member)
            if len(members) > 100000:
                raise ValueError("cgroup process limit exceeded")
        entries_seen = 0
        with os.scandir(fd) as entries:
            for entry in entries:
                resources.check_deadline(deadline)
                entries_seen += 1
                if entries_seen > 8192:
                    raise ValueError("cgroup entry limit exceeded")
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device or stat.S_ISLNK(info.st_mode):
                    raise ValueError("unsafe cgroup entry")
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(entry.name, flags, dir_fd=fd)
                    try:
                        opened = os.fstat(child)
                        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                            raise ValueError("cgroup replaced")
                        walk(child, device, depth + 1)
                        current = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                            raise ValueError("cgroup replaced")
                    finally:
                        os.close(child)

    root = os.open(directory, flags)
    try:
        require_cgroup_v2(root)
        before = os.fstat(root)
        walk(root, before.st_dev, 0)
        after = directory.lstat()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise ValueError("cgroup root replaced")
    finally:
        os.close(root)
    resources.check_deadline(deadline)
    if pid not in members:
        raise ValueError("selected service absent from cgroup")
    return members


def active_requests(report):
    common.exact(report, {"schema_version", "request_id", "operation", "status", "result"})
    if (type(report["schema_version"]) is not int or report["schema_version"] != 1 or
            report["request_id"] != "load-cleanup" or report["operation"] != "status" or
            report["status"] != "succeeded"):
        raise ValueError("unverified status")
    state = report["result"]
    common.exact(state, {"operation", "lifecycle", "active_requests", "storage_poisoned"})
    if (state["operation"] != "status" or state["lifecycle"] not in {"ready", "draining"} or
            state["storage_poisoned"] is not False):
        raise ValueError("unhealthy service")
    return common.number(state["active_requests"], 0, 2**64 - 1)


def execute(path, environment, *, proc=pathlib.Path("/proc")):
    if environment.get("MOIRAI_LOAD_RESTART_MODE") != "none":
        raise ValueError("restart requires a new authenticated process selector")
    config = common.protected_json(path, 16384)
    version = config.get("schema_version") if isinstance(config, dict) else None
    if type(version) is not int or version not in (1, 2):
        raise ValueError("unsupported configuration")
    keys = {"schema_version", "pid", "start_ticks", "executable",
        "data_directory", "tls_configuration"}
    common.exact(config, keys | ({"cgroup_directory"} if version == 2 else set()))
    cgroup = common.safe_path(config["cgroup_directory"]) if version == 2 else None
    pid = common.number(config["pid"], 1, 2**31 - 1)
    generation = common.number(config["start_ticks"], 0, 2**64 - 1)
    binary, directory, tls = (common.safe_path(config[key]) for key in
        ("executable", "data_directory", "tls_configuration"))
    baseline_path = common.safe_path(environment["MOIRAI_LOAD_BASELINE"])
    # The coordinator owns this private directory; the numeric file itself
    # contains no credentials. Its in-memory copy is the comparison authority.
    if baseline_path.parent.stat().st_mode & 0o077:
        raise ValueError("unprotected baseline directory")
    descriptor = os.open(baseline_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("invalid baseline file")
        raw = source.read(16385)
    if len(raw) > 16384:
        raise ValueError("oversized baseline")
    baseline = json.loads(raw, object_pairs_hook=common.strict_object)
    common.exact(baseline, {"schema_version", "kind", "rss_bytes", "cpu_millis",
        "open_file_descriptors", "worker_threads", "storage_bytes"})
    if type(baseline["schema_version"]) is not int or baseline["schema_version"] != 1 or baseline["kind"] != "moirai-resource-sample":
        raise ValueError("invalid baseline identity")
    for key in ("rss_bytes", "cpu_millis", "open_file_descriptors", "worker_threads", "storage_bytes"):
        common.number(baseline[key], 0, 2**64 - 1)
    resources.sample(pid, generation, binary, directory, proc=proc)
    members = cgroup_members(cgroup, pid, time.monotonic() + 3) if cgroup else None
    active = active_requests(common.run_json(
        [str(binary), "operator", str(tls), "load-cleanup", "status"], 5))
    children = child_count(proc / str(pid), time.monotonic() + 3)
    if cgroup:
        final_members = cgroup_members(cgroup, pid, time.monotonic() + 3)
        if members != final_members:
            raise ValueError("cgroup membership changed during cleanup")
        children = max(children, len(final_members - {pid}))
    final = resources.sample(pid, generation, binary, directory, proc=proc)
    return {"schema_version": 1, "kind": "moirai-orphan-check",
        "baseline_open_file_descriptors": baseline["open_file_descriptors"],
        "final_open_file_descriptors": final["open_file_descriptors"],
        "baseline_worker_threads": baseline["worker_threads"],
        "final_worker_threads": final["worker_threads"],
        "active_requests": active, "child_processes": children}


def main():
    try:
        if len(sys.argv) != 2 or sys.platform != "linux":
            raise ValueError("invalid invocation")
        result = execute(sys.argv[1], os.environ)
    except (OSError, ValueError, KeyError, TypeError, resources.SampleError,
            subprocess.SubprocessError, KeyboardInterrupt):
        print("moirai: cleanup check unavailable", file=sys.stderr)
        return 2
    try:
        print(json.dumps(result, separators=(",", ":")), flush=True)
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

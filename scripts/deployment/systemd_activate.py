#!/usr/bin/env python3
"""Bounded activation of the reviewed moirai.service unit; never enable traffic."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import re
import selectors
import stat
import subprocess
import sys
import time


UNIT = "moirai.service"
MAX_OUTPUT = 16 * 1024
PROPERTIES = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID",
              "InvocationID", "Type", "KillMode")


class ActivationError(Exception):
    """Activation could not be confirmed; a submitted job may still execute."""


def remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise ActivationError("activation deadline exceeded")
    return value


def bounded_command(argv: list[str], deadline: float) -> bytes:
    """Use one inherited deadline and bound memory even for a broken controller."""
    remaining(deadline)
    # Never inherit D-Bus address, remote-manager, loader, pager, or credential
    # overrides. Unit configuration, not this environment, controls the service.
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    output = bytearray()
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=environment) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    if not selector.select(remaining(deadline)):
                        raise ActivationError("activation deadline exceeded")
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        selector.unregister(child.stdout)
                    elif len(output) + len(chunk) > MAX_OUTPUT:
                        raise ActivationError("controller output exceeded bound")
                    else:
                        output.extend(chunk)
            code = child.wait(timeout=remaining(deadline))
            if code != 0:
                raise ActivationError("controller command failed")
        except BaseException:
            # Keep systemctl in the coordinator's process group so an outer
            # hook timeout also terminates this client. No pager or agent is
            # permitted; the service manager's job is intentionally separate.
            with contextlib.suppress(ProcessLookupError):
                child.kill()
            child.wait()
            raise
    remaining(deadline)
    return bytes(output)


def properties(output: bytes) -> dict[str, str]:
    if len(output) > MAX_OUTPUT:
        raise ActivationError("controller output exceeded bound")
    result = {}
    for line in output.decode("ascii").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in PROPERTIES or key in result:
            raise ActivationError("invalid controller properties")
        result[key] = value
    if set(result) != set(PROPERTIES):
        raise ActivationError("incomplete controller properties")
    if (result["LoadState"] != "loaded" or result["Type"] not in ("simple", "exec")
            or result["KillMode"] != "control-group" or result["ControlPID"] != "0"):
        raise ActivationError("unit does not meet activation contract")
    if (re.fullmatch(r"0|[1-9][0-9]{0,9}", result["MainPID"]) is None
            or (result["InvocationID"] and
                re.fullmatch(r"[0-9a-f]{32}", result["InvocationID"]) is None)):
        raise ActivationError("invalid process identity")
    return result


def absolute(value: str) -> pathlib.Path:
    path = pathlib.Path(value)
    if not path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise ActivationError("invalid input path")
    return path


def identity(path: pathlib.Path, *, executable: bool = False) -> tuple[int, ...]:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
            or (executable and not info.st_mode & 0o111)):
        raise ActivationError("unsafe input file")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode)


def bounded_read(path: pathlib.Path) -> bytes:
    # /proc exposes zero-size regular files; bound the read, not st_size.
    with path.open("rb") as source:
        value = source.read(MAX_OUTPUT + 1)
    if len(value) > MAX_OUTPUT:
        raise ActivationError("process metadata exceeded bound")
    return value


def process_identity(proc: pathlib.Path, pid: str, binary: tuple[int, ...],
                     config: pathlib.Path) -> bytes:
    directory = proc / pid
    before = bounded_read(directory / "stat")
    # The comm field can itself contain spaces and parentheses.
    prefix, separator, fields = before.rpartition(b") ")
    parts = fields.split()
    if (not separator or prefix.split(b" ", 1)[0] != pid.encode()
            or len(parts) < 20 or not parts[19].isdigit()):
        raise ActivationError("invalid process metadata")
    start_time = parts[19]
    executable = (directory / "exe").stat()
    if (executable.st_dev, executable.st_ino) != binary[:2]:
        raise ActivationError("unexpected process executable")
    arguments = bounded_read(directory / "cmdline").split(b"\x00")
    if len(arguments) != 3 or not arguments[0] or arguments[1:] != [os.fsencode(config), b""]:
        raise ActivationError("unexpected process arguments")
    after = bounded_read(directory / "stat").rpartition(b") ")[2].split()
    if len(after) < 20 or after[19] != start_time:
        raise ActivationError("process changed during inspection")
    return start_time


def activate(controller: pathlib.Path, release: pathlib.Path, config: pathlib.Path,
             timeout: int, *, proc: pathlib.Path = pathlib.Path("/proc"),
             command=bounded_command) -> dict[str, object]:
    """Restart once and verify a new, stable invocation of the selected binary."""
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ActivationError("invalid timeout")
    deadline = time.monotonic() + timeout
    binary_path = release / "bin/moirai-server"
    binary = identity(binary_path, executable=True)
    configuration = identity(config)
    controller_identity = identity(controller, executable=True)
    base = [str(controller), "--system", "--no-ask-password", "--no-pager"]

    def show():
        return properties(command([*base, "show", "--all",
            "--property=" + ",".join(PROPERTIES), UNIT], deadline))

    before = show()
    if before["ActiveState"] not in ("active", "inactive", "failed"):
        raise ActivationError("unit is already changing state")
    if (identity(binary_path, executable=True) != binary
            or identity(config) != configuration
            or identity(controller, executable=True) != controller_identity):
        raise ActivationError("activation inputs changed before restart")
    # Do not replace conflicting jobs left by another administrator or an
    # uncertain earlier attempt. This is not a lock against all manager work.
    command([*base, "--job-mode=fail", "restart", UNIT], deadline)
    while True:
        remaining(deadline)
        state = show()
        if state["ActiveState"] in ("inactive", "failed", "deactivating"):
            raise ActivationError("unit did not remain active")
        if (state["ActiveState"] == "active" and state["SubState"] == "running"
                and state["MainPID"] != "0" and state["InvocationID"]
                and state["InvocationID"] != before["InvocationID"]):
            try:
                token = process_identity(proc, state["MainPID"], binary, config)
                confirmed = show()
                stable = (confirmed == state and
                    process_identity(proc, state["MainPID"], binary, config) == token)
            except (ActivationError, OSError):
                stable = False
            if stable:
                if (identity(binary_path, executable=True) != binary
                        or identity(config) != configuration
                        or identity(controller, executable=True) != controller_identity):
                    raise ActivationError("activation inputs changed")
                remaining(deadline)
                return {"schema_version": 1, "operation": "systemd-activate",
                    "status": "succeeded", "scope": "process_identity",
                    "invocation_id": state["InvocationID"], "pid": int(state["MainPID"])}
        time.sleep(min(0.1, remaining(deadline)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--systemctl", default="/usr/bin/systemctl")
    parser.add_argument("--timeout-seconds", type=int, default=150)
    args = parser.parse_args()
    try:
        if sys.platform != "linux":
            raise ActivationError("Linux is required")
        release = absolute(os.environ["MOIRAI_DEPLOY_RELEASE_DIRECTORY"])
        config = absolute(os.environ["MOIRAI_DEPLOY_CONFIG"])
        version = os.environ["MOIRAI_DEPLOY_VERSION"]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", version) is None or release.name != version:
            raise ActivationError("release selection mismatch")
        # Distribution aliases are resolved once; the protected resolved binary
        # is invoked directly. The site must protect every ancestor directory.
        controller = absolute(args.systemctl).resolve(strict=True)
        report = activate(controller, release, config, args.timeout_seconds)
    except (ActivationError, OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        print("moirai: activation failed or uncertain; inspect supervisor and traffic state", file=sys.stderr)
        return 2
    try:
        print(json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

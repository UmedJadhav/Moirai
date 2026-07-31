"""Test-only supervisor seam for coordinator/activation integration.

Never contacts systemd or launches a service. Only the controller and procfs
observations are simulated; the production activation implementation executes.
"""

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile


script = pathlib.Path(__file__).resolve().parents[2] / "systemd_activate.py"
spec = importlib.util.spec_from_file_location("activation_adapter", script)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)

release = pathlib.Path(os.environ["MOIRAI_DEPLOY_RELEASE_DIRECTORY"])
config = pathlib.Path(os.environ["MOIRAI_DEPLOY_CONFIG"])
version = os.environ["MOIRAI_DEPLOY_VERSION"]
behavior = json.loads(pathlib.Path(sys.argv[-1]).read_text())
assert release.is_absolute() and release.name == version
assert config.is_absolute() and config.is_file()
current = release.parent.parent / "current"
assert current.resolve(strict=True) == release.resolve(strict=True)
assert pathlib.Path(sys.argv[-2]).with_suffix(".traffic").read_text() == "disabled"

with tempfile.TemporaryDirectory() as temporary:
    proc = pathlib.Path(temporary)
    process = proc / "42"
    process.mkdir()
    binary = release / "bin/moirai-server"
    wrong = behavior.get("adapter_wrong_executable:" + version, False)
    (process / "exe").symlink_to(pathlib.Path(sys.executable).resolve() if wrong else binary)
    (process / "cmdline").write_bytes(b"moirai-server\0" + os.fsencode(config) + b"\0")
    (process / "stat").write_bytes(b"42 (fixture) S " + b"0 " * 18 + b"123 0\n")
    restarted = False

    def command(argv, deadline):
        global restarted
        assert argv[-1] == "moirai.service"
        assert current.resolve(strict=True) == release.resolve(strict=True)
        if "restart" in argv:
            assert not restarted and "--job-mode=fail" in argv
            restarted = True
            return b""
        state = dict(LoadState="loaded", ActiveState="active", SubState="running",
            MainPID="42", ControlPID="0", InvocationID=("2" if restarted else "1") * 32,
            Type="simple", KillMode="control-group")
        return "".join(f"{key}={value}\n" for key, value in state.items()).encode()

    try:
        adapter.activate(pathlib.Path(sys.executable).resolve(), release, config, 1,
                         proc=proc, command=command)
    except adapter.ActivationError:
        raise SystemExit(2)

# Keep the existing independent traffic/order/failure fixture after successful
# identity verification. Arguments are the original hook command after python.
raise SystemExit(subprocess.run([sys.executable, *sys.argv[1:]], check=False).returncode)

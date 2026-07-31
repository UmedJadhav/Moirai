"""Invoked by the Rust native Linux process fixture, never a simulated server."""

import json
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import linux_resource_sample as resources
import run as harness


def run(argv, expected=0, environment=None):
    result = subprocess.run(argv, capture_output=True, timeout=20, env=environment)
    assert result.returncode == expected, (result.returncode, result.stderr)
    if expected:
        assert not result.stdout
        assert result.stderr == b"moirai: cleanup check unavailable\n"
        return None
    assert not result.stderr, result.stderr
    return json.loads(result.stdout)


def main(before_cleanup=None):
    pid = int(sys.argv[1])
    binary, tls, data = (pathlib.Path(value).resolve() for value in sys.argv[2:])
    generation = resources.process_stat(pathlib.Path(f"/proc/{pid}/stat"), pid)[3]
    scripts = pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as temporary:
        root = pathlib.Path(temporary).resolve()
        baseline = run([sys.executable, str(scripts / "linux_resource_sample.py"),
            "--pid", str(pid), "--start-ticks", str(generation), "--executable", str(binary),
            "--data-directory", str(data)])
        baseline_path = root / "baseline.json"
        baseline_path.write_text(json.dumps(baseline))
        config = {"schema_version": 1, "pid": pid, "start_ticks": generation,
            "executable": str(binary), "data_directory": str(data), "tls_configuration": str(tls)}
        config_path = root / "cleanup.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        environment = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
            "MOIRAI_LOAD_RESTART_MODE": "none", "MOIRAI_LOAD_BASELINE": str(baseline_path)}
        command = [sys.executable, str(scripts / "linux_orphan_check.py"), str(config_path)]
        if before_cleanup is not None:
            before_cleanup()
        # Real TLS round trips precede the cleanup observation.
        for index in range(3):
            result = run([str(binary), "operator", str(tls), f"cleanup-probe-{index}", "status"])
            assert result["status"] == "succeeded"
        result = run(command, environment=environment)
        assert harness.validate_orphans(result, "normal")["passed"], result
        assert result["baseline_open_file_descriptors"] == baseline["open_file_descriptors"]
        assert result["baseline_worker_threads"] == baseline["worker_threads"]
        config["start_ticks"] += 1
        config_path.write_text(json.dumps(config))
        run(command, expected=2, environment=environment)
        config["start_ticks"] = generation
        bad_tls = json.loads(tls.read_text())
        bad_tls["server_name"] = "untrusted.invalid"
        bad_tls_path = root / "wrong-peer.json"
        bad_tls_path.write_text(json.dumps(bad_tls))
        bad_tls_path.chmod(0o600)
        config["tls_configuration"] = str(bad_tls_path)
        config_path.write_text(json.dumps(config))
        run(command, expected=2, environment=environment)
    print("native Linux TLS cleanup verified")


if __name__ == "__main__":
    main()

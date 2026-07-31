"""Run real TLS churn between independent native procfs cleanup samples."""
import pathlib
import sys
import time

import real_server_cleanup as cleanup


def main():
    config, work = sys.argv[5:]
    del sys.argv[5:]
    script = pathlib.Path(__file__).resolve().parents[1] / 'connection_churn_runner.py'
    def perform():
        env = {'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'}
        settings = {'SCENARIO': 'connection_churn', 'DURATION_SECONDS': '2',
            'RATE_PER_SECOND': '10', 'CONCURRENCY': '2', 'READ_PERCENT': '100',
            'WRITE_PERCENT': '0', 'ANALYTICAL_PERCENT': '0', 'SLOW_PEER_CONNECTIONS': '0',
            'CONNECTION_CYCLES': '5', 'MAINTENANCE': 'none', 'RESTART_MODE': 'none',
            'OUTPUT': str(pathlib.Path(work) / 'output.json')}
        env.update({'MOIRAI_LOAD_' + key: value for key, value in settings.items()})
        started = time.monotonic()
        result = cleanup.run([sys.executable, str(script), config], environment=env)
        workload = cleanup.harness.Workload('connection_churn', 2, 10, 2, 100, 0, 0, 0, 5, 'none', 'none')
        validated = cleanup.harness.validate_runner_inner(result, workload)
        cleanup.harness.validate_qualification_work(workload, validated, int((time.monotonic()-started)*1000))
    cleanup.main(before_cleanup=perform)


if __name__ == '__main__':
    main()

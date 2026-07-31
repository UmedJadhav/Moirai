"""Exercise partial TLS frames on the real server and independently check cleanup."""
import os
import pathlib
import sys
import time
from unittest.mock import patch

import real_server_cleanup as cleanup
import slow_peer_runner as slow


def main():
    config, work = sys.argv[5:]
    del sys.argv[5:]
    pid = int(sys.argv[1])
    def perform():
        env = {'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'}
        settings = {'SCENARIO': 'slow_peer', 'DURATION_SECONDS': '2',
            'RATE_PER_SECOND': '10', 'CONCURRENCY': '2', 'READ_PERCENT': '100',
            'WRITE_PERCENT': '0', 'ANALYTICAL_PERCENT': '0', 'SLOW_PEER_CONNECTIONS': '2',
            'CONNECTION_CYCLES': '0', 'MAINTENANCE': 'none', 'RESTART_MODE': 'none',
            'OUTPUT': str(pathlib.Path(work) / 'output.json')}
        env.update({'MOIRAI_LOAD_' + key: value for key, value in settings.items()})
        baseline = len(os.listdir(f'/proc/{pid}/fd'))
        observed = []
        check = slow.check_pending
        def pending(peer):
            check(peer)
            observed.append(len(os.listdir(f'/proc/{pid}/fd')) > baseline)
        started = time.monotonic()
        with patch.object(slow, 'check_pending', side_effect=pending):
            result = slow.execute(config, env)
        assert any(observed), 'real server never retained a peer descriptor'
        workload = cleanup.harness.Workload('slow_peer', 2, 10, 2, 100, 0, 0, 2, 0, 'none', 'none')
        validated = cleanup.harness.validate_runner_inner(result, workload)
        cleanup.harness.validate_qualification_work(workload, validated, int((time.monotonic()-started)*1000))
    cleanup.main(before_cleanup=perform)


if __name__ == '__main__':
    main()

"""Real TLS admission overload and normal-rate recovery inside cleanup samples."""
import pathlib
import sys
import time

import real_server_cleanup as cleanup


def main():
    config, work = sys.argv[5:]
    del sys.argv[5:]
    script = pathlib.Path(__file__).resolve().parents[1] / 'saturation_runner.py'
    def perform():
        env = {'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1'}
        settings = {'SCENARIO':'saturation','DURATION_SECONDS':'2','RATE_PER_SECOND':'20',
            'CONCURRENCY':'2','READ_PERCENT':'100','WRITE_PERCENT':'0','ANALYTICAL_PERCENT':'0',
            'SLOW_PEER_CONNECTIONS':'0','CONNECTION_CYCLES':'0','MAINTENANCE':'none','RESTART_MODE':'none',
            'OUTPUT':str(pathlib.Path(work)/'output.json')}
        env.update({'MOIRAI_LOAD_'+key:value for key,value in settings.items()})
        reference=cleanup.harness.Workload('normal',1,2,1,100,0,0,0,0,'none','none')
        workload=cleanup.harness.Workload('saturation',2,20,2,100,0,0,0,0,'none','none',reference)
        env.update({'MOIRAI_LOAD_NORMAL_'+key.upper():str(value)
            for key,value in cleanup.harness.normal_reference(workload).items()})
        started=time.monotonic()
        result=cleanup.run([sys.executable,str(script),config],environment=env)
        normalized=cleanup.harness.validate_runner_inner(result,workload)
        cleanup.harness.validate_qualification_work(workload,normalized,int((time.monotonic()-started)*1000))
        assert result['rejected_requests'] > 0
        assert result['saturation']['admission_rejections']['rate_limit'] > 0
        assert result['saturation']['recovery']['successful_requests'] == 2
    cleanup.main(before_cleanup=perform)


if __name__ == '__main__':main()

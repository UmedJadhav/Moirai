#!/usr/bin/env python3
"""Reconcile exact admission rejections followed by a normal-rate query campaign."""
import json
import os
import time

import normal_runner as normal


def configure(template, environment):
    if environment.get('MOIRAI_LOAD_SCENARIO') != 'saturation':
        raise ValueError('unsupported scenario')
    normal.exact(template, {'schema_version', 'duration_millis', 'rate_per_second',
        'concurrency', 'request_timeout_millis', 'max_start_lag_millis', 'queries', 'recovery'})
    normal.number(template['schema_version'], 5, 5)
    recovery = template['recovery']
    normal.exact(recovery, {'duration_millis', 'rate_per_second', 'concurrency', 'settle_millis', 'queries'})
    normal.number(recovery['duration_millis'], 1000, 60_000)
    normal.number(recovery['settle_millis'], 0, 60_000)
    base = dict(template)
    base.pop('recovery')
    base['schema_version'] = 1
    spec, planned = normal.configure(base, dict(environment, MOIRAI_LOAD_SCENARIO='normal'))
    configure_recovery(recovery, environment, spec)
    spec['schema_version'] = 5
    return spec, planned


def configure_recovery(settings, environment, overload):
    reference = {key:normal.number(int(environment['MOIRAI_LOAD_NORMAL_' + key.upper()]), 0, maximum)
        for key,maximum in [('rate_per_second',100_000),('concurrency',128),
            ('read_percent',100),('write_percent',100),('analytical_percent',100)]}
    normal.number(reference['rate_per_second'], 1, overload['rate_per_second'] - 1)
    normal.number(reference['concurrency'], 1, 128)
    for key in ('rate_per_second','concurrency'):
        normal.number(settings[key], reference[key], reference[key])
    spec = dict(overload, schema_version=1, queries=settings['queries'])
    env = dict(environment, MOIRAI_LOAD_SCENARIO='normal',
        MOIRAI_LOAD_DURATION_SECONDS=str(settings['duration_millis'] / 1000))
    env.update({'MOIRAI_LOAD_' + key.upper():str(value) for key,value in reference.items()})
    spec, planned = normal.configure(spec, env)
    return spec, planned, reference


def reconcile_overload(report, spec, planned, elapsed):
    base = dict(report)
    normal.number(base['schema_version'], 5, 5)
    rejections = base.pop('admission_rejections')
    normal.exact(rejections, {'concurrency_limit', 'rate_limit'})
    rejected = sum(normal.number(value, 0, planned) for value in rejections.values())
    normal.number(rejected, 1, planned - 1)
    successful = normal.number(base['successful_requests'], 1, planned - 1)
    if successful + rejected != planned:
        raise ValueError('overload outcomes do not reconcile')
    normal.number(base['elapsed_millis'], spec['duration_millis'],
        min(spec['duration_millis'] + spec['request_timeout_millis'], int(elapsed * 1000)))
    # Reuse strict pacing, oracle-failure, category, and latency checks. Only the
    # two exact pre-execution rejection classes are removed from success here.
    base.update(schema_version=1, successful_requests=planned)
    result = normal.reconcile(base, spec, planned, elapsed)
    result.update(schema_version=5, scenario='saturation', successful_requests=successful,
        rejected_requests=rejected, events=['overload_rejected'])
    return result, dict(rejections)


def execute(path, environment, **_unused):
    state = {}
    def prepare(template, env):
        spec, planned = configure(template, env)
        state.update(settings=template['recovery'], spec=spec, planned=planned)
        state['recovery_spec'], state['recovery_planned'], state['reference'] = configure_recovery(template['recovery'], env, spec)
        return spec, planned

    def traffic(binary, tls, spec_path, timeout):
        origin = time.monotonic_ns()
        stamp = lambda: (time.monotonic_ns() - origin) // 1000
        raw = normal.run_traffic(binary, tls, spec_path, timeout)
        finished = stamp()
        result, rejections = reconcile_overload(raw, state['spec'], state['planned'], finished / 1_000_000)
        settings = state['settings']
        recovery_spec = state['recovery_spec']
        recovery_path = spec_path.parent / 'recovery.json'
        descriptor = os.open(recovery_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            json.dump(recovery_spec, output)
        time.sleep(settings['settle_millis'] / 1000)
        recovery_started = stamp()
        recovered = normal.run_traffic(binary, tls, recovery_path,
            (recovery_spec['duration_millis'] + recovery_spec['request_timeout_millis']) / 1000 + 5)
        recovery_finished = stamp()
        planned = state['recovery_planned']
        normal.reconcile(recovered, recovery_spec, planned, (recovery_finished - recovery_started) / 1_000_000)
        state['result'] = result
        state['record'] = {'scope':'authenticated_admission_rejections_and_query_recovery',
            'admission_rejections':rejections, 'request_timeout_millis':state['spec']['request_timeout_millis'],
            'overload_finished_micros':finished, 'settle_millis':settings['settle_millis'],
            'recovery_started_micros':recovery_started, 'recovery_finished_micros':recovery_finished,
            'recovery':{**{key:settings[key] for key in ('duration_millis','rate_per_second','concurrency')},
                **state['reference'],
                **{key:recovered[key] for key in ('planned_requests','offered_requests','completed_requests',
                    'successful_requests','failed_or_uncertain_requests','result_mismatches','unoffered_requests',
                    'elapsed_millis','max_start_lag_micros','latency_micros')}}}
        return raw

    def verify(_report, _spec, _planned, elapsed):
        if state['record']['recovery_finished_micros'] > int(elapsed * 1_000_000):
            raise ValueError('recovery exceeds observed lifetime')
        result = state['result']
        result['saturation'] = state['record']
        return result
    return normal.execute(path, environment, prepare=prepare, verify=verify, traffic=traffic)


if __name__ == '__main__':
    raise SystemExit(normal.main(execute_fn=execute, diagnostic='moirai: saturation workload unavailable'))

#!/usr/bin/env python3
"""Reconcile paced query traffic and a separate fresh-TLS liveness cycle budget."""
import normal_runner as normal


def configure(template, environment):
    if environment.get('MOIRAI_LOAD_SCENARIO') != 'connection_churn':
        raise ValueError('unsupported scenario')
    normal.exact(template, {'schema_version', 'duration_millis', 'rate_per_second',
        'concurrency', 'request_timeout_millis', 'max_start_lag_millis', 'queries', 'connection_cycles'})
    if type(template['schema_version']) is not int or template['schema_version'] != 3:
        raise ValueError('churn specification required')
    cycles = normal.number(int(environment['MOIRAI_LOAD_CONNECTION_CYCLES']), 1, 10_000_000)
    normal.number(template['connection_cycles'], cycles, cycles)
    base = dict(template)
    base.pop('connection_cycles')
    base['schema_version'] = 1
    settings = dict(environment, MOIRAI_LOAD_SCENARIO='normal', MOIRAI_LOAD_CONNECTION_CYCLES='0')
    spec, planned = normal.configure(base, settings)
    normal.number(spec['concurrency'], 1, 127)  # One additional bounded churn worker.
    spec.update(schema_version=3, connection_cycles=cycles)
    return spec, planned


def reconcile(report, spec, planned, elapsed):
    if not isinstance(report, dict) or type(report.get('schema_version')) is not int or report['schema_version'] != 3:
        raise ValueError('churn evidence required')
    base = dict(report)
    record = base.pop('connection_churn')
    normal.exact(record, {'scope', 'planned_cycles', 'attempted_cycles', 'successful_cycles',
        'failed_or_uncertain_cycles', 'returned_cycles', 'max_start_lag_micros',
        'request_timeout_millis', 'first_started_micros', 'last_started_micros', 'last_returned_micros'})
    if record['scope'] != 'fresh_tls_liveness_client_calls':
        raise ValueError('unsupported churn observation')
    for key in ('planned_cycles', 'attempted_cycles', 'successful_cycles', 'returned_cycles'):
        normal.number(record[key], spec['connection_cycles'], spec['connection_cycles'])
    normal.number(record['failed_or_uncertain_cycles'], 0, 0)
    normal.number(record['max_start_lag_micros'], 0, spec['max_start_lag_millis'] * 1000)
    normal.number(record['request_timeout_millis'], spec['request_timeout_millis'], spec['request_timeout_millis'])
    started = normal.number(record['first_started_micros'], 0, spec['duration_millis'] * 1000 - 1)
    last_started = normal.number(record['last_started_micros'], started, spec['duration_millis'] * 1000 - 1)
    elapsed_millis = normal.number(report['elapsed_millis'], spec['duration_millis'], 86_465_000)
    normal.number(record['last_returned_micros'], last_started,
        min((spec['duration_millis'] + spec['request_timeout_millis']) * 1000, (elapsed_millis + 1) * 1000 - 1))
    base['schema_version'] = 1
    result = normal.reconcile(base, spec, planned, elapsed)
    result.update(schema_version=3, scenario='connection_churn',
        events=['connections_closed'], connection_churn=record)
    return result


if __name__ == '__main__':
    raise SystemExit(normal.main(prepare=configure, verify=reconcile,
        diagnostic='moirai: connection churn workload unavailable'))

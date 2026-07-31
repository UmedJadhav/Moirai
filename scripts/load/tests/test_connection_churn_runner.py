"""Churn budgets and completion windows are independently reconciled."""
import copy
import pathlib
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import connection_churn_runner as runner
import run as harness
import test_normal_runner as fixture


def inputs():
    template, env = fixture.template(), fixture.environment()
    template.update(schema_version=3, connection_cycles=7)
    env.update(MOIRAI_LOAD_SCENARIO='connection_churn', MOIRAI_LOAD_CONNECTION_CYCLES='7')
    return template, env


def report():
    value = fixture.report()
    value.update(schema_version=3, connection_churn={'scope':'fresh_tls_liveness_client_calls',
        'planned_cycles':7, 'attempted_cycles':7, 'successful_cycles':7,
        'failed_or_uncertain_cycles':0, 'returned_cycles':7, 'max_start_lag_micros':100,
        'request_timeout_millis':1000, 'first_started_micros':1, 'last_started_micros':90000, 'last_returned_micros':100001})
    return value


def workload():
    return harness.Workload('connection_churn', .1, 1000, 4, 100, 0, 0, 0, 7, 'none', 'none')


def result():
    value = runner.reconcile(report(), *runner.configure(*inputs()), .11)
    value.update(storage_before_bytes=8, storage_after_bytes=8)
    return value


class ChurnTest(unittest.TestCase):
    def test_budgets_and_observed_completion_grace_are_preserved(self):
        value = result()
        normalized = harness.validate_runner_inner(value, workload())
        self.assertEqual(normalized['connection_churn'], report()['connection_churn'])
        harness.validate_qualification_work(workload(), normalized, 110)

    def test_adapter_and_coordinator_reject_inconsistent_evidence(self):
        for key, invalid in [('planned_cycles',8),('attempted_cycles',6),('successful_cycles',True),
                ('returned_cycles',8),('failed_or_uncertain_cycles',1),('scope','server_cleanup'),
                ('request_timeout_millis',0),('first_started_micros',100000),('last_started_micros',100000),
                ('last_returned_micros',1100001),('last_returned_micros',0),('extra',1)]:
            raw = report(); raw['connection_churn'][key]=invalid
            with self.subTest(adapter=key), self.assertRaises(ValueError):
                runner.reconcile(raw, *runner.configure(*inputs()), .11)
            declared = result();declared['connection_churn'][key]=invalid
            with self.subTest(coordinator=key), self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(declared, workload())

    def test_missing_numeric_evidence_cannot_qualify(self):
        value = result();value['schema_version']=1;value.pop('connection_churn')
        normalized = harness.validate_runner_inner(value, workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(), normalized, 100)
        self.assertEqual(error.exception.code,'churn_evidence_missing')

    def test_invalid_actions_and_budgets_are_rejected(self):
        for key, invalid in [('SCENARIO','normal'),('MAINTENANCE','snapshot'),('RESTART_MODE','unclean'),
                ('SLOW_PEER_CONNECTIONS','1'),('CONNECTION_CYCLES','8'),('CONNECTION_CYCLES','0'),
                ('CONCURRENCY','128')]:
            template,env=inputs();env['MOIRAI_LOAD_'+key]=invalid
            with self.subTest(key=key),self.assertRaises(ValueError):runner.configure(template,env)
        template,env=inputs();template['connection_cycles']=True
        with self.assertRaises(ValueError):runner.configure(template,env)

    def test_completion_cannot_exceed_the_observed_runner_lifetime(self):
        raw=report();raw['connection_churn']['last_returned_micros']=200000
        with self.assertRaises(ValueError):
            runner.reconcile(raw,*runner.configure(*inputs()),.11)
        declared=result();declared['connection_churn']['last_returned_micros']=200000
        normalized=harness.validate_runner_inner(declared,workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(),normalized,110)
        self.assertEqual(error.exception.code,'churn_completion_after_runner')

    def test_exact_completion_boundary_is_inclusive(self):
        raw=report();raw['elapsed_millis']=1100;raw['connection_churn']['last_returned_micros']=1100000
        value=runner.reconcile(raw,*runner.configure(*inputs()),1.1)
        value.update(storage_before_bytes=8,storage_after_bytes=8)
        harness.validate_runner_inner(value,workload())


if __name__ == '__main__':unittest.main()

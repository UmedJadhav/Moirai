"""Saturation rejects ambiguous outcomes and requires catalog-bound query recovery."""
import copy
import json
import pathlib
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import saturation_runner as saturation
import run as harness
import test_normal_runner as fixture


def workload():
    normal = harness.Workload('normal',1,400,16,100,0,0,0,0,'none','none')
    return harness.Workload('saturation',.1,1000,4,100,0,0,0,0,'none','none',normal)


def inputs():
    template, env = fixture.template(), fixture.environment()
    template.update(schema_version=5, recovery={'duration_millis':1000,'rate_per_second':400,
        'concurrency':16,'settle_millis':0,'queries':copy.deepcopy(template['queries'])})
    env['MOIRAI_LOAD_SCENARIO']='saturation'
    env.update({'MOIRAI_LOAD_NORMAL_'+key.upper():str(value)
        for key,value in harness.normal_reference(workload()).items()})
    return template,env


def overload():
    value=fixture.report()
    value.update(schema_version=5,successful_requests=40,
        admission_rejections={'concurrency_limit':20,'rate_limit':40})
    return value


def recovered():
    value=fixture.report()
    for key in ('planned_requests','offered_requests','completed_requests','successful_requests','read_requests'):
        value[key]=400
    value['latency_micros']['count']=400
    value['elapsed_millis']=1000
    return value


def result():
    value,rejections=saturation.reconcile_overload(overload(),*saturation.configure(*inputs()),.11)
    raw=recovered()
    value.update(storage_before_bytes=8,storage_after_bytes=8,saturation={
        'scope':'authenticated_admission_rejections_and_query_recovery',
        'admission_rejections':rejections,'request_timeout_millis':1000,
        'overload_finished_micros':110000,'settle_millis':0,
        'recovery_started_micros':111000,'recovery_finished_micros':1120000,
        'recovery':{'duration_millis':1000,**harness.normal_reference(workload()),
            **{key:raw[key] for key in ('planned_requests','offered_requests','completed_requests',
                'successful_requests','failed_or_uncertain_requests','result_mismatches','unoffered_requests',
                'elapsed_millis','max_start_lag_micros','latency_micros')}}})
    return value


class SaturationTest(unittest.TestCase):
    def test_normal_reference_and_exact_rejections_are_preserved(self):
        template,env=inputs()
        spec,planned=saturation.configure(template,env)
        recovery,count,reference=saturation.configure_recovery(template['recovery'],env,spec)
        self.assertEqual((planned,count),(100,400))
        self.assertEqual(recovery['concurrency'],16)
        self.assertEqual(reference,harness.normal_reference(workload()))
        normalized=harness.validate_runner_inner(result(),workload())
        harness.validate_qualification_work(workload(),normalized,1200)
        self.assertEqual(normalized['rejected_requests'],60)

    def test_one_request_per_second_cannot_replace_the_reviewed_normal_rate(self):
        template,env=inputs();template['recovery']['rate_per_second']=1
        with self.assertRaises(ValueError):saturation.configure(template,env)
        value=result();record=value['saturation']['recovery'];record['rate_per_second']=1
        for key in ('planned_requests','offered_requests','completed_requests','successful_requests'):
            record[key]=1
        record['latency_micros']['count']=1
        with self.assertRaises(harness.HarnessError):harness.validate_runner_inner(value,workload())

    def test_normal_query_mix_is_independently_validated(self):
        template,env=inputs()
        env.update(MOIRAI_LOAD_NORMAL_READ_PERCENT='80',MOIRAI_LOAD_NORMAL_WRITE_PERCENT='20')
        with self.assertRaises(ValueError):saturation.configure(template,env)
        value=result();value['saturation']['recovery']['read_percent']=99
        with self.assertRaises(harness.HarnessError):harness.validate_runner_inner(value,workload())

    def test_missing_reference_fails_and_changed_catalog_values_are_supported(self):
        template,env=inputs();env.pop('MOIRAI_LOAD_NORMAL_CONCURRENCY')
        with self.assertRaises(KeyError):saturation.configure(template,env)
        with self.assertRaises(harness.HarnessError):
            harness.validate_runner_inner(result(),replace(workload(),normal_reference=None))
        template,env=inputs()
        env.update(MOIRAI_LOAD_NORMAL_RATE_PER_SECOND='700',MOIRAI_LOAD_NORMAL_CONCURRENCY='32')
        template['recovery'].update(rate_per_second=700,concurrency=32)
        saturation.configure(template,env)

    def test_quota_uncertain_and_incomplete_outcomes_never_pass(self):
        for key,invalid in [('schema_version',1),('passed',False),('successful_requests',41),
                ('failed_or_uncertain_requests',1),('result_mismatches',1),('unoffered_requests',1),
                ('elapsed_millis',2000),('completed_requests',99),('extra',1)]:
            raw=overload();raw[key]=invalid
            with self.subTest(key=key),self.assertRaises(ValueError):
                saturation.reconcile_overload(raw,*saturation.configure(*inputs()),.11)
        for reasons in [{'concurrency_limit':0,'rate_limit':0},{'concurrency_limit':True,'rate_limit':59},
                {'concurrency_limit':20,'result_quota':40},{'concurrency_limit':20,'rate_limit':41}]:
            raw=overload();raw['admission_rejections']=reasons
            with self.assertRaises(ValueError):saturation.reconcile_overload(raw,*saturation.configure(*inputs()),.11)

    def test_coordinator_rejects_inconsistent_recovery_and_timing(self):
        for key,invalid in [('successful_requests',399),('failed_or_uncertain_requests',1),
                ('result_mismatches',1),('unoffered_requests',1),('concurrency',1),
                ('duration_millis',0),('elapsed_millis',500),('max_start_lag_micros',1000001),
                ('extra',0)]:
            value=result();value['saturation']['recovery'][key]=invalid
            with self.subTest(key=key),self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(value,workload())
        for key,invalid in [('scope','resource_exhausted'),('request_timeout_millis',0),
                ('overload_finished_micros',1),('recovery_started_micros',100000),
                ('recovery_finished_micros',500000),('settle_millis',60001)]:
            value=result();value['saturation'][key]=invalid
            with self.subTest(key=key),self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(value,workload())
        value=result();value['saturation']['admission_rejections']['rate_limit']=39
        with self.assertRaises(harness.HarnessError):harness.validate_runner_inner(value,workload())
        value=result();value['latency_micros']['count']=0
        with self.assertRaises(harness.HarnessError):harness.validate_runner_inner(value,workload())

    def test_evidence_and_observed_completion_are_required_for_qualification(self):
        value=result();value['schema_version']=1;value.pop('saturation')
        normalized=harness.validate_runner_inner(value,workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(),normalized,1200)
        self.assertEqual(error.exception.code,'saturation_evidence_missing')
        normalized=harness.validate_runner_inner(result(),workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(),normalized,1000)
        self.assertEqual(error.exception.code,'saturation_completion_after_runner')

    def test_catalog_reference_is_supplied_and_retained_by_coordinator(self):
        catalog=pathlib.Path(harness.__file__).with_name('qualification-scenarios.json')
        workloads=harness.load_scenarios(catalog,'qualification')
        selected=next(item for item in workloads if item.name=='saturation')
        env=harness.safe_environment(selected,pathlib.Path('/tmp/output.json'))
        self.assertEqual(env['MOIRAI_LOAD_NORMAL_RATE_PER_SECOND'],'400')
        self.assertEqual(env['MOIRAI_LOAD_NORMAL_CONCURRENCY'],'16')
        self.assertEqual(harness.workload_manifest(selected)['normal_reference']['read_percent'],80)

    def test_unsupported_actions_and_recovery_budgets_are_rejected(self):
        for key,invalid in [('SCENARIO','normal'),('MAINTENANCE','snapshot'),('CONNECTION_CYCLES','1'),
                ('SLOW_PEER_CONNECTIONS','1'),('RESTART_MODE','unclean'),('NORMAL_RATE_PER_SECOND','1000')]:
            template,env=inputs();env['MOIRAI_LOAD_'+key]=invalid
            with self.subTest(key=key),self.assertRaises(ValueError):saturation.configure(template,env)
        for key,invalid in [('duration_millis',60001),('settle_millis',60001),('concurrency',True)]:
            template,env=inputs();template['recovery'][key]=invalid
            with self.subTest(key=key),self.assertRaises(ValueError):saturation.configure(template,env)

    def test_execution_runs_exactly_one_recovery_and_cleans_temporary_material(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary).resolve();root.chmod(0o700)
            template,env=inputs();spec=root/'spec.json';spec.write_text(json.dumps(template));spec.chmod(0o600)
            binary=root/'binary';binary.write_bytes(b'fixture');binary.chmod(0o700)
            data=root/'data';data.mkdir();tls=root/'tls.json'
            config=root/'runner.json';config.write_text(json.dumps({'schema_version':1,'binary':str(binary),
                'tls_configuration':str(tls),'traffic_spec':str(spec),'data_directory':str(data)}));config.chmod(0o600)
            env['MOIRAI_LOAD_OUTPUT']=str(root/'output.json')
            calls=[]
            def traffic(_binary,_tls,path,_timeout):
                parsed=json.loads(path.read_text());calls.append(parsed)
                time.sleep(parsed['duration_millis']/1000+.01)
                return overload() if parsed['schema_version']==5 else recovered()
            with patch.object(saturation.normal,'run_traffic',side_effect=traffic):
                value=saturation.execute(config,env)
            self.assertEqual([item['schema_version'] for item in calls],[5,1])
            harness.validate_runner_inner(value,workload())
            self.assertFalse(list(root.glob('moirai-traffic-*')))
            for outcomes in [[ValueError('uncertain write')], [overload(),ValueError('recovery failure')]]:
                pending=iter(outcomes)
                def fail_traffic(*_):
                    outcome=next(pending)
                    if isinstance(outcome,Exception):raise outcome
                    time.sleep(.11)
                    return outcome
                with patch.object(saturation.normal,'run_traffic',side_effect=fail_traffic) as run, \
                        self.assertRaises(ValueError):saturation.execute(config,env)
                self.assertEqual(run.call_count,len(outcomes))
                self.assertFalse(list(root.glob('moirai-traffic-*')))


if __name__=='__main__':unittest.main()

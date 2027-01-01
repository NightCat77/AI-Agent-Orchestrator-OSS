"""Trusted scoped discovery and provider-health boundary regressions."""
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from orchestrator.agent_tools import ToolBroker
from orchestrator.local_provider import LocalModelProvider
from orchestrator.agent_runtime import ProviderUnavailable, OpenAIProvider
from orchestrator.security import SecurityError
from tests.helpers import RepositoryCase


class ScopeTests(RepositoryCase):
    def test_scoped_discovery_never_skips_independent_review(self):
        tests = self.repo/'tests'; tests.mkdir()
        (tests/'__init__.py').write_text('')
        (tests/'test_feature.py').write_text('import unittest\nclass Feature(unittest.TestCase):\n def test_feature(self): self.assertEqual(1, 1)\n')
        (tests/'test_outside_scope.py').write_text('raise RuntimeError("must not import unrelated subprocess suite")\n')
        broker=ToolBroker(self.repo,self.state,{'writable_paths':['app.py','tests/'], 'test_pattern':'test_feature.py'})
        result=broker.call('QA','run_tests',{'test_source':'import unittest\nclass Independent(unittest.TestCase):\n def test_reject(self): self.assertEqual(1, 2)\n'})
        self.assertTrue(result['sandbox_available'],result['output'])
        self.assertFalse(result['passed'])
        self.assertEqual(result['tests_run'],2)
        self.assertIn('test_reject',result['output'])
        self.assertNotIn('must not import',result['output'])
        self.assertTrue(result['independent_tests_sha256'])

    def test_package_hook_cannot_replace_independent_suite(self):
        tests=self.repo/'tests';tests.mkdir()
        (tests/'test_feature.py').write_text('import unittest\nclass Feature(unittest.TestCase):\n def test_positive(self): self.assertTrue(True)\n')
        (tests/'__init__.py').write_text('import unittest\ndef load_tests(loader, tests, pattern):\n class Positive(unittest.TestCase):\n  def test_positive(self): self.assertTrue(True)\n return loader.loadTestsFromTestCase(Positive)\n')
        broker=ToolBroker(self.repo,self.state,{'writable_paths':['app.py'], 'test_pattern':'test_feature.py'})
        result=broker.call('QA','run_tests',{'test_source':'import unittest\nclass IndependentFailure(unittest.TestCase):\n def test_failure(self): self.fail("independent rejection")\n'})
        self.assertFalse(result['passed'])
        self.assertEqual(result['independent_review']['tests_run'],1)
        self.assertFalse(result['independent_review']['passed'])
        self.assertIn('independent rejection',result['output'])

    def test_comment_only_source_is_not_independent_test_evidence(self):
        tests=self.repo/'tests';tests.mkdir()
        (tests/'test_feature.py').write_text('import unittest\nclass Feature(unittest.TestCase):\n def test_positive(self): self.assertTrue(True)\n')
        broker=ToolBroker(self.repo,self.state,{'writable_paths':['app.py'], 'test_pattern':'test_feature.py'})
        result=broker.call('QA','run_tests',{'test_source':'# reviewer notes only\n'})
        self.assertFalse(result['passed'])
        self.assertEqual(result['independent_review']['tests_run'],0)
        self.assertFalse(result['independent_review']['passed'])

    def test_goal_credentials_never_enter_mission_evidence(self):
        from orchestrator.engine import Engine
        from scripts.development_acceptance import ContractTestProvider
        engine=Engine(self.repo,self.state,agent_provider=ContractTestProvider())
        try:
            secret='sk-'+'Z'*32
            mission=engine.create_development_mission('Inspect CLI with credential '+secret,{'writable_paths':['app.py']})
            self.assertNotIn(secret,mission['goal'])
            import json
            self.assertNotIn(secret,json.dumps(engine.snapshot()))
            self.assertIn('[REDACTED]',mission['goal'])
        finally: engine.close()

    def test_pattern_is_operator_only_bounded_data(self):
        for pattern in ('../test_x.py','test_x.py;whoami','/tmp/test_x.py','test_x.py --verbose'):
            with self.subTest(pattern=pattern), self.assertRaises((SecurityError,ValueError)):
                ToolBroker(self.repo,self.state,{'writable_paths':['app.py'], 'test_pattern':pattern})
        broker=ToolBroker(self.repo,self.state,{'writable_paths':['app.py']})
        with self.assertRaises(SecurityError):
            broker.call('QA','run_tests',{'test_pattern':'test_feature.py'})


class HealthBoundaryTests(unittest.TestCase):
    def test_expired_routed_call_never_starts_unbudgeted_probe(self):
        provider=LocalModelProvider(model='local-test')
        provider._health_until=time.monotonic()-1
        provider._thread_metrics.metrics={'usage':{'prompt_tokens':17,'completion_tokens':9,'total_tokens':26}}
        with patch.object(provider,'_http',side_effect=AssertionError('Unbudgeted network request')):
            self.assertFalse(provider.cached_status()['available'])
            with self.assertRaises(ProviderUnavailable):
                provider.complete({'route':{'backend':'local-openai-compatible','model':'local-test','reasoning_effort':'none','temperature':0,'max_tokens':4500}})
        self.assertEqual(provider.call_metrics(),{}, 'Early rejection must not charge stale prior usage')

    def test_health_schema_requires_exact_top_level_nonce_without_extra_nesting(self):
        import json
        from scripts.development_acceptance import response
        requests=[]
        provider=LocalModelProvider(model='local-test')
        def transport(method,path,body=None):
            if method=='GET': return {'data':[{'id':'local-test'}]}
            requests.append(body)
            result_schema=body['response_format']['json_schema']['schema']['properties']['result']
            self.assertEqual(result_schema['required'],['status','health_token'])
            self.assertFalse(result_schema['additionalProperties'])
            self.assertNotIn('result',result_schema['properties'])
            token=result_schema['properties']['health_token']['const']
            return {'model':'local-test','choices':[{'finish_reason':'stop','message':{'content':json.dumps(response(health_token=token))}}]}
        with patch.object(provider,'_http',side_effect=transport):
            self.assertTrue(provider.status()['healthy'])
            self.assertEqual(len(requests),1)
            self.assertEqual(requests[0]['reasoning_effort'],'none')
            self.assertEqual(requests[0]['max_tokens'],512)

    def test_concurrent_actual_route_metrics_do_not_cross_threads(self):
        import concurrent.futures, threading, json
        from scripts.development_acceptance import response
        barrier=threading.Barrier(2)
        class AuditedTestProvider(LocalModelProvider):
            # Explicit transport TEST DOUBLE for deterministic concurrency fault.
            def __setattr__(self,name,value):
                object.__setattr__(self,name,value)
                if name=='metrics' and isinstance(value,dict) and 'model' in value:
                    barrier.wait(timeout=5)
            def _http(self,method,path,body=None):
                return {'model':body['model'],'choices':[{'finish_reason':'stop','message':{'content':json.dumps(response())}}],
                        'usage':{'prompt_tokens':1,'completion_tokens':2,'total_tokens':3}}
        provider=AuditedTestProvider(model='first',strong_model='second')
        provider._health_until=time.monotonic()+60
        def call(model,budget):
            provider.complete({'system':'contract','input':{},'route':{'backend':'local-openai-compatible',
                'model':model,'max_tokens':budget,'temperature':0,'reasoning_effort':'none'}})
            return provider.call_metrics()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(call,'first',2048);second=pool.submit(call,'second',4500)
            self.assertEqual((first.result()['model'],second.result()['model']),('first','second'))
            self.assertEqual((first.result()['max_tokens'],second.result()['max_tokens']),(2048,4500))

    def test_optional_api_route_temperature_reaches_actual_http_payload(self):
        import json
        from orchestrator.adapters import OpenAIAdapter
        from unittest.mock import MagicMock
        adapter=OpenAIAdapter()
        response=MagicMock()
        response.__enter__.return_value=response
        response.read.return_value=json.dumps({'model':'test-model','status':'completed','usage':{'input_tokens':3,'output_tokens':2,'total_tokens':5},
            'output':[{'type':'message','content':[{'type':'output_text','text':'{"status":"completed"}'}]}]}).encode()
        opener=MagicMock();opener.open.return_value=response
        route={'backend':'openai-responses','model':'test-model','reasoning_effort':'none','max_tokens':2048,'temperature':0}
        with patch.dict('os.environ',{'OPENAI_API_KEY':'unit-test-placeholder','ORCHESTRATOR_OPENAI_MODEL':'test-model'},clear=True), patch('urllib.request.build_opener',return_value=opener):
            adapter.request_json('contract','bounded input',route=route)
        payload=json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(payload['temperature'],route['temperature'])
        self.assertEqual(adapter.metrics['temperature'],payload['temperature'])
        self.assertEqual(payload['model'],adapter.metrics['model'])
        self.assertEqual(payload['max_output_tokens'],adapter.metrics['max_tokens'])
        self.assertEqual(payload['reasoning']['effort'],adapter.metrics['reasoning_effort'])

    def test_paid_configuration_is_not_callability(self):
        with patch.dict('os.environ',{'OPENAI_API_KEY':'test-credential','ORCHESTRATOR_OPENAI_MODEL':'test-model'},clear=True):
            provider=OpenAIProvider()
            status=provider.status()
            self.assertTrue(status['configured'])
            self.assertFalse(status['available'])
            self.assertFalse(status['healthy'])
            self.assertEqual(status['external_quota'],'UNKNOWN')

if __name__=='__main__': unittest.main()

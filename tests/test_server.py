"""HTTP integration tests exercise the real loopback server and persistent engine."""
from __future__ import annotations

import http.client
import json
import threading
import time

from orchestrator.engine import Engine
from orchestrator.server import make_server
from tests.helpers import RepositoryCase


class LocalAPITests(RepositoryCase):
    def setUp(self):
        super().setUp()
        self.engine = Engine(self.repo, self.state)
        self.server = make_server(self.engine, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        status, _, body = self.request('GET', '/api/session')
        self.assertEqual(status, 200)
        self.token = body['csrf_token']

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        for worker in self.server.app.workers.values():
            worker.join(timeout=10)
        self.engine.store.close()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
        try:
            sent_headers = dict(headers or {})
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
                sent_headers.setdefault('Content-Type', 'application/json')
            connection.request(method, path, body, sent_headers)
            response = connection.getresponse()
            payload = response.read()
            value = json.loads(payload) if response.getheader('Content-Type', '').startswith('application/json') else payload
            return response.status, dict(response.getheaders()), value
        finally:
            connection.close()

    def test_dashboard_state_comes_from_live_persisted_mission(self):
        goal = 'Audit repository for API persistence evidence'
        status, _, mission = self.request('POST', '/api/missions', {'goal': goal}, {'X-CSRF-Token': self.token})
        self.assertEqual(status, 201)
        status, headers, state = self.request('GET', '/api/state')
        self.assertEqual(status, 200)
        row = next(item for item in state['missions'] if item['id'] == mission['id'])
        self.assertEqual(row['goal'], goal)
        self.assertEqual(self.engine.store.mission(mission['id'])['goal'], goal)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertNotIn('Access-Control-Allow-Origin', headers)

    def test_real_api_mission_executes_to_closed(self):
        status, _, mission = self.request('POST', '/api/missions', {'goal': 'Audit repository'}, {'X-CSRF-Token': self.token})
        self.assertEqual(status, 201)
        status, _, _ = self.request('POST', '/api/missions/' + mission['id'] + '/run', {}, {'X-CSRF-Token': self.token})
        self.assertEqual(status, 202)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            state = self.request('GET', '/api/state')[2]
            row = next(item for item in state['missions'] if item['id'] == mission['id'])
            if row['status'] in {'CLOSED', 'FAILED', 'BLOCKED'}:
                break
            time.sleep(.02)
        self.assertEqual(row['status'], 'CLOSED', state)

    def test_cross_origin_and_dns_rebinding_rejected(self):
        for headers in ({'Host': 'attacker.invalid'}, {'Origin': 'https://attacker.invalid'},
                        {'Sec-Fetch-Site': 'cross-site'}):
            with self.subTest(headers=headers):
                self.assertEqual(self.request('GET', '/api/session', headers=headers)[0], 403)

    def test_mutation_requires_token_and_json(self):
        self.assertEqual(self.request('POST', '/api/missions', {'goal': 'Audit repository'})[0], 403)
        self.assertEqual(self.request('POST', '/api/missions', {'goal': 'Audit repository'}, {'X-CSRF-Token': 'wrong'})[0], 403)
        self.assertEqual(self.request('POST', '/api/missions', '{}', {'X-CSRF-Token': self.token, 'Content-Type': 'text/plain'})[0], 415)
        self.assertEqual(self.request('POST', '/api/missions', 'x' * 32769, {'X-CSRF-Token': self.token, 'Content-Type': 'application/json'})[0], 413)
        self.assertEqual(self.request('POST', '/api/missions', [], {'X-CSRF-Token': self.token})[0], 400)

    def test_arbitrary_paths_cannot_download_source_or_state(self):
        for path in ('/../../etc/passwd', '/%2e%2e/.git/config', '/AGENTS.md', '/api/state.sqlite3'):
            with self.subTest(path=path):
                self.assertEqual(self.request('GET', path)[0], 404)

    def test_external_bind_rejected(self):
        with self.assertRaises(ValueError):
            make_server(self.engine, host='0.0.0.0', port=0)

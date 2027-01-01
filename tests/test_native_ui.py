"""Engineering contract checks for the native dashboard, not live acceptance.

Execute the shipped JavaScript against a deliberately small DOM harness and
labelled synthetic snapshots. Real browser/API/SQLite proof is a separate gate.
No browser, model, network service or package installation is started here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'orchestrator' / 'static'
NODE = os.environ.get('ORCHESTRATOR_UI_NODE') or shutil.which('node') or shutil.which('node.exe')


HARNESS = r"""
const vm = require('node:vm');
const assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div', text = '') {
    this.tagName = tag; this.children = []; this.parentNode = null; this._text = text;
    this.className = ''; this.dataset = {}; this.attributes = {}; this.listeners = {};
    this.style = { setProperty(key, value) { this[key] = value; } };
    this.value = ''; this.disabled = false; this.hidden = false; this.open = false;
    this.scrollLeft = 0; this.scrollTop = 0; this.scrollWidth = 1000; this.scrollHeight = 700;
    this.clientWidth = 1000; this.clientHeight = 700; this.offsetWidth = 1000;
    this.offsetHeight = 700; this.offsetTop = 0;
    this.classList = {
      contains: (key) => this.className.split(/\s+/).includes(key),
      add: (...keys) => { this.className = [...new Set([...this.className.split(/\s+/).filter(Boolean), ...keys])].join(' '); },
      toggle: (key, force) => { const present = this.classList.contains(key); const on = force === undefined ? !present : force; this.className = this.className.split(/\s+/).filter(x => x && x !== key).join(' '); if (on) this.classList.add(key); return on; },
    };
  }
  get textContent() { return this._text + this.children.map(item => item.textContent).join(''); }
  set textContent(value) { this._text = String(value); this.children = []; }
  get childNodes() { return this.children; }
  get lastChild() { return this.children[this.children.length - 1]; }
  get isConnected() { return this === document.root || Boolean(this.parentNode?.isConnected); }
  append(...items) { items.forEach(item => { if (!(item instanceof Element)) item = new Element('#text', String(item)); if (item.parentNode) item.parentNode.children = item.parentNode.children.filter(x => x !== item); item.parentNode = this; this.children.push(item); }); }
  replaceChildren(...items) { this.children.forEach(x => { x.parentNode = null; }); this.children = []; this._text = ''; this.append(...items); }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  addEventListener(key, handler) { (this.listeners[key] ||= []).push(handler); }
  before(item) { if (this.parentNode) { const at = this.parentNode.children.indexOf(this); this.parentNode.children.splice(at, 0, item); item.parentNode = this.parentNode; } }
  getBoundingClientRect() { const left = this.classList.contains('astra-core') ? 360 : this.style.gridColumn === '3' ? 700 : 20; return { left, right: left + 240, top: 50, bottom: 350, width: 240, height: 300 }; }
  scrollTo(options) { this.scrollLeft = options.left; this.scrollTop = options.top; }
  showModal() { this.open = true; }
  close() { this.open = false; }
}
const document = {
  root: new Element('body'),
  createElement: tag => new Element(tag),
  createElementNS: (_, tag) => new Element(tag),
  createTextNode: text => new Element('#text', String(text)),
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; },
  querySelectorAll(selector) {
    const matches = (item, part) => part.startsWith('#') ? item.id === part.slice(1) : part.startsWith('.') ? item.classList.contains(part.slice(1)) : part === '[data-view]' ? item.dataset.view !== undefined : item.tagName === part;
    const found = []; const walk = item => { if (selector.split(',').some(part => matches(item, part.trim()))) found.push(item); item.children.forEach(walk); }; walk(this.root); return found;
  },
};
const ids = ['breadcrumb-view','page-title','page-subtitle','view-content','mission-form','mission-mode','mission-select','goal','launch-button','stop-button','resume-button','session-instruction','model-availability','connection-dot','connection-text','sync-label','error-banner','nav-agent-count','mission-status','mission-dot','execution-label','detail-dialog','close-dialog','dialog-content'];
ids.forEach(id => { const element = new Element('div'); element.id = id; document.root.append(element); });
document.querySelector('#mission-mode').value = 'codex_native';
['overview','agents','tasks','memory','integrations','history'].forEach(view => { const element = new Element('button'); element.dataset.view = view; document.root.append(element); });
let interval;
const frames = [];
const window = { setInterval(callback) { interval = callback; }, requestAnimationFrame(callback) { frames.push(callback); } };
const requests = [];
let currentSnapshot = INITIAL_SNAPSHOT;
let failState = false;
async function fetch(path, options) {
  requests.push({ path, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : undefined });
  if (path === '/api/state' && failState) throw new Error('labelled fixture disconnection');
  const result = path === '/api/session' ? { csrf_token: 'labelled-test-token' } : path === '/api/missions' ? { id: currentSnapshot.missions[0].id } : currentSnapshot;
  return { ok: true, status: 200, json: async () => result };
}
const sandbox = { document, window, fetch, Date, JSON, console, Map, Set };
vm.runInNewContext(APP_SOURCE, sandbox, { filename: 'orchestrator/static/app.js' });
async function settle() { for (let i = 0; i < 12; i++) await Promise.resolve(); while (frames.length) frames.shift()(); }
async function fire(element, type, extra = {}) { for (const handler of element.listeners[type] || []) handler({ target: element, preventDefault() {}, ...extra }); await settle(); }
async function view(name) { await fire(document.querySelectorAll('[data-view]').find(x => x.dataset.view === name), 'click'); }
const find = selector => document.querySelector(selector);
const all = selector => document.querySelectorAll(selector);
const text = () => find('#view-content').textContent;
const dialog = () => find('#dialog-content').textContent;
async function refresh(snapshot) { currentSnapshot = snapshot; interval(); await settle(); }
(async () => { await settle(); TEST_SCENARIO; console.log('native UI contract verified'); })().catch(error => { console.error(error); process.exitCode = 1; });
"""


def native_snapshot(status='RUNNING'):
    """Labelled synthetic input; never used as a live dashboard backend."""
    return {
        'missions': [{'id': 'fixture-native', 'mode': 'codex_native', 'status': status,
                      'stage': 'IMPLEMENTATION', 'goal': 'Labelled engineering fixture mission',
                      'git_sha': '1234567890abcdef', 'git_branch': 'fixture', 'clean': 0}],
        'tasks': [], 'events': [], 'evidence': [], 'checkpoints': [], 'decisions': [],
        'problems': [], 'attempts': [], 'agents': [
            {'role': 'ORCHESTRATOR', 'status': 'Online', 'model': 'optional-fixture-model'},
            {'role': 'ANDROID', 'status': 'Offline', 'model': 'optional-fixture-model'},
        ],
        'runtime': {'model_provider': {'backend': 'optional-fixture-backend',
                                     'model': 'optional-fixture-model', 'status': 'Unavailable'}},
        'project': {'root': '/labelled/fixture', 'git_sha': '1234567890abcdef', 'git_branch': 'fixture'},
        'native_control': {'coordinators': [{
            'mission_id': 'fixture-native', 'identity': 'ASTRA', 'native_session_id': '/root',
            'model': 'UNKNOWN', 'reasoning_effort': 'UNKNOWN', 'selection_owner': 'Codex UI',
            'status': status,
        }], 'dispatches': [], 'capabilities': {'launch_owner': 'Codex session'}},
        'watchdogs': [], 'integrations': [],
    }


def task(key, role='CODE', status='RUNNING', stage='IMPLEMENTATION', mission_id='fixture-native'):
    return {'id': key, 'key': key, 'mission_id': mission_id, 'role': role,
            'status': status, 'stage': stage, 'title': 'Fixture task ' + key,
            'payload': {}, 'dependencies': [], 'attempt': 1, 'max_attempts': 2}


def dispatch(key, role='CODE', stage='IMPLEMENTATION', handle='fixture-host-handle', **fields):
    return {'dispatch_id': 'dispatch-' + key, 'mission_id': 'fixture-native', 'task_id': key,
            'task_key': key, 'role': role, 'stage': stage, 'native_agent_id': handle,
            'status': 'ATTACHED', 'model': 'UNKNOWN', 'reasoning_effort': 'UNKNOWN',
            'usage': 'UNKNOWN', 'host_liveness': 'UNKNOWN',
            'route': {'profile': 'standard', 'requested_model': 'requested-fixture-model',
                      'requested_reasoning_effort': 'high', 'reason': 'fixture routing reason'},
            'context': {'goal': 'scoped fixture context'}, **fields}


class NativeUIContracts(unittest.TestCase):
    def execute(self, snapshot, scenario):
        if not NODE:
            self.skipTest('Node.js is required for JavaScript UI engineering contracts')
        script = HARNESS.replace('INITIAL_SNAPSHOT', json.dumps(snapshot)).replace(
            'APP_SOURCE', json.dumps((STATIC / 'app.js').read_text())).replace('TEST_SCENARIO', scenario)
        result = subprocess.run([NODE, '-'], input=script, text=True, capture_output=True,
                                timeout=20, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('native UI contract verified', result.stdout)

    def test_markup_keeps_native_and_legacy_modes(self):
        html = (STATIC / 'index.html').read_text()
        self.assertLess(html.index('value="codex_native"'), html.index('value="audit"'))
        for value in ('audit', 'development'):
            self.assertIn(f'value="{value}"', html)
        self.assertIn('id="session-instruction"', html)
        self.assertIn('ASTRA · Mission control', html)
        self.assertNotIn('onclick=', html)

    def test_empty_state_has_no_invented_agents_or_metadata(self):
        snapshot = native_snapshot()
        snapshot['missions'] = []
        snapshot['native_control']['coordinators'] = []
        self.execute(snapshot, r"""
          assert.match(text(), /ASTRA/); assert.match(text(), /NO MISSION/);
          assert.match(text(), /No native agents attached/); assert.match(text(), /Budget telemetry UNKNOWN/);
          assert.equal(all('.native-agent').length, 0); assert.equal(all('.native-connection').length, 0);
          assert.doesNotMatch(text(), /optional-fixture-model|ANDROID|Online|Offline/);
          assert.equal(find('#nav-agent-count').textContent, '0');
          assert.equal(find('#launch-button').disabled, true);
          assert.equal(find('#goal').disabled, true);
        """)

    def test_only_attached_handles_become_cards_and_provenance_links(self):
        snapshot = native_snapshot()
        snapshot['tasks'] = [task('code'), task('waiting', role='RESEARCH', status='WAITING')]
        snapshot['tasks'][0]['title'] = '<img src=x onerror=alert(1)> fixture input'
        snapshot['native_control']['dispatches'] = [dispatch('code'), dispatch('waiting', role='RESEARCH', handle=None, status='CLAIMED'),
            dispatch('foreign', role='SECURITY', mission_id='other-mission')]
        self.execute(snapshot, r"""
          assert.equal(all('.native-agent').length, 1); assert.equal(all('.native-connection').length, 1);
          const wire = find('.native-connection'); assert.equal(wire.dataset.origin, 'native_dispatch');
          assert.equal(wire.dataset.target, 'fixture-host-handle'); assert.equal(wire.dataset.dispatchId, 'dispatch-code');
          assert.match(text(), /<img src=x onerror=alert\(1\)> fixture input/);
          assert.equal(all('img').length, 0); assert.doesNotMatch(text(), /optional-fixture-model|foreign/);
          assert.match(find('.native-agent').textContent, /RUNNING/);
          await fire(find('.native-agent'), 'click');
          assert.match(dialog(), /fixture routing reason/); assert.match(dialog(), /scoped fixture context/);
          assert.match(dialog(), /UNKNOWN \/ UNKNOWN \/ standard/);
          assert.match(dialog(), /host liveness UNKNOWN/);
        """)

    def test_planning_handle_is_distinct_from_astra_and_final_qa_is_distinct(self):
        snapshot = native_snapshot()
        snapshot['tasks'] = [task('plan', role='ORCHESTRATOR', stage='PLAN', status='DONE'),
                             task('qa', role='QA', stage='QA'), task('final', role='QA', stage='FINAL_QA')]
        snapshot['native_control']['dispatches'] = [
            dispatch('plan', role='ORCHESTRATOR', stage='PLAN', handle='fixture-plan-handle', model='fixture-planning-model'),
            dispatch('qa', role='QA', stage='QA', handle='fixture-qa-handle'),
            dispatch('final', role='QA', stage='FINAL_QA', handle='fixture-final-handle')]
        self.execute(snapshot, r"""
          assert.equal(all('.native-agent').length, 2); assert.equal(all('.native-connection').length, 2);
          assert.match(text(), /FINAL QA/); assert.equal(find('#nav-agent-count').textContent, '3');
          assert.doesNotMatch(find('.astra-core').textContent, /fixture-planning-model|fixture-plan-handle/);
          await fire(find('.astra-core'), 'click'); assert.match(dialog(), /Native session identity\/root/);
          assert.match(dialog(), /Delegated planning task history/); assert.match(dialog(), /fixture-plan-handle/);
          assert.match(dialog(), /distinct native sessions/); assert.doesNotMatch(dialog(), /fixture-planning-model/);
          await fire(all('.task-card').find(x => x.textContent.includes('fixture-plan-handle')), 'click');
          assert.match(dialog(), /DELEGATED PLANNER/); assert.match(dialog(), /fixture-planning-model/);
          await view('agents'); assert.match(text(), /DELEGATED PLANNER/);
        """)

    def test_internal_budget_keeps_reported_reserved_unknown_and_quota_separate(self):
        snapshot = native_snapshot()
        snapshot['watchdogs'] = [{'mission_id': 'fixture-native', 'external_subscription_quota': 'UNKNOWN',
            'resources': {'model_calls': {'budget': 2, 'consumed_reported': 1, 'accounted': 1,
                'remaining_known': 1, 'reserve': 0, 'usage_status': 'KNOWN'},
                'total_tokens': {'budget': 10000, 'consumed_reported': 0, 'accounted': 500,
                'remaining_known': None, 'remaining_after_reservations': 9500,
                'reserve': 100, 'usage_status': 'UNKNOWN'}}}]
        self.execute(snapshot, r"""
          const table = find('.budget-table'); assert.match(table.textContent, /Call reservationsUsage KNOWN/);
          const total = all('tr').find(x => x.dataset.resource === 'total_tokens');
          assert.match(total.textContent, /Usage UNKNOWN/); assert.match(total.textContent, /UNKNOWN/);
          assert.equal(total.children[4].textContent, 'UNKNOWN');
          assert.equal(total.children[3].textContent, '500');
          assert.match(text(), /External subscription allowanceUNKNOWN/); assert.doesNotMatch(table.textContent, /%/);
          assert.match(text(), /Internal budgets do not measure the Codex subscription limit/);
        """)

    def test_effective_native_metadata_is_used_without_optional_provider_fallback(self):
        snapshot = native_snapshot()
        item = dispatch('reported', model=None, reasoning_effort=None)
        item['metadata'] = {'effective_model': 'host-reported-fixture-model',
                            'effective_reasoning_effort': 'host-reported-fixture-effort'}
        snapshot['native_control']['dispatches'] = [item]
        self.execute(snapshot, r"""
          assert.match(find('.native-agent').textContent, /host-reported-fixture-model/);
          assert.match(find('.native-agent').textContent, /host-reported-fixture-effort/);
          assert.doesNotMatch(find('.native-agent').textContent, /requested-fixture-model|optional-fixture-model/);
          assert.doesNotMatch(find('.astra-core').textContent, /host-reported-fixture-model/);
          assert.match(find('#model-availability').textContent, /effective model UNKNOWN/);
        """)

    def test_paused_native_controls_cannot_call_legacy_runner(self):
        snapshot = native_snapshot('PAUSED_LIMIT')
        snapshot['tasks'] = [task('paused', status='PAUSED_LIMIT')]
        snapshot['events'] = [{'mission_id': 'fixture-native', 'type': 'limit_pause', 'message': 'fixture pause',
            'timestamp': '2026-10-08T10:00:00Z', 'data': {'reason': 'Fixture configured budget exceeded',
            'resume_condition': 'Fixture increase internal budget and resume the SAME mission'}}]
        self.execute(snapshot, r"""
          assert.match(text(), /PAUSED_LIMIT · internal mission budget/);
          assert.match(text(), /Fixture increase internal budget and resume the SAME mission/);
          assert.equal(find('#resume-button').disabled, true); assert.equal(find('#stop-button').disabled, true);
          await fire(find('#resume-button'), 'click'); await fire(find('#stop-button'), 'click');
          find('#goal').value = 'fixture disallowed browser launch'; await fire(find('#mission-form'), 'submit');
          assert.equal(requests.filter(x => x.method === 'POST').length, 0);
          assert.match(find('#error-banner').textContent, /current Codex session/);
          await view('memory'); assert.match(text(), /Resume the same mission/); assert.match(text(), /PAUSED_LIMIT/);
        """)

    def test_task_lanes_preserve_all_required_states_and_final_qa(self):
        snapshot = native_snapshot()
        statuses = ['RUNNING', 'WAITING', 'REVIEW', 'DONE', 'BLOCKED', 'PAUSED_LIMIT', 'PAUSED', 'UNCERTAIN']
        snapshot['tasks'] = [task('state-' + status, status=status) for status in statuses]
        snapshot['tasks'].append(task('final-qa', role='QA', stage='FINAL_QA', status='WAITING'))
        self.execute(snapshot, r"""
          await view('tasks');
          for (const status of ['RUNNING','WAITING','REVIEW','DONE','BLOCKED','PAUSED_LIMIT','PAUSED','UNCERTAIN']) {
            assert.ok(all('.lane').some(x => x.textContent.includes(status) && x.textContent.includes('Fixture task state-' + status)));
          }
          assert.equal(all('.task-card').length, 9); assert.match(text(), /FINAL QA/);
        """)

    def test_memory_lifecycle_system_and_history_use_recorded_state(self):
        snapshot = native_snapshot('BLOCKED')
        snapshot['tasks'] = [task('final-qa', role='QA', stage='FINAL_QA', status='BLOCKED')]
        snapshot['tasks'][0]['error'] = 'Fixture source drift blocks completion'
        snapshot['checkpoints'] = [{'id': 'checkpoint-fixture', 'mission_id': 'fixture-native',
            'reason': 'Fixture safe resume checkpoint', 'created_at': '2026-10-08T10:01:00Z',
            'snapshot': {'status': 'BLOCKED', 'source_sha': 'fixture-sha'}}]
        snapshot['decisions'] = [{'id': 'fixture-decision', 'mission_id': 'fixture-native',
            'kind': 'fixture decision kind', 'data': {'reason': 'fixture decision evidence'}}]
        snapshot['events'] = [{'mission_id': 'fixture-native', 'type': 'native_attached', 'source': 'ASTRA',
            'target': 'QA', 'message': 'Fixture real-shape recorded event', 'task_id': 'final-qa',
            'timestamp': '2026-10-08T10:00:00Z', 'data': {'native_agent_id': 'fixture-qa'}}]
        self.execute(snapshot, r"""
          assert.match(text(), /Fixture source drift blocks completion/);
          assert.match(text(), /Fixture safe resume checkpoint/); assert.match(text(), /Fixture real-shape recorded event/);
          const final = all('.lifecycle-step').find(x => x.dataset.stage === 'FINAL_QA');
          assert.match(final.textContent, /BLOCKED/); assert.doesNotMatch(final.textContent, /DONE/);
          await view('memory'); assert.match(text(), /fixture decision kind/); assert.match(text(), /fixture decision evidence/);
          await view('integrations'); assert.match(text(), /Execution boundary/); assert.match(text(), /State APIREACHABLE/);
          assert.match(text(), /Effective modelUNKNOWN/); assert.match(text(), /Host livenessUNKNOWN/);
          await view('history'); assert.match(text(), /Fixture real-shape recorded event/);
        """)

    def test_mission_selection_scopes_native_handles_and_budget(self):
        snapshot = native_snapshot()
        snapshot['missions'].append({'id': 'other-mission', 'mode': 'codex_native', 'goal': 'Other fixture mission', 'status': 'DONE', 'stage': 'FINAL_QA'})
        snapshot['native_control']['dispatches'] = [dispatch('first', handle='first-fixture-handle'),
            dispatch('other', handle='other-fixture-handle', mission_id='other-mission')]
        self.execute(snapshot, r"""
          assert.match(text(), /first-fixture-handle/); assert.doesNotMatch(text(), /other-fixture-handle/);
          find('.native-network-scroll').scrollTop = 123; find('.native-network-scroll').scrollLeft = 40;
          interval(); await settle(); assert.equal(find('.native-network-scroll').scrollTop, 123);
          find('#mission-select').value = 'other-mission'; await fire(find('#mission-select'), 'change');
          assert.match(text(), /other-fixture-handle/); assert.doesNotMatch(text(), /first-fixture-handle/);
          assert.match(text(), /Other fixture mission/); assert.equal(find('#nav-agent-count').textContent, '1');
          assert.equal(find('.native-network-scroll').scrollTop, 0);
        """)

    def test_legacy_audit_remains_selectable_and_runs_through_existing_api(self):
        snapshot = native_snapshot('READY')
        snapshot['missions'][0]['mode'] = 'audit'
        snapshot['native_control']['coordinators'] = []
        snapshot['tasks'] = [task('legacy')]
        self.execute(snapshot, r"""
          assert.ok(find('.network-panel')); assert.equal(find('.native-network'), null);
          find('#mission-mode').value = 'audit'; await fire(find('#mission-mode'), 'change');
          assert.equal(find('#goal').disabled, false); assert.equal(find('#launch-button').disabled, false);
          find('#goal').value = 'Audit labelled engineering fixture'; await fire(find('#mission-form'), 'submit');
          assert.ok(requests.some(x => x.path === '/api/missions' && x.body.mode === 'audit'));
          assert.ok(requests.some(x => x.path === '/api/missions/fixture-native/run'));
          await view('agents'); assert.match(text(), /ANDROID/);
        """)

    def test_legacy_development_repair_history_and_provider_are_preserved(self):
        snapshot = native_snapshot('BLOCKED')
        snapshot['missions'][0]['mode'] = 'development'
        snapshot['native_control']['coordinators'] = []
        snapshot['tasks'] = [task('code', status='DONE'), task('qa', role='QA', status='FAILED', stage='QA')]
        snapshot['tasks'][0]['key'] = 'dev_code_r0'
        snapshot['tasks'][1]['key'] = 'dev_qa_r0'
        self.execute(snapshot, r"""
          assert.match(text(), /Development verification/); assert.match(text(), /QAFAILED/);
          find('#mission-mode').value = 'development'; await fire(find('#mission-mode'), 'change');
          assert.match(find('#model-availability').textContent, /optional-fixture-model/);
          await view('tasks'); assert.equal(all('.task-card').length, 2);
          await fire(all('.task-card')[1], 'click'); assert.match(dialog(), /Execution backend \/ model/);
        """)

    def test_disconnect_marks_snapshot_stale_without_inventing_host_health(self):
        snapshot = native_snapshot()
        snapshot['native_control']['dispatches'] = [dispatch('attached')]
        self.execute(snapshot, r"""
          failState = true; interval(); await settle();
          assert.match(find('#sync-label').textContent, /displayed data may be stale/);
          assert.match(find('#connection-text').textContent, /Runtime disconnected/);
          assert.equal(find('#launch-button').disabled, true); assert.match(text(), /host liveness UNKNOWN/);
          failState = false; interval(); await settle(); assert.equal(find('#error-banner').hidden, true);
        """)


if __name__ == '__main__':
    program = unittest.main(exit=False)
    if not program.result.wasSuccessful() or program.result.skipped:
        raise SystemExit(1)
    print('NATIVE_UI_ENGINEERING_VERIFIED')

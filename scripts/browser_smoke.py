"""Browser → HTTP API → SQLite acceptance; no seeded operational events.

Optional --development-evidence loads the real contract acceptance run's database.
Its backend remains labelled contract-test-double; screenshots are not live AI proof.
Requires Playwright/Chromium and a host that permits loopback sockets.
"""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from playwright.sync_api import sync_playwright, expect
from orchestrator.agent_runtime import OfflineProvider
from orchestrator.engine import Engine
from orchestrator.server import make_server


@contextmanager
def running_server(engine):
    server = make_server(engine, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def audit_and_offline(page, out):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / 'fixture'
        root.mkdir()
        (root / 'README.md').write_text('# Browser acceptance fixture\n')
        (root / 'sample.py').write_text('def add(a, b):\n    return a + b\n')
        engine = Engine(root, Path(temp) / 'state', agent_provider=OfflineProvider())
        try:
            with running_server(engine) as url:
                page.goto(url)
                expect(page.locator('#connection-text')).to_contain_text('Runtime connected')
                assert page.locator('.connection-line').count() == 0, 'Empty mission must not invent relationships'
                page.screenshot(path=str(out / 'overview-empty.png'), full_page=True)
                # Canonical default is session-owned native; this regression explicitly exercises legacy audit.
                page.select_option('#mission-mode', 'audit')
                page.fill('#goal', 'Audit repository and generate a report')
                page.click('#launch-button')
                expect(page.locator('#mission-status')).to_contain_text('CLOSED', timeout=30000)
                state = engine.snapshot()
                assert len(state['missions']) == 1 and state['missions'][0]['status'] == 'CLOSED'
                assert len(state['evidence']) >= 10
                page.screenshot(path=str(out / 'overview-completed.png'), full_page=True)
                for view in ('agents', 'tasks', 'memory', 'integrations', 'history'):
                    page.click(f'[data-view="{view}"]')
                    page.screenshot(path=str(out / (view + '.png')), full_page=True)
                page.click('[data-view="agents"]')
                page.locator('.agent-tile').first.click()
                expect(page.locator('#detail-dialog')).to_be_visible()
                page.keyboard.press('Escape')
                page.click('[data-view="overview"]')
                page.set_viewport_size({'width': 390, 'height': 844})
                page.screenshot(path=str(out / 'mobile.png'), full_page=True)
                bounds = page.locator('.network-panel').bounding_box()
                assert bounds and bounds['x'] + bounds['width'] <= 391, 'Network panel overflows mobile viewport'
                page.set_viewport_size({'width': 1600, 'height': 1120})

                page.select_option('#mission-mode', 'development')
                expect(page.locator('#model-availability')).to_contain_text('Offline')
                page.fill('#goal', 'Add a tested backward-compatible feature to this repository')
                page.click('#launch-button')
                expect(page.locator('#mission-status')).to_contain_text('BLOCKED', timeout=15000)
                offline = next(m for m in engine.snapshot()['missions'] if m['mode'] == 'development')
                offline_tasks = engine.store.tasks(offline['id'])
                assert all(task['attempt'] == 0 for task in offline_tasks), 'Offline provider must not invent execution'
                assert (root / 'sample.py').read_text() == 'def add(a, b):\n    return a + b\n'
                page.screenshot(path=str(out / 'development-offline.png'), full_page=True)
                page.locator('.agent-node[aria-label^="CODE:"]').click()
                expect(page.locator('#detail-dialog')).to_contain_text('Allowed tools')
                expect(page.locator('#detail-dialog')).to_contain_text('Specialist contract')
                expect(page.locator('#detail-dialog')).to_contain_text('write_file')
                page.screenshot(path=str(out / 'development-offline-code.png'), full_page=True)
                page.keyboard.press('Escape')
                page.click('[data-view="history"]')
                expect(page.locator('#view-content')).to_contain_text('No configured callable model backend')
        finally:
            engine.close()


def development_history(page, out, evidence):
    from scripts.development_acceptance import ContractTestProvider
    report = json.loads((evidence / 'acceptance-report.json').read_text())
    assert report['mode'] == 'contract_test', 'This evidence viewer is explicitly for contract-test artifacts'
    # No execution is requested here: the browser reads the acceptance run's
    # persisted attempts, model/tool events and repaired source through /api/state.
    engine = Engine(evidence / 'repository', evidence / 'state', agent_provider=ContractTestProvider())
    try:
        snapshot = engine.snapshot()
        mission = next(m for m in snapshot['missions'] if m['mode'] == 'development')
        events = [event for event in snapshot['events'] if event['mission_id'] == mission['id']]
        assert mission['status'] == 'CLOSED', mission
        for kind in ('model_requested', 'model_result', 'tool_call', 'review_rejected', 'repair_scheduled'):
            assert any(event['type'] == kind for event in events), kind
        attempts_before = snapshot['attempts']
        with running_server(engine) as url:
            page.goto(url)
            expect(page.locator('#mission-status')).to_contain_text('CLOSED')
            page.select_option('#mission-mode', 'development')
            expect(page.locator('#model-availability')).to_contain_text('contract-test-double')
            expect(page.locator('.repair-strip')).to_contain_text('scheduled repairs')
            expect(page.locator('.stats-row')).to_contain_text('11 / 11')
            expect(page.locator('.stats-row')).to_contain_text('4 historical revisions retained')
            assert page.locator('.connection-line').count() > 0
            edges = page.locator('.connection-line').evaluate_all('(nodes) => nodes.map(n => ({source:n.dataset.source, target:n.dataset.target}))')
            real_relations = set()
            by_id = {t['id']:t for t in snapshot['tasks']}
            for task in snapshot['tasks']:
                for dependency in task['dependencies']:
                    real_relations.add(frozenset((by_id[dependency]['role'],task['role'])))
            for event in events:
                real_relations.add(frozenset((event['source'],event['target'])))
            assert all(frozenset((e['source'],e['target'])) in real_relations for e in edges), 'Unbacked visual edge'
            expect(page.locator('.repair-round')).to_have_count(2)
            expect(page.locator('.repair-reviewers')).to_have_count(2)
            expect(page.locator('.repair-flow')).to_contain_text('REJECTED')
            expect(page.locator('.repair-flow')).to_contain_text('PASS')
            page.screenshot(path=str(out / 'development-contract-overview.png'), full_page=True)
            for label,width,height in [('notebook',1280,800),('tablet',820,1180),('phone',390,844)]:
                page.set_viewport_size({'width':width,'height':height})
                page.locator('[data-focus-role=ORCHESTRATOR]').click()
                page.wait_for_function('''() => { const c=document.querySelector('.agent-node.central').getBoundingClientRect(); const p=document.querySelector('.network-panel').getBoundingClientRect(); return c.left>=p.left-1 && c.right<=p.right+1; }''',timeout=5000)
                central=page.locator('.agent-node.central').bounding_box()
                panel=page.locator('.network-panel').bounding_box()
                assert central and panel and central['x']>=panel['x']-1 and central['x']+central['width']<=panel['x']+panel['width']+1, f'{label}: central node not focused'
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1'), f'{label}: page overflow'
                page.screenshot(path=str(out / f'development-contract-{label}.png'),full_page=True)
            page.set_viewport_size({'width':1600,'height':1120})
            page.locator('.agent-node[aria-label^="CODE:"]').click()
            expect(page.locator('#detail-dialog')).to_contain_text('contract-test-double')
            expect(page.locator('#detail-dialog')).to_contain_text('Repair round 1')
            page.screenshot(path=str(out / 'development-contract-code.png'), full_page=True)
            page.locator('#detail-dialog .detail-task .small-button').first.click()
            expect(page.locator('#detail-dialog')).to_contain_text('Model, tool & review history')
            expect(page.locator('#detail-dialog')).to_contain_text('write_file')
            expect(page.locator('#detail-dialog')).to_contain_text('model_requested')
            page.screenshot(path=str(out / 'development-contract-task.png'), full_page=True)
            page.keyboard.press('Escape')
            page.click('[data-view="history"]')
            expect(page.locator('#view-content')).to_contain_text('repair_scheduled')
            expect(page.locator('#view-content')).to_contain_text('tool_call')
            page.screenshot(path=str(out / 'development-contract-history.png'), full_page=True)
            page.click('[data-view="tasks"]')
            expect(page.locator('#view-content')).to_contain_text('Repair round 1')
            page.screenshot(path=str(out / 'development-contract-tasks.png'), full_page=True)
        assert engine.snapshot()['attempts'] == attempts_before, 'Viewing dashboard replayed persisted work'
    finally:
        engine.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--development-evidence', type=Path)
    args = parser.parse_args()
    out = Path('test-results')
    out.mkdir(exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page(viewport={'width': 1600, 'height': 1120}, device_scale_factor=1)
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        audit_and_offline(page, out)
        if args.development_evidence:
            development_history(page, out, args.development_evidence.resolve())
        assert not errors, errors
        browser.close()
    print('BROWSER_ACCEPTANCE_PASS: audit CLOSED, development Offline/BLOCKED, six sections, inspector, mobile, no JS errors')
    if args.development_evidence:
        print('DEVELOPMENT_BROWSER_CONTRACT_PASS: actual persisted repair/model/tool events; NOT live AI acceptance')


if __name__ == '__main__':
    main()

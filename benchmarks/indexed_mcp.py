"""Measure real indexed MCP search and mixed-batch loading using an installed CLI.

Run from the project root: python benchmarks/indexed_mcp.py --cli /path/to/venv/bin/osm
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

QUERIES = ('CSS', 'SwiftUI', 'Playwright', 'PostgreSQL', 'accessibility audit', 'CSS, SwiftUI, Playwright, PostgreSQL')
LOAD_CASES = {
    'mattpocock/skills/tdd': None,
    'wshobson/agents/python-testing-patterns': None,
    'squirrelscan/skills/accessibility-audit': 'security_rejected',
    'microsoft/playwright-cli/playwright-cli': None,
    'currents-dev/playwright-best-practices-skill/playwright-best-practices': 'package_quota',
}
# Observe response bodies and requests already counted by the installed loader,
# without changing the MCP result or fetching anything a second time.
_TRACE = '''
import json, runpy, sys
from urllib.parse import urlsplit
from openskillmapper.discovery import _Network
original = _Network.get
def measure(self, url, limit, **kwargs):
    n, b = self.requests, self.bytes
    try:
        return original(self, url, limit, **kwargs)
    finally:
        print(json.dumps({'requests': self.requests - n, 'response_bytes': self.bytes - b,
                          'path': urlsplit(url).path}), file=sys.stderr)
_Network.get = measure
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
'''


@contextmanager
def connect(cli, cache, *, offline=False, trace=None, cli_python=None):
    cmd = [cli, 'mcp', '--db', str(cache / 'catalog.db'), '--cache-dir', str(cache)]
    if trace is not None:
        if cli_python is None:
            raise ValueError('load tracing needs the installed CLI interpreter')
        cmd[:0] = [cli_python, '-c', _TRACE]
    if offline:
        cmd.append('--offline')
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=trace, text=True) as process:
        stdin, stdout = process.stdin, process.stdout
        assert stdin is not None and stdout is not None
        counter = 0

        def exchange(method, params):
            nonlocal counter
            counter += 1
            stdin.write(json.dumps({'jsonrpc': '2.0', 'id': counter, 'method': method, 'params': params}) + '\n')
            stdin.flush()
            line = stdout.readline()
            if not line:
                raise RuntimeError('MCP server closed without a response')
            reply = json.loads(line)
            if reply.get('id') != counter or 'error' in reply:
                raise RuntimeError(f'Unexpected MCP response: {reply}')
            return reply['result']

        exchange('initialize', {'protocolVersion': '2025-03-26'})
        stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        stdin.flush()

        def call(name, arguments):
            start = perf_counter()
            reply = exchange('tools/call', {'name': name, 'arguments': arguments})
            elapsed = round(1000 * (perf_counter() - start), 3)
            data = json.loads(reply['content'][0]['text'])
            if reply['isError']:
                raise RuntimeError(f'MCP tool {name} failed: {data}')
            return elapsed, data

        try:
            yield call
        finally:
            stdin.close()
            if process.wait(timeout=10) != 0:
                raise RuntimeError('MCP process exited unsuccessfully')


def measure_repository(cli, cli_python):
    repo = 'earthtojake/text-to-cad'
    expected = {'cad', 'engineering-drawing', 'fea', 'pcb', 'print3d', 'render', 'robot-simulation', 'sendcutsend'}
    drawing = f'{repo}/engineering-drawing'
    params = {'query': repo, 'limit': 20}
    with TemporaryDirectory(prefix='osm-repo-') as temp:
        cache = Path(temp)
        with (cache / 'trace').open('w+', encoding='utf-8') as trace:
            with connect(cli, cache, trace=trace, cli_python=cli_python) as call:
                elapsed, result = call('load_skills', {'skill_ids': [f'{repo}/cad']})
            trace.seek(0)
            observations = [json.loads(line) for line in trace]
        net = {key: sum(row[key] for row in observations) for key in ('requests', 'response_bytes')}
        assert not result['loaded_skills'] and result['failed'][0]['error_code'] == 'package_quota', result['failed']
        assert net['requests'] == 3 and net['response_bytes'] > 0  # Repo, head and tree; no blobs.
        with connect(cli, cache, offline=True) as call:
            search_ms, catalog = call('search_skills', params)
            assert {item['skill_id'] for item in catalog['results']} == {f'{repo}/{name}' for name in expected}
            assert all(item['skill_path'] == f"skills/{item['name']}/SKILL.md" for item in catalog['results'])
            assert {item['verification'] for item in catalog['results']} == {'rejected_at_revision', 'unverified'}
            assert catalog['network'] == {'requests': 0, 'response_bytes': 0, 'cache_hits': 0}
        with connect(cli, cache) as call:
            _, verified = call('load_skills', {'skill_ids': [drawing]})
            assert not verified['failed'], verified['failed']
        with connect(cli, cache, offline=True) as call:
            _, after = call('search_skills', params)
            _, replay = call('load_skills', {'skill_ids': [drawing]})
            assert replay == verified
            statuses = {item['skill_id']: item['verification'] for item in after['results']}
            assert statuses == {**dict.fromkeys((f'{repo}/{name}' for name in expected), 'unverified'),
                                drawing: 'verified_at_revision', f'{repo}/cad': 'rejected_at_revision'}
    return {'discovery_ms': elapsed, 'discovery_network': net, 'offline_search_ms': search_ms,
            'offline_search_network': catalog['network'], 'statuses': statuses,
            'pinned_revision': verified['loaded_skills'][0]['pinned_revision']}


def measure_enrichment(cli, cli_python):
    repo = 'earthtojake/text-to-cad'
    target = f'{repo}/render'
    args = {'query': target, 'limit': 3}
    with TemporaryDirectory(prefix='osm-enrich-') as temp:
        cache = Path(temp)
        with connect(cli, cache) as call:
            _, seed = call('load_skills', {'skill_ids': [f'{repo}/engineering-drawing']})
            assert not seed['failed'], seed
        with (cache / 'trace').open('w+', encoding='utf-8') as trace:
            with connect(cli, cache, trace=trace, cli_python=cli_python) as call:
                cold_ms, cold = call('search_skills', args)
            trace.seek(0)
            sent = [row['path'] for line in trace if (row := json.loads(line))['requests']]
        first = cold['results'][0]
        assert first['skill_id'] == target and first['verification'] == 'unverified', cold
        assert first['description'] and first['token_estimate'] > 0 and first['stars'] > 0
        assert first['repository_pushed_at'] and 'declared_license' in first
        assert f'/repos/{repo}/contents/skills/render/SKILL.md' in sent
        assert all('/git/' not in path and '/branches/' not in path for path in sent), sent
        with connect(cli, cache) as call:
            warm_ms, warm = call('search_skills', args)
            assert warm['results'] == cold['results']
            assert warm['network']['requests'] == warm['network']['response_bytes'] == 0
        with connect(cli, cache, offline=True) as call:
            _, offline = call('search_skills', args)
            assert offline['results'][0]['description'] == first['description']
            assert offline['results'][0]['verification'] == first['verification']
    return {'top': first, 'cold_ms': cold_ms, 'cold_network': cold['network'], 'requests': sent,
            'warm_ms': warm_ms, 'warm_network': warm['network']}


def measure(args):
    measurements = {query: [] for query in QUERIES}
    for _ in range(args.samples):
        for query in QUERIES:
            with TemporaryDirectory(prefix='osm-search-') as temp, connect(args.cli, Path(temp)) as call:
                params = {'query': query, 'limit': 5}
                cold_ms, cold = call('search_skills', params)
                warm_ms, warm = call('search_skills', params)
                if cold['errors'] or warm['errors'] or warm['results'] != cold['results'] or not cold['results']:
                    raise RuntimeError(f'Unsuccessful live search for {query}: {cold["errors"]}; {warm["errors"]}')
                assert warm['network']['requests'] == warm['network']['response_bytes'] == 0
                measurements[query].append({
                    'cold_ms': cold_ms, 'warm_ms': warm_ms, 'cold_network': cold['network'],
                    'warm_network': warm['network'], 'ids': [item['skill_id'] for item in cold['results']],
                    'descriptions_available': sum(item['description'] is not None for item in cold['results']),
                    'token_estimates_available': sum(item['token_estimate'] is not None for item in cold['results']),
                })
    success = [sid for sid, error in LOAD_CASES.items() if error is None]
    cli_python = str(Path(args.cli).absolute().with_name('python'))
    with TemporaryDirectory(prefix='osm-load-') as temp:
        cache = Path(temp)

        def load(label, ids, *, offline=False):
            with (cache / label).open('w+', encoding='utf-8') as trace:
                with connect(args.cli, cache, offline=offline, trace=trace, cli_python=cli_python) as call:
                    elapsed, result = call('load_skills', {'skill_ids': ids})
                trace.seek(0)
                observations = [json.loads(line) for line in trace]
            return elapsed, result, {key: sum(row[key] for row in observations)
                                     for key in ('requests', 'response_bytes')}

        load_ms, cold, load_net = load('cold', list(LOAD_CASES))
        warm_ms, warm, warm_net = load('warm', success)
        replay_ms, replay, replay_net = load('offline', success, offline=True)
        expected = {sid: error for sid, error in LOAD_CASES.items() if error is not None}
        if ([entry['skill_id'] for entry in cold['loaded_skills']] != success
                or {entry['skill_id']: entry['error_code'] for entry in cold['failed']} != expected):
            raise RuntimeError(f'Unexpected live batch: {cold["failed"]}')
        assert all(entry['reason'] for entry in cold['failed'])
        assert load_net['requests'] > 0 and load_net['response_bytes'] > 0
        for repeated, net in ((warm, warm_net), (replay, replay_net)):
            assert repeated['loaded_skills'] == cold['loaded_skills'] and not repeated['failed']
            assert net == {'requests': 0, 'response_bytes': 0}
    with TemporaryDirectory(prefix='osm-growth-') as temp:
        cache = Path(temp)
        params = {'query': 'tdd, python-testing-patterns', 'limit': 1}
        candidate, seed = 'mattpocock/skills/tdd', 'wshobson/agents/python-testing-patterns'
        with connect(args.cli, cache) as call:
            baseline_ms, baseline = call('search_skills', params)
            assert baseline['results'][0]['skill_id'] == candidate
            assert baseline['results'][0]['verification'] == 'unverified'
            _, seeded = call('load_skills', {'skill_ids': [seed]})
            assert seeded['loaded_skills'][0]['license'] == 'MIT'
            growth_ms, growth = call('search_skills', params)
            assert growth['results'][0]['skill_id'] == candidate
            assert growth['results'][0]['verification'] == 'verified_at_revision'
            assert growth['network']['requests'] > 0
            assert growth['network']['response_bytes'] > 0
            growth_warm_ms, growth_warm = call('search_skills', params)
            assert growth_warm['results'] == growth['results']
            assert growth_warm['network']['requests'] == growth_warm['network']['response_bytes'] == 0
        with connect(args.cli, cache, offline=True) as call:
            _, stored = call('load_skills', {'skill_ids': [candidate]})
            assert stored['loaded_skills'][0]['pinned_revision'] == growth['results'][0]['pinned_revision']
    return {
        'growth': {'baseline_ms': baseline_ms, 'baseline_network': baseline['network'],
                   'growth_ms': growth_ms, 'growth_network': growth['network'],
                   'warm_ms': growth_warm_ms, 'warm_network': growth_warm['network'],
                   'candidate': growth['results'][0], 'seed_revision': seeded['loaded_skills'][0]['pinned_revision']},
        'search': {query: {'median_cold_ms': median(row['cold_ms'] for row in rows),
                           'median_warm_ms': median(row['warm_ms'] for row in rows), 'runs': rows}
                   for query, rows in measurements.items()},
        'load': {'cold_ms': load_ms, 'warm_ms': warm_ms, 'offline_replay_ms': replay_ms,
                 'cold_network': load_net, 'warm_network': warm_net, 'offline_network': replay_net,
                 'verified': [{key: item[key] for key in ('skill_id', 'pinned_revision', 'skill_md_sha256', 'total_chars')}
                              for item in cold['loaded_skills']], 'rejected': cold['failed']},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', required=True, help="Path to a venv's installed osm CLI (alongside python)")
    parser.add_argument('--samples', type=int, default=3, choices=range(1, 11))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--repository-only', action='store_true', help='Run only the live text-to-cad catalog check')
    modes.add_argument('--enrichment-only', action='store_true', help='Run only the cold/warm metadata and ranking check')
    args = parser.parse_args()
    cli_python = str(Path(args.cli).absolute().with_name('python'))
    summary = {}
    if not args.repository_only:
        summary['enrichment'] = measure_enrichment(args.cli, cli_python)
    if not args.enrichment_only:
        summary['repository_discovery'] = measure_repository(args.cli, cli_python)
    if not (args.repository_only or args.enrichment_only):
        summary.update(measure(args))
    print(json.dumps(summary, indent=2))

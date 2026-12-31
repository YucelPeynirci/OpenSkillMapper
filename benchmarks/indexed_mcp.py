"""Measure real indexed MCP search and mixed-batch loading using an installed CLI.

Run from the project root: python benchmarks/indexed_mcp.py --cli /path/to/osm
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
@contextmanager
def connect(cli, cache, *, offline=False):
    cmd = [cli, 'mcp', '--db', str(cache / 'catalog.db'), '--cache-dir', str(cache)]
    if offline:
        cmd.append('--offline')
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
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


def measure_repository(cli):
    repo = 'earthtojake/text-to-cad'
    expected = {'cad', 'engineering-drawing', 'fea', 'pcb', 'print3d', 'render', 'robot-simulation', 'sendcutsend'}
    drawing = f'{repo}/engineering-drawing'
    params = {'query': repo, 'limit': 20}
    with TemporaryDirectory(prefix='osm-repo-') as temp:
        cache = Path(temp)
        with connect(cli, cache) as call:
            elapsed, result = call('load_skills', {'skill_ids': [f'{repo}/cad']})
        assert not result['loaded_skills'] and result['failed'][0]['error_code'] == 'package_quota', result['failed']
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
    return {'discovery_ms': elapsed, 'offline_search_ms': search_ms,
            'offline_search_network': catalog['network'], 'statuses': statuses,
            'pinned_revision': verified['loaded_skills'][0]['pinned_revision']}


def measure_enrichment(cli):
    repo = 'earthtojake/text-to-cad'
    target = f'{repo}/render'
    args = {'query': target, 'limit': 3}
    with TemporaryDirectory(prefix='osm-enrich-') as temp:
        cache = Path(temp)
        with connect(cli, cache) as call:
            _, seed = call('load_skills', {'skill_ids': [f'{repo}/engineering-drawing']})
            assert not seed['failed'], seed
        with connect(cli, cache) as call:
            cold_ms, cold = call('search_skills', args)
        first = cold['results'][0]
        assert first['skill_id'] == target and first['verification'] == 'unverified', cold
        assert first['description'] and first['token_estimate'] > 0 and first['stars'] > 0
        assert first['repository_pushed_at'] and 'declared_license' in first
        with connect(cli, cache) as call:
            warm_ms, warm = call('search_skills', args)
            assert warm['results'] == cold['results']
            assert warm['network']['requests'] == warm['network']['response_bytes'] == 0
        with connect(cli, cache, offline=True) as call:
            _, offline = call('search_skills', args)
            assert offline['results'][0]['description'] == first['description']
            assert offline['results'][0]['verification'] == first['verification']
    return {'top': first, 'cold_ms': cold_ms, 'cold_network': cold['network'],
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
    with TemporaryDirectory(prefix='osm-load-') as temp:
        cache = Path(temp)

        def load(ids, *, offline=False):
            with connect(args.cli, cache, offline=offline) as call:
                return call('load_skills', {'skill_ids': ids})

        load_ms, cold = load(list(LOAD_CASES))
        warm_ms, warm = load(success)
        replay_ms, replay = load(success, offline=True)
        expected = {sid: error for sid, error in LOAD_CASES.items() if error is not None}
        if ([entry['skill_id'] for entry in cold['loaded_skills']] != success
                or {entry['skill_id']: entry['error_code'] for entry in cold['failed']} != expected):
            raise RuntimeError(f'Unexpected live batch: {cold["failed"]}')
        assert all(entry['reason'] for entry in cold['failed'])
        for repeated in (warm, replay):
            assert repeated['loaded_skills'] == cold['loaded_skills'] and not repeated['failed']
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
                 'verified': [{key: item[key] for key in ('skill_id', 'pinned_revision', 'skill_md_sha256', 'total_chars')}
                              for item in cold['loaded_skills']], 'rejected': cold['failed']},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', required=True, help='Path to the installed osm executable')
    parser.add_argument('--samples', type=int, default=3, choices=range(1, 11))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--repository-only', action='store_true', help='Run only the live text-to-cad catalog check')
    modes.add_argument('--enrichment-only', action='store_true', help='Run only the cold/warm metadata and ranking check')
    args = parser.parse_args()
    summary = {}
    if not args.repository_only:
        summary['enrichment'] = measure_enrichment(args.cli)
    if not args.enrichment_only:
        summary['repository_discovery'] = measure_repository(args.cli)
    if not (args.repository_only or args.enrichment_only):
        summary.update(measure(args))
    print(json.dumps(summary, indent=2))

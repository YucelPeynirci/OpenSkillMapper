"""Measure real indexed MCP search and mixed-batch loading using an installed CLI.

Run from the repository root: python benchmarks/indexed_mcp.py --cli osm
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
LOAD_IDS = ('openai/skills/playwright', 'cloudflare/skills/wrangler',
            'supabase/agent-skills/supabase-postgres-best-practices', 'example/not-trusted/no-skill')


@contextmanager
def connect(cli, cache, sources, *, offline=False):
    cmd = [cli, 'mcp', '--db', str(cache / 'catalog.db'), '--cache-dir', str(cache), '--sources-config', str(sources)]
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


def measure(args):
    measurements = {query: [] for query in QUERIES}
    for _ in range(args.samples):
        for query in QUERIES:
            with TemporaryDirectory(prefix='osm-search-') as temp, connect(args.cli, Path(temp), args.sources) as call:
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
    with TemporaryDirectory(prefix='osm-load-') as temp:
        cache = Path(temp)
        with connect(args.cli, cache, args.sources) as call:
            load_ms, cold = call('load_skills', {'skill_ids': LOAD_IDS})
        with connect(args.cli, cache, args.sources, offline=True) as call:
            replay_ms, replay = call('load_skills', {'skill_ids': LOAD_IDS[:2]})
        assert [entry['skill_id'] for entry in cold['loaded_skills']] == list(LOAD_IDS[:2])
        assert {entry['skill_id']: entry['error_code'] for entry in cold['failed']} == {
            LOAD_IDS[2]: 'package_quota', LOAD_IDS[3]: 'untrusted_source',
        }
        assert replay['loaded_skills'] == cold['loaded_skills'] and not replay['failed']
    return {
        'search': {query: {'median_cold_ms': median(row['cold_ms'] for row in rows),
                           'median_warm_ms': median(row['warm_ms'] for row in rows), 'runs': rows}
                   for query, rows in measurements.items()},
        'load': {'cold_ms': load_ms, 'offline_replay_ms': replay_ms,
                 'verified': [{key: item[key] for key in ('skill_id', 'pinned_revision', 'skill_md_sha256', 'total_chars')}
                              for item in cold['loaded_skills']], 'rejected': cold['failed']},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', default='osm', help='Path to an installed osm CLI')
    parser.add_argument('--sources', type=Path, default=Path('catalog/trusted-sources.json'))
    parser.add_argument('--samples', type=int, default=3, choices=range(1, 11))
    print(json.dumps(measure(parser.parse_args()), indent=2))

"""Compare cold/warm MCP retrieval against a checked-out v0.6.1 source tree.

Run: python benchmarks/discovery_eval.py --baseline-src /path/to/v061/src
Add --live for a single pass through public providers instead of synthetic responses.
"""
import argparse
import hashlib
import io
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    ('seo audit indexing canonical URLs', 'seo', 'seo-audit', 'coreyhaines31/marketingskills', ('seo-audit',)),
    ('godot gdscript scenes signals', 'godot', 'godot-gdscript-patterns', 'wshobson/agents',
     ('godot-gdscript-patterns',)),
    ('cloudflare workers deploy bindings', 'cloudflare', 'cloudflare-app-bootstrap', 'cloudflare/skills',
     ('cloudflare-app-bootstrap', 'cloudflare', 'wrangler')),
    ('kubernetes deployment helm manifests', 'kubernetes', 'kubernetes-specialist', 'jeffallan/claude-skills',
     ('kubernetes-specialist',)),
    ('watercolor glazing painting', None, 'watercolor-glazing', None, ('watercolor-glazing',)),
    ('boron isotope ratio metrology', None, None, None, ()),
    ('seo sourdough fermentation hydration starter', 'seo', None, None, ()),
)


def guide(name, description):
    return (f'---\nname: {name}\ndescription: {description}.\nlicense: MIT\n---\n'
            f'# {description}\nCheck the input and validate the result.\n').encode()


def fixture(request, *, timeout):
    url = urlsplit(request.full_url)
    term = parse_qs(url.query).get('q', [''])[0].split(' ')[0]
    cases = [case for case in CASES if case[3]]
    if url.path in ('/api/search', '/search/repositories'):
        rows = [case for case in cases if term == case[1]]
        result = ({'skills': [{'source': row[3], 'skillId': row[2]} for row in rows]}
                  if url.netloc == 'skills.sh' else {'items': [{'full_name': row[3]} for row in rows]})
        return io.BytesIO(json.dumps(result).encode())
    for query, _, name, repo, _ in cases:
        base = f'/repos/{repo}'
        if name is None or not url.path.startswith(base + '/'):
            continue
        content = guide(name, query)
        sha = hashlib.sha1(f'blob {len(content)}\0'.encode() + content, usedforsecurity=False).hexdigest()
        if url.path == base + '/commits/HEAD':
            result = {'sha': '1' * 40, 'commit': {'tree': {'sha': '2' * 40}}}
        elif url.path == base + '/git/trees/' + '2' * 40:
            result = {'sha': '2' * 40, 'truncated': False, 'tree': [
                {'path': name + '/SKILL.md', 'mode': '100644', 'type': 'blob', 'sha': sha, 'size': len(content)},
                {'path': 'assets/unrelated.zip', 'mode': '100644', 'type': 'blob', 'sha': '3' * 40, 'size': 10_000},
            ]}
        elif url.path == base + '/git/blobs/' + sha:
            return io.BytesIO(content)
        else:
            raise AssertionError(url.path)
        return io.BytesIO(json.dumps(result).encode())
    raise AssertionError(url.path)


def worker(mode, repeats):
    from openskillmapper import __version__
    from openskillmapper.catalog import SkillCatalog
    from openskillmapper.mcp_server import MCPServer
    from openskillmapper.models import TrustedSource

    rows = []
    for query, _, target, _, expected in CASES:
        for _ in range(repeats):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                skill = root / 'local'
                skill.mkdir()
                (skill / 'SKILL.md').write_bytes(guide('watercolor-glazing', 'watercolor glazing painting'))
                catalog = SkillCatalog()
                assert catalog.ingest_source(TrustedSource(source_id='local', kind='local_dir', location=str(skill))).accepted
                config = root / 'discovery.json'
                config.write_text(json.dumps({'schema': 'openskillmapper.discovery/v1', 'providers': ['skills.sh', 'github'],
                                              'repositories': [case[3] for case in CASES if case[3]],
                                              'public_topics': [case[1] for case in CASES if case[1]]}))
                server = (MCPServer(catalog, discovery_config=config, cache_dir=root / 'cache')
                          if mode == 'candidate' else MCPServer(catalog))
                for phase in ('cold', 'warm'):
                    start = time.perf_counter()
                    response = server.handle_request({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
                        'name': 'get_skills', 'arguments': {'query': query, 'token_budget': 1500},
                    }})
                    elapsed = round((time.perf_counter() - start) * 1000, 3)
                    assert response is not None
                    response = response['result']
                    assert not response['isError'], response
                    result = json.loads(response['content'][0]['text'])
                    names = [item['name'] for item in result['loaded_skills']]
                    evidence = result.get('discovery', {})
                    rows.append({'phase': phase, 'query': query, 'positive': target is not None,
                                 'retrieved': names, 'relevant': sum(name in expected for name in names),
                                 'ms': elapsed, 'tokens': result['total_tokens'], 'discovery': evidence})
    return {'version': __version__, 'rows': rows}


def summary(rows):
    out = {}
    for phase in ('cold', 'warm'):
        data = [row for row in rows if row['phase'] == phase]
        relevant = sum(row['relevant'] for row in data)
        returned = sum(len(row['retrieved']) for row in data)
        out[phase] = {'expected_cases': sum(row['positive'] for row in data),
                      'hit_cases': sum(row['relevant'] > 0 for row in data), 'relevant_items': relevant,
                      'returned_items': returned, 'precision': relevant / returned if returned else None,
                      'negative_abstentions': sum(not row['positive'] and not row['retrieved'] for row in data),
                      'negative_cases': sum(not row['positive'] for row in data),
                      'median_ms': statistics.median(row['ms'] for row in data),
                      'median_specialist_ms': statistics.median(row['ms'] for row in data if row['positive']
                                                               and row['query'] != CASES[4][0]),
                      'requests': sum(row['discovery'].get('requests', 0) for row in data),
                      'response_bytes': sum(row['discovery'].get('response_bytes', 0) for row in data),
                      'tokens': sum(row['tokens'] for row in data)}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-src', type=Path)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--worker', choices=('baseline', 'candidate'))
    args = parser.parse_args()
    if args.worker:
        if args.worker == 'candidate' and not args.live:
            with patch('urllib.request.OpenerDirector.open', side_effect=fixture):
                result = worker(args.worker, 5)
        else:
            result = worker(args.worker, 1 if args.live else 5)
        print(json.dumps(result))
        return
    if not args.baseline_src:
        parser.error('--baseline-src is required')
    data = {}
    for mode, source in [('baseline', args.baseline_src.resolve()), ('candidate', ROOT / 'src')]:
        flags = ['--live'] if args.live else []
        result = subprocess.check_output([sys.executable, __file__, '--worker', mode, *flags],
                                         env={**os.environ, 'PYTHONPATH': str(source)}, text=True)
        data[mode] = json.loads(result)
        assert data[mode]['version'] == ('0.6.1' if mode == 'baseline' else '0.7.0')
        data[mode]['summary'] = summary(data[mode]['rows'])
    print(json.dumps({'mode': 'live' if args.live else 'fixture', **data}, indent=2))


if __name__ == '__main__':
    main()

"""Benchmark on a REAL skill collection (anthropics/skills + openclaw bundled skills).

Corpus: whatever `openskillmapper sync --config catalog/trusted-sources.json` verified at the
pinned commits. Queries are hand-written task requests (not copied from descriptions) with
hand-labelled gold skills; see QUERIES below. All engines see the same verified corpus.

Competitors (all local, no API): keyword overlap, word TF-IDF, SQLite FTS5 BM25.
NOT included: the SkillCorpus neural matcher (Qwen3-0.6B bi-encoder + reranker, ~2.5 GB VRAM,
separately distributed eval data) - it could not be run in this CPU-only, torch-free
environment, so no SkillCorpus number is claimed here.

Usage: python benchmarks/real_corpus.py --db catalog.db [--markdown out.md] [--output out.json]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_benchmark import (  # noqa: E402
    _eval_ranking,
    _keyword_baseline,
    _SqliteFts5Baseline,
    _TfIdfWordBaseline,
)

from openskillmapper.catalog import SkillCatalog  # noqa: E402

# (query, gold skill names). Gold labelled by hand from the skill descriptions.
QUERIES: list[tuple[str, list[str]]] = [
    ("make a GIF I can post in Slack", ["slack-gif-creator"]),
    ("read and fill in PDF forms, merge pages", ["pdf", "nano-pdf"]),
    ("write playwright tests for my local web app", ["webapp-testing"]),
    ("build a Model Context Protocol server", ["mcp-builder"]),
    ("my python script hangs, step through it with a debugger", ["python-debugpy"]),
    ("attach a debugger to a node process and set breakpoints", ["node-inspect-debugger"]),
    ("what is the weather tomorrow in Istanbul", ["weather"]),
    ("save a quick note in my Obsidian vault", ["obsidian"]),
    ("add a todo to Things for tomorrow", ["things-mac"]),
    ("remind me to call mom at 6pm", ["apple-reminders"]),
    ("turn the living room lights off", ["openhue"]),
    ("play music on my Sonos speaker", ["sonoscli"]),
    ("set the temperature of my bed", ["eightctl"]),
    ("look at open pull requests and CI failures", ["github", "gh-issues"]),
    ("spawn agents to fix several github issues in parallel", ["gh-issues"]),
    ("send an email and check my inbox from the terminal", ["himalaya", "gog"]),
    ("transcribe an audio recording locally without API key", ["openai-whisper"]),
    ("read text out loud with a natural voice", ["sag"]),
    ("summarize this YouTube video", ["summarize"]),
    ("create a new agent skill and test that it triggers", ["skill-creator"]),
    ("choose colours and fonts for my slide deck theme", ["theme-factory", "brand-guidelines"]),
    ("generative art with p5.js and random seeds", ["algorithmic-art"]),
    ("design a poster or logo", ["canvas-design", "creative-project"]),
    ("draw an architecture diagram", ["diagram-maker", "visualize"]),
    ("build a distinctive landing page UI", ["frontend-design"]),
    ("write the weekly company status update", ["internal-comms"]),
    ("monitor RSS feeds for new posts", ["blogwatcher"]),
    ("see what is on my doorstep camera", ["camsnap"]),
    ("search for a meme template", ["meme-maker"]),
    ("find cat gifs and save a still frame", ["gifgrep"]),
    ("manage kanban cards on my board", ["trello"]),
    ("search my Apple notes", ["apple-notes", "bear-notes"]),
    ("what do the reviews say about this restaurant", ["goplaces"]),
    ("control tmux panes and read their output", ["tmux"]),
    ("harden my server: ssh, firewall, backups", ["healthcheck"]),
    ("delegate a refactor to Claude Code in the background", ["coding-agent"]),
    ("prototype something throwaway to test feasibility", ["spike"]),
    ("how much did I spend per model", ["model-usage"]),
    ("search the marketplace for a plugin", ["clawhub"]),
    ("authenticate and call tools on an MCP server from CLI", ["mcporter"]),
    ("post a tweet", ["xurl"]),
    ("check what Spotify is playing and search tracks", ["spotify-player"]),
    ("write a document with the user step by step", ["doc-coauthoring"]),
]


def _names(results) -> list[str]:
    return [m.skill.name for m in results]


def run(db: Path) -> dict:
    catalog = SkillCatalog.load_sqlite(db)
    skills = catalog.skills
    names = {s.name for s in skills}
    queries = [(q, [g for g in gold if g in names]) for q, gold in QUERIES]
    queries = [(q, g) for q, g in queries if g]  # gold must exist in the verified corpus

    tfidf = _TfIdfWordBaseline(skills)
    fts = _SqliteFts5Baseline(skills)
    engines = {
        "Keyword Overlap": lambda q: _keyword_baseline(skills, q, 5),
        "TF-IDF Word Cosine": lambda q: tfidf.search(q, 5),
        "SQLite FTS5 (BM25 + Porter)": lambda q: fts.search(q, 5),
        "OpenSkillMapper Hybrid (index)": lambda q: _names(catalog.index.search(q, top_k=5, include_ineligible=True)),
        "OpenSkillMapper Hybrid (verified catalog)": lambda q: _names(catalog.search(q, top_k=5, include_ineligible=True)),
    }
    gold = [g for _, g in queries]
    out: dict = {"corpus_size": len(skills), "queries": len(queries), "engines": {}}
    for name, fn in engines.items():
        lat, ranked = [], []
        for q, _ in queries:
            t0 = time.perf_counter()
            ranked.append(fn(q))
            lat.append((time.perf_counter() - t0) * 1000)
        m = _eval_ranking(ranked, gold)
        m["p50_ms"] = round(statistics.median(lat), 3)
        out["engines"][name] = m
    out["misses"] = {
        q: {"gold": g, "got": _names(catalog.search(q, top_k=3, include_ineligible=True))}
        for q, g in queries
        if not set(g) & set(_names(catalog.search(q, top_k=3, include_ineligible=True)))
    }
    fts.close()
    return out


def to_markdown(r: dict) -> str:
    lines = [
        "# Real-corpus benchmark",
        "",
        f"Corpus: {r['corpus_size']} verified skills from `anthropics/skills` and `openclaw/openclaw` "
        f"(pinned commits, see `catalog/trusted-sources.json`). {r['queries']} hand-written queries, "
        "hand-labelled gold skills. Eligibility filtering disabled for every engine (`include_ineligible`).",
        "",
        "| Engine | Recall@1 | Recall@3 | Recall@5 | MRR@5 | NDCG@5 | p50 ms |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, m in r["engines"].items():
        lines.append(
            f"| {name} | {m['recall@1']:.3f} | {m['recall@3']:.3f} | {m['recall@5']:.3f} | "
            f"{m['mrr@5']:.3f} | {m['ndcg@5']:.3f} | {m['p50_ms']} |"
        )
    lines += ["", "OpenSkillMapper top-3 misses:"]
    lines += [f"- `{q}` gold={v['gold']} got={v['got']}" for q, v in r["misses"].items()] or ["- none"]
    lines += [
        "",
        "Limits: small hand-labelled set (author-written queries, possible bias); lexical competitors "
        "only. The SkillCorpus neural matcher (GPU, 2.5 GB VRAM) was not run, so no comparison to it is claimed.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--output")
    ap.add_argument("--markdown")
    a = ap.parse_args()
    r = run(Path(a.db))
    md = to_markdown(r)
    print(md)
    if a.output:
        Path(a.output).write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    if a.markdown:
        Path(a.markdown).write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

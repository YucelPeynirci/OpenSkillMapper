"""Lightweight command-line interface for OpenSkillMapper.

Entry points: `openskillmapper` / `osm`.
Subcommands: ingest, sync, check-updates, update, search, load, audit, verify, stats, mcp, uninstall.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .catalog import SkillCatalog
from .discovery import OnlineDiscovery
from .installer import InstallError, uninstall_skills
from .license_gate import evaluate_license
from .mcp_server import MCPServer
from .models import LicensePolicy, RuntimeEnvironment, TrustedSource, TrustTier
from .parser import parse_skill_dir
from .security_gate import audit_skill
from .sources import (
    check_trusted_source_updates,
    load_trusted_sources,
    save_trusted_sources,
    sync_trusted_source,
    update_trusted_source,
    verify_lockfile,
    write_lockfile,
)

DEFAULT_DB_PATH = ".openskillmapper/catalog.db"
DEFAULT_LOCK_PATH = ".openskillmapper/openskillmapper.lock.json"
DEFAULT_CACHE_DIR = ".openskillmapper/sources"


def _build_policy(args: argparse.Namespace) -> LicensePolicy:
    allow_copyleft = bool(getattr(args, "allow_copyleft", False))
    allow_unknown = bool(getattr(args, "allow_unknown_license", False))
    require_commercial_safe = not (allow_copyleft or allow_unknown)
    return LicensePolicy(
        allow_strong_copyleft=allow_copyleft,
        allow_unknown=allow_unknown,
        require_commercial_safe=require_commercial_safe,
    )


def _cmd_ingest(args: argparse.Namespace) -> int:
    sources: list[TrustedSource] = []
    manifest_path: Path | None = None

    if args.manifest:
        manifest_path = Path(args.manifest).expanduser().resolve()

    for idx, raw_dir in enumerate(args.source or (), start=1):
        resolved = Path(raw_dir).expanduser().resolve()
        sources.append(
            TrustedSource(
                source_id=f"local-{idx}-{resolved.name}",
                kind="local_dir",
                location=str(resolved),
                trust_tier=TrustTier.VERIFIED_LOCAL,
                default_license=args.default_license,
            )
        )

    if not sources:
        print("Error: provide at least one --source directory.", file=sys.stderr)
        return 2

    catalog = SkillCatalog(
        license_policy=_build_policy(args),
        max_risk_score=args.max_risk,
    )
    reports = []
    prefix_ids = len(sources) > 1
    for src in sources:
        rep = catalog.ingest_source(src, manifest_path=manifest_path, prefix_ids=prefix_ids)
        reports.append(rep.to_dict())

    db_path = catalog.save_sqlite(args.db)
    payload = {
        "db_path": str(db_path),
        "stats": catalog.stats(),
        "reports": reports,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        stats = payload["stats"]
        print(
            f"Ingested {stats['total_skills']} verified skills "
            f"(rejected={stats['rejected_count']}) -> {db_path}"
        )
        for rep in reports:
            print(
                f"  [{rep['source_id']}] discovered={rep['discovered']} "
                f"accepted={rep['accepted_count']} rejected={rep['rejected_count']}"
            )
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    catalog = SkillCatalog.load_sqlite(args.db)
    discovery = (OnlineDiscovery(args.discovery_config, args.cache_dir, license_policy=catalog.license_policy)
                 if args.discovery_config else None)
    local = discovery.local_view(catalog) if discovery else catalog
    env = RuntimeEnvironment.detect(strict_bins=args.strict_bins, strict_env=args.strict_env)
    options = dict(
        limit=args.limit,
        env=env,
        categories=args.category or None,
        min_score=args.min_score,
    )
    payload = local.search_skills(args.query, **options)
    if discovery and (not payload["results"] or payload.get("unmatched_queries")):
        status = discovery.expand(args.query, unmatched_queries=payload.get("unmatched_queries"))
        updated = discovery.local_view(catalog)
        if updated is not local:
            payload = updated.search_skills(args.query, **options)
        payload["discovery"] = status
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        results = payload.get("results", [])
        if not results:
            print("No matching verified skills found.")
        for idx, item in enumerate(results, start=1):
            print(
                f"{idx}. {item['skill_id']} ({item['name']}) score={item['score']:.3f} "
                f"tokens={item['token_estimate']} source={item['source']} license={item['license']}"
            )
            if item.get("description"):
                print(f"   {item['description']}")
        if payload.get("unmatched_queries"):
            print(f"Unmatched queries: {', '.join(payload['unmatched_queries'])}")
        if "discovery" in payload:
            print("Discovery: " + json.dumps(payload["discovery"], sort_keys=True))
    return 0


def _cmd_load(args: argparse.Namespace) -> int:
    catalog = SkillCatalog.load_sqlite(args.db)
    discovery = (
        OnlineDiscovery(
            args.discovery_config,
            args.cache_dir,
            license_policy=catalog.license_policy,
            cache_max_skills=args.cache_max_skills,
            cache_max_bytes=args.cache_max_bytes,
        )
        if args.discovery_config else None
    )
    local = discovery.local_view(catalog) if discovery else catalog
    payload = local.load_skills(
        args.skill_ids,
        token_budget=args.token_budget,
        ensure_materialized=discovery.materialize_skill if discovery else None,
        on_loaded=discovery.record_successful_loads if discovery else None,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        skills = payload.get("loaded_skills", [])
        budget_note = f"/{payload['token_budget']}" if payload["token_budget"] is not None else ""
        print(f"Loaded {len(skills)} verified skill(s) (tokens={payload['total_tokens']}{budget_note}):")
        for idx, sk in enumerate(skills, start=1):
            print(
                f"  {idx}. {sk['skill_id']} (tokens={sk['token_estimate']}, "
                f"chars={sk['total_chars']}, license={sk['license']})"
            )
        if payload.get("skipped_budget"):
            skipped_ids = [s["skill_id"] for s in payload["skipped_budget"]]
            print(f"Skipped (token_budget): {', '.join(skipped_ids)}")
        if payload.get("not_found"):
            print(f"Not found: {', '.join(payload['not_found'])}")
        if payload.get("failed"):
            failed_txt = ", ".join(f"{f['skill_id']} ({f['reason']})" for f in payload["failed"])
            print(f"Failed: {failed_txt}")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    skill_dir = Path(args.path).expanduser().resolve()
    skill = parse_skill_dir(skill_dir)
    lic = evaluate_license(
        skill,
        policy=_build_policy(args),
        source_default_license=args.default_license,
    )
    sec = audit_skill(skill, max_risk_score=args.max_risk)
    passed = lic.allowed and sec.passed
    payload = {
        "skill_id": skill.skill_id,
        "name": skill.name,
        "path": str(skill_dir),
        "passed": passed,
        "license": lic.to_dict(),
        "security": sec.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        verdict = "PASS" if passed else "BLOCKED"
        print(f"{verdict}: {skill.name} (license={lic.spdx_id} allowed={lic.allowed}, security={sec.summary})")
        for f in sec.findings:
            print(f"  [{f.severity.value}] {f.rule_id} {f.file_path}:{f.line_number} - {f.description}")
    return 0 if passed else 1


def _cmd_stats(args: argparse.Namespace) -> int:
    catalog = SkillCatalog.load_sqlite(args.db)
    stats = catalog.stats()
    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print(f"Skills: {stats['total_skills']} (avg risk={stats['avg_risk_score']})")
        print(f"Licenses: {stats['licenses']}")
        print(f"Categories: {stats['categories']}")
        print(f"Sources: {stats['sources']}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if getattr(args, "lockfile", None):
        res = verify_lockfile(
            args.lockfile,
            reaudit=bool(getattr(args, "reaudit", True)),
            license_policy=_build_policy(args),
            max_risk_score=args.max_risk,
        )
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            if res.ok:
                print(f"OK: lockfile verified ({res.checked_skills} skills; hashes and audit gates passed).")
            else:
                print(
                    f"FAILED: missing={len(res.missing_skills)} "
                    f"hash_failures={len(res.hash_failures)} audit_failures={len(res.audit_failures)}"
                )
        return 0 if res.ok else 1

    catalog = SkillCatalog.load_sqlite(args.db)
    status = catalog.verify_on_disk_integrity()
    all_ok = all(status.values()) if status else True
    reaudit_failures: list[str] = []
    if getattr(args, "reaudit", False):
        policy = _build_policy(args)
        for skill in catalog.skills:
            origin = Path(skill.skill_path)
            if not origin.is_dir():
                continue
            fresh = parse_skill_dir(origin)
            default_lic = skill.license_verdict.spdx_id if skill.license_verdict else None
            lic = evaluate_license(fresh, policy=policy, source_default_license=default_lic)
            sec = audit_skill(fresh, max_risk_score=args.max_risk)
            if not lic.allowed or not sec.passed:
                reaudit_failures.append(skill.skill_id)
        if reaudit_failures:
            all_ok = False
    if args.json:
        print(json.dumps({"ok": all_ok, "skills": status, "reaudit_failures": reaudit_failures}, indent=2))
    else:
        bad = [sid for sid, ok in status.items() if not ok]
        if all_ok:
            print(f"OK: all {len(status)} indexed skills match their recorded SHA-256 tree hash.")
        else:
            if bad:
                print(f"TAMPERED/MISSING ({len(bad)}): {', '.join(bad)}")
            if reaudit_failures:
                print(f"REAUDIT FAILED ({len(reaudit_failures)}): {', '.join(reaudit_failures)}")
    return 0 if all_ok else 1


def _cmd_sync(args: argparse.Namespace) -> int:
    sources = load_trusted_sources(args.config)
    catalog = SkillCatalog(license_policy=_build_policy(args), max_risk_score=args.max_risk)
    sync_results = []
    prefix_ids = len(sources) > 1
    for src in sources:
        sync_results.append(
            sync_trusted_source(
                src,
                catalog,
                cache_dir=args.cache_dir,
                prefix_ids=prefix_ids,
            )
        )
    db_path = catalog.save_sqlite(args.db)
    lock_path = write_lockfile(catalog, sync_results, args.lockfile)
    payload = {
        "db_path": str(db_path),
        "lockfile": str(lock_path),
        "stats": catalog.stats(),
        "sources": [r.to_dict() for r in sync_results],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        st = payload["stats"]
        print(
            f"Synced {len(sync_results)} source(s): {st['total_skills']} verified skills "
            f"(rejected={st['rejected_count']}) -> {db_path} (lock: {lock_path})"
        )
    return 0


def _cmd_check_updates(args: argparse.Namespace) -> int:
    sources = load_trusted_sources(args.config)
    db_file = Path(args.db).expanduser()
    catalog = SkillCatalog.load_sqlite(db_file) if db_file.is_file() else None
    statuses = check_trusted_source_updates(
        sources,
        catalog=catalog,
        ref=args.ref,
        source_id=args.source_id,
    )
    payload = {
        "has_updates": any(s.has_update for s in statuses),
        "sources": [s.to_dict() for s in statuses],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for st in statuses:
            if st.error:
                print(f"[{st.source_id}] ERROR: {st.error}")
            elif st.has_update:
                detail = (
                    f"{st.current_revision} -> {st.latest_revision}"
                    if st.kind == "git_repo"
                    else f"new={len(st.new_skills)} updated={len(st.updated_skills)} removed={len(st.removed_skills)}"
                )
                print(f"[{st.source_id}] UPDATE AVAILABLE ({detail})")
            else:
                print(f"[{st.source_id}] up to date")
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    sources = load_trusted_sources(args.config)
    policy = _build_policy(args)
    updated_list: list[TrustedSource] = []
    updated_results = []
    found = False
    for src in sources:
        if args.source_id and src.source_id != args.source_id:
            updated_list.append(src)
            continue
        if src.kind != "git_repo":
            updated_list.append(src)
            continue
        found = True
        new_src, res = update_trusted_source(
            src,
            target_revision=args.revision,
            ref=args.ref,
            cache_dir=args.cache_dir,
            license_policy=policy,
            max_risk_score=args.max_risk,
            reject_on_security_findings=not args.allow_partial_security,
        )
        updated_list.append(new_src)
        updated_results.append(res)

    if args.source_id and not found:
        print(f"Error: git_repo source_id {args.source_id!r} not found in {args.config}", file=sys.stderr)
        return 2

    save_trusted_sources(updated_list, args.config)
    catalog = SkillCatalog(license_policy=policy, max_risk_score=args.max_risk)
    all_results = []
    prefix_ids = len(updated_list) > 1
    for src in updated_list:
        all_results.append(sync_trusted_source(src, catalog, cache_dir=args.cache_dir, prefix_ids=prefix_ids))
    db_path = catalog.save_sqlite(args.db)
    lock_path = write_lockfile(catalog, all_results, args.lockfile)
    payload = {
        "db_path": str(db_path),
        "lockfile": str(lock_path),
        "updated": [r.to_dict() for r in updated_results],
        "stats": catalog.stats(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Updated {len(updated_results)} git source(s); catalog rebuilt ({catalog.stats()['total_skills']} skills).")
    return 0


def _cmd_uninstall(args: argparse.Namespace) -> int:
    try:
        removed = uninstall_skills(Path(args.dir), args.names)
    except InstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"removed": removed}, indent=2) if args.json else "\n".join(removed))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    catalog = SkillCatalog.load_sqlite(args.db)
    server = MCPServer(
        catalog,
        allowed_roots=args.allow_dir or [],
        sources_config=args.sources_config,
        db_path=args.db,
        lock_path=args.lockfile,
        cache_dir=args.cache_dir,
        demand_sources_config=args.demand_sources_config,
        discovery_config=args.discovery_config,
        cache_max_skills=args.cache_max_skills,
        cache_max_bytes=args.cache_max_bytes,
    )
    if args.transport == "http":
        server.serve_http(host=args.http_host, port=args.http_port, endpoint=args.http_path)
    else:
        server.serve_stdio()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openskillmapper",
        description="Universal, local-first, MCP-first engine for verified Agent Skills discovery and loading.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ingest
    p_in = sub.add_parser("ingest", help="Ingest and verify skills from local directories into SQLite.")
    p_in.add_argument("--source", action="append", help="Trusted local skill directory (repeatable).")
    p_in.add_argument("--manifest", help="Path to trusted sources JSON manifest.")
    p_in.add_argument("--default-license", help="Fallback SPDX license ID for sources without per-skill license headers.")
    p_in.add_argument("--allow-unknown-license", action="store_true", help="Allow skills without a detected license (non-strict).")
    p_in.add_argument("--allow-copyleft", action="store_true", help="Allow strong-copyleft licenses such as GPL-3.0.")
    p_in.add_argument("--max-risk", type=int, default=25, help="Maximum allowed static security risk score (default: 25).")
    p_in.add_argument("--db", default=DEFAULT_DB_PATH, help=f"SQLite catalog path (default: {DEFAULT_DB_PATH}).")
    p_in.add_argument("--json", action="store_true", help="Output JSON.")
    p_in.set_defaults(func=_cmd_ingest)

    # search (metadata only + optional online discovery)
    p_se = sub.add_parser("search", help="Search verified skills by keyword or phrase expressions (metadata only).")
    p_se.add_argument("query", help="Comma-separated keywords or short search phrases.")
    p_se.add_argument("--db", default=DEFAULT_DB_PATH)
    p_se.add_argument("--discovery-config", help="Opt in to query-driven public discovery for unmatched queries.")
    p_se.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    p_se.add_argument("--limit", "--top-k", dest="limit", type=int, default=SkillCatalog.DEFAULT_SEARCH_LIMIT)
    p_se.add_argument("--min-score", type=float, default=0.32)
    p_se.add_argument("--strict-bins", action="store_true")
    p_se.add_argument("--strict-env", action="store_true")
    p_se.add_argument("--category", action="append")
    p_se.add_argument("--json", action="store_true")
    p_se.set_defaults(func=_cmd_search)

    # load (batch load verified original SKILL.md contents by skill_id)
    p_ld = sub.add_parser("load", help="Load verified original SKILL.md contents for selected skill IDs.")
    p_ld.add_argument("skill_ids", nargs="+", help="One or more skill IDs selected from search.")
    p_ld.add_argument("--db", default=DEFAULT_DB_PATH)
    p_ld.add_argument("--discovery-config", help="Include locally cached skills from online discovery and download on demand.")
    p_ld.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    p_ld.add_argument("--cache-max-skills", type=int, default=None, help="Override max cached remote skill packages on disk (LFU eviction).")
    p_ld.add_argument("--cache-max-bytes", type=int, default=None, help="Override max cached remote skill bytes on disk (LFU eviction).")
    p_ld.add_argument("--token-budget", type=int, default=None, help="Optional total token budget (never truncates; reports skipped skills).")
    p_ld.add_argument("--json", action="store_true")
    p_ld.set_defaults(func=_cmd_load)

    # audit
    p_au = sub.add_parser("audit", help="Run deterministic license and static security audit on a skill directory.")
    p_au.add_argument("path", help="Path to skill directory containing SKILL.md.")
    p_au.add_argument("--default-license", help="Fallback SPDX license ID.")
    p_au.add_argument("--allow-unknown-license", action="store_true")
    p_au.add_argument("--allow-copyleft", action="store_true")
    p_au.add_argument("--max-risk", type=int, default=25)
    p_au.add_argument("--json", action="store_true")
    p_au.set_defaults(func=_cmd_audit)

    # stats
    p_st = sub.add_parser("stats", help="Print catalog summary statistics.")
    p_st.add_argument("--db", default=DEFAULT_DB_PATH)
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=_cmd_stats)

    # verify
    p_ve = sub.add_parser("verify", help="Verify on-disk SHA-256 tree hashes and optionally re-audit skills.")
    p_ve.add_argument("--db", default=DEFAULT_DB_PATH)
    p_ve.add_argument("--lockfile", help="Verify against a provenance lockfile instead of SQLite DB.")
    p_ve.add_argument("--reaudit", action="store_true", help="Re-run license and security gates on disk.")
    p_ve.add_argument("--allow-unknown-license", action="store_true")
    p_ve.add_argument("--allow-copyleft", action="store_true")
    p_ve.add_argument("--max-risk", type=int, default=25)
    p_ve.add_argument("--json", action="store_true")
    p_ve.set_defaults(func=_cmd_verify)

    # sync
    p_sy = sub.add_parser("sync", help="Sync pinned trusted external/local sources, verify, and write lockfile.")
    p_sy.add_argument("--config", required=True, help="Path to trusted-sources JSON file.")
    p_sy.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    p_sy.add_argument("--lockfile", default=DEFAULT_LOCK_PATH)
    p_sy.add_argument("--db", default=DEFAULT_DB_PATH)
    p_sy.add_argument("--allow-unknown-license", action="store_true")
    p_sy.add_argument("--allow-copyleft", action="store_true")
    p_sy.add_argument("--max-risk", type=int, default=25)
    p_sy.add_argument("--json", action="store_true")
    p_sy.set_defaults(func=_cmd_sync)

    # check-updates
    p_cu = sub.add_parser("check-updates", help="Check trusted sources on demand for newly released skills or newer revisions.")
    p_cu.add_argument("--config", required=True, help="Path to trusted-sources JSON file.")
    p_cu.add_argument("--db", default=DEFAULT_DB_PATH)
    p_cu.add_argument("--source-id", help="Check only a specific source_id.")
    p_cu.add_argument("--ref", default="HEAD", help="Remote git ref to check (default: HEAD).")
    p_cu.add_argument("--json", action="store_true")
    p_cu.set_defaults(func=_cmd_check_updates)

    # update
    p_up = sub.add_parser("update", help="Safely update pinned git trusted sources with staging audit and rollback.")
    p_up.add_argument("--config", required=True, help="Path to trusted-sources JSON file.")
    p_up.add_argument("--source-id", help="Update only a specific source_id (default: all git_repo sources).")
    p_up.add_argument("--revision", help="Explicit full commit SHA to pin.")
    p_up.add_argument("--ref", default="HEAD", help="Remote git ref to resolve when --revision is omitted.")
    p_up.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    p_up.add_argument("--lockfile", default=DEFAULT_LOCK_PATH)
    p_up.add_argument("--db", default=DEFAULT_DB_PATH)
    p_up.add_argument("--allow-partial-security", action="store_true")
    p_up.add_argument("--allow-unknown-license", action="store_true")
    p_up.add_argument("--allow-copyleft", action="store_true")
    p_up.add_argument("--max-risk", type=int, default=25)
    p_up.add_argument("--json", action="store_true")
    p_up.set_defaults(func=_cmd_update)

    # mcp
    p_mc = sub.add_parser("mcp", help="Run standard MCP server (stdio or Streamable HTTP).")
    p_mc.add_argument("--db", default=DEFAULT_DB_PATH)
    p_mc.add_argument("--transport", default="stdio", choices=["stdio", "http"])
    p_mc.add_argument("--http-host", default="127.0.0.1", help="Bind host for Streamable HTTP (default: 127.0.0.1).")
    p_mc.add_argument("--http-port", type=int, default=8765, help="Bind port for Streamable HTTP (default: 8765).")
    p_mc.add_argument("--http-path", default="/mcp", help="HTTP endpoint path (default: /mcp).")
    p_mc.add_argument("--sources-config", help="Optional trusted-sources JSON file to enable on-demand refresh_skills tool.")
    discovery_options = p_mc.add_mutually_exclusive_group()
    discovery_options.add_argument("--discovery-config", help="Opt in to query-driven public discovery on search_skills misses.")
    discovery_options.add_argument("--demand-sources-config", help="Legacy pinned-source scans on search_skills misses.")
    p_mc.add_argument("--lockfile", help="Optional lockfile path updated when refresh_skills(apply=true) runs.")
    p_mc.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    p_mc.add_argument("--cache-max-skills", type=int, default=None, help="Override max cached remote skill packages on disk (LFU eviction).")
    p_mc.add_argument("--cache-max-bytes", type=int, default=None, help="Override max cached remote skill bytes on disk (LFU eviction).")
    p_mc.add_argument("--allow-dir", action="append", help="Directory the audit_skill tool may read (repeatable). Without it audit_skill is disabled.")
    p_mc.set_defaults(func=_cmd_mcp)

    # uninstall
    p_un = sub.add_parser("uninstall", help="Remove skills previously installed by OpenSkillMapper (receipt-listed only).")
    p_un.add_argument("names", nargs="+", help="Installed skill directory names.")
    p_un.add_argument("--dir", required=True, help="Skills directory the skills were installed into.")
    p_un.add_argument("--json", action="store_true")
    p_un.set_defaults(func=_cmd_uninstall)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

//! Command-line interface: `osm`.

use crate::catalog::{SkillCatalog, DEFAULT_SEARCH_LIMIT};
use crate::installer::uninstall_skills;
use crate::license::evaluate_license;
use crate::mcp::{bind_http, serve_http_with, HttpOptions, McpOptions, McpServer};
use crate::parser::parse_skill_dir;
use crate::security::audit_skill;
use crate::sources::*;
use crate::util::{file_name, resolve};
use crate::{Error, IndexedSkills, LicensePolicy, RemoteGuard, Result, TrustedSource};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DB_PATH: &str = ".openskillmapper/catalog.db";
const LOCK_PATH: &str = ".openskillmapper/openskillmapper.lock.json";

#[derive(Parser)]
#[command(name = "osm", version, about = "Universal, local-first, MCP-first engine for verified Agent Skills discovery and loading.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Policy {
    /// Allow skills without a detected license (non-strict).
    #[arg(long)]
    allow_unknown_license: bool,
    /// Allow strong-copyleft licenses such as GPL-3.0.
    #[arg(long)]
    allow_copyleft: bool,
    /// Maximum allowed static security risk score.
    #[arg(long, default_value_t = 25)]
    max_risk: u32,
}

impl Policy {
    fn license(&self) -> LicensePolicy {
        LicensePolicy {
            allow_strong_copyleft: self.allow_copyleft,
            allow_unknown: self.allow_unknown_license,
            require_commercial_safe: !(self.allow_copyleft || self.allow_unknown_license),
            ..Default::default()
        }
    }
    fn catalog(&self) -> SkillCatalog {
        SkillCatalog::new(self.license(), self.max_risk)
    }
}

#[derive(Args)]
struct Remote {
    /// Directory for cached metadata, packages and synced sources.
    #[arg(long, default_value = DEFAULT_CACHE_DIR)]
    cache_dir: PathBuf,
    /// Do not query external indexes or fetch packages.
    #[arg(long)]
    offline: bool,
    /// Max cached remote skill packages (LFU eviction).
    #[arg(long)]
    cache_max_skills: Option<u64>,
    /// Max cached remote skill bytes (LFU eviction).
    #[arg(long)]
    cache_max_bytes: Option<u64>,
}

impl Remote {
    fn indexed(&self) -> Result<IndexedSkills> {
        IndexedSkills::new(&self.cache_dir)
            .offline(self.offline)
            .capacity(self.cache_max_skills, self.cache_max_bytes)
    }
}

/// Settings for serving HTTP to others, typically behind a reverse proxy.
#[derive(Args)]
struct Exposure {
    /// Read-only public service: search and load tools only, with protective limits (HTTP only).
    #[arg(long, visible_alias = "read-only-public", conflicts_with_all = ["sources_config", "lockfile", "allow_dir"])]
    public: bool,
    /// Accepted Host header, exactly as the proxy sends it (repeatable; default: loopback names).
    #[arg(long)]
    allow_host: Vec<String>,
    /// Accepted Origin header (repeatable; default: loopback origins).
    #[arg(long)]
    allow_origin: Vec<String>,
    /// Token ceiling for one load [public default: 8000].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    max_token_budget: Option<u64>,
    /// Upstream time limit for one load request [public default: 20].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    remote_time_budget_secs: Option<u64>,
    /// Free space the cache filesystem must keep before downloads [public default: 1 GiB].
    #[arg(long)]
    min_free_disk_bytes: Option<u64>,
    /// HTTP requests handled at once before answering 503 [public default: 8].
    #[arg(long)]
    max_concurrent_requests: Option<usize>,
    /// Largest HTTP response before answering 413 [public default: 262144].
    #[arg(long)]
    max_response_bytes: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Transport {
    Stdio,
    Http,
}

#[derive(Subcommand)]
enum Command {
    /// Ingest and verify skills from local directories into SQLite.
    Ingest {
        /// Trusted local skill directory (repeatable).
        #[arg(long)]
        source: Vec<PathBuf>,
        /// Path to a pinned-hash manifest.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Fallback SPDX license ID.
        #[arg(long)]
        default_license: Option<String>,
        #[command(flatten)]
        policy: Policy,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Search skills.sh and local skill metadata.
    Search {
        /// Comma-separated keywords or short search phrases.
        query: String,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[command(flatten)]
        remote: Remote,
        #[arg(long, default_value_t = DEFAULT_SEARCH_LIMIT)]
        limit: u64,
        #[arg(long)]
        json: bool,
    },
    /// Load verified original SKILL.md contents for selected skill IDs.
    Load {
        #[arg(required = true)]
        skill_ids: Vec<String>,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[command(flatten)]
        remote: Remote,
        /// Optional total token budget (never truncates; reports skipped skills).
        #[arg(long)]
        token_budget: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Run the license and static security audit on a skill directory.
    Audit {
        path: PathBuf,
        #[arg(long)]
        default_license: Option<String>,
        #[command(flatten)]
        policy: Policy,
        #[arg(long)]
        json: bool,
    },
    /// Print catalog summary statistics.
    Stats {
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify on-disk SHA-256 tree hashes and optionally re-audit skills.
    Verify {
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        /// Verify against a provenance lockfile instead of the SQLite catalog.
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Re-run license and security gates (lockfiles are always re-audited).
        #[arg(long)]
        reaudit: bool,
        #[command(flatten)]
        policy: Policy,
        #[arg(long)]
        json: bool,
    },
    /// Sync pinned trusted sources, verify, and write a lockfile.
    Sync {
        /// Trusted-sources JSON file.
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = DEFAULT_CACHE_DIR)]
        cache_dir: PathBuf,
        #[arg(long, default_value = LOCK_PATH)]
        lockfile: PathBuf,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[command(flatten)]
        policy: Policy,
        #[arg(long)]
        json: bool,
    },
    /// Check trusted sources for new skills or newer revisions.
    CheckUpdates {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[arg(long)]
        source_id: Option<String>,
        #[arg(long = "ref", default_value = "HEAD")]
        reference: String,
        #[arg(long)]
        json: bool,
    },
    /// Update pinned git sources with a staging audit and rollback.
    Update {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        source_id: Option<String>,
        /// Explicit full commit SHA to pin.
        #[arg(long)]
        revision: Option<String>,
        #[arg(long = "ref", default_value = "HEAD")]
        reference: String,
        #[arg(long, default_value = DEFAULT_CACHE_DIR)]
        cache_dir: PathBuf,
        #[arg(long, default_value = LOCK_PATH)]
        lockfile: PathBuf,
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[arg(long)]
        allow_partial_security: bool,
        #[command(flatten)]
        policy: Policy,
        #[arg(long)]
        json: bool,
    },
    /// Run the MCP server (stdio or Streamable HTTP).
    Mcp {
        #[arg(long, default_value = DB_PATH)]
        db: PathBuf,
        #[arg(long, value_enum, default_value = "stdio")]
        transport: Transport,
        #[arg(long, default_value = "127.0.0.1")]
        http_host: String,
        #[arg(long, default_value_t = 8765)]
        http_port: u16,
        #[arg(long, default_value = "/mcp")]
        http_path: String,
        /// Trusted-sources file; enables the refresh_skills tool.
        #[arg(long)]
        sources_config: Option<PathBuf>,
        /// Lockfile updated by refresh_skills(apply=true).
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[command(flatten)]
        remote: Remote,
        /// Directory the audit_skill tool may read (repeatable).
        #[arg(long)]
        allow_dir: Vec<PathBuf>,
        #[command(flatten)]
        exposure: Exposure,
    },
    /// Remove skills previously installed by OpenSkillMapper.
    Uninstall {
        #[arg(required = true)]
        names: Vec<String>,
        /// Skills directory the skills were installed into.
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn pretty(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).expect("JSON values serialize"));
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "-".into(),
        other => other.to_string(),
    }
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn print_search(payload: &Value) {
    for item in list(payload, "results") {
        let field = |key: &str| text(&item[key]);
        println!(
            "{} ({}) [{}] source={} tokens={} installs={} stars={} declared_license={} repository_pushed_at={}",
            field("skill_id"), field("name"), field("verification"), field("source"), field("token_estimate"),
            field("installs"), field("stars"), field("declared_license"), field("repository_pushed_at"),
        );
        if !item["pinned_revision"].is_null() {
            println!("  revision: {}", field("pinned_revision"));
        }
        if !item["observed_revision"].is_null() {
            println!("  observed: {} {}", field("observed_revision"), field("skill_path"));
        }
        for key in ["reason", "description"] {
            if !item[key].is_null() {
                println!("  {}", field(key));
            }
        }
    }
    for error in list(payload, "errors") {
        eprintln!("Search failed for '{}': {}", text(&error["query"]), text(&error["error_code"]));
    }
}

fn print_load(payload: &Value) {
    let loaded = list(payload, "loaded_skills");
    let budget = payload["token_budget"].as_u64().map(|b| format!("/{b}")).unwrap_or_default();
    println!("Loaded {} verified skill(s) (tokens={}{budget}):", loaded.len(), payload["total_tokens"]);
    for (index, skill) in loaded.iter().enumerate() {
        println!(
            "  {}. {} (tokens={}, chars={}, license={})",
            index + 1, text(&skill["skill_id"]), skill["token_estimate"], skill["total_chars"], text(&skill["license"]),
        );
    }
    let joined = |key: &str, format: fn(&Value) -> String| {
        list(payload, key).iter().map(format).collect::<Vec<_>>().join(", ")
    };
    if !list(payload, "skipped_budget").is_empty() {
        println!("Skipped (token_budget): {}", joined("skipped_budget", |s| text(&s["skill_id"])));
    }
    if !list(payload, "not_found").is_empty() {
        println!("Not found: {}", joined("not_found", text));
    }
    if !list(payload, "failed").is_empty() {
        let failed = joined("failed", |f| format!("{} ({})", text(&f["skill_id"]), text(&f["reason"])));
        println!("Failed: {failed}");
    }
}

fn sync_all(
    sources: &[TrustedSource],
    catalog: &mut SkillCatalog,
    cache_dir: &Path,
) -> Result<Vec<SourceSyncResult>> {
    let prefix_ids = sources.len() > 1;
    sources.iter().map(|s| sync_trusted_source(s, catalog, cache_dir, prefix_ids)).collect()
}

fn execute(command: Command) -> Result<i32> {
    match command {
        Command::Ingest { source, manifest, default_license, policy, db, json } => {
            if source.is_empty() {
                eprintln!("Error: provide at least one --source directory.");
                return Ok(2);
            }
            let sources: Vec<TrustedSource> = source
                .iter()
                .enumerate()
                .map(|(index, dir)| {
                    let dir = resolve(dir);
                    let id = format!("local-{}-{}", index + 1, file_name(&dir));
                    TrustedSource {
                        default_license: default_license.clone(),
                        ..TrustedSource::local(id, dir.to_string_lossy())
                    }
                })
                .collect();
            let manifest = manifest.map(resolve);
            let mut catalog = policy.catalog();
            let prefix_ids = sources.len() > 1;
            let mut reports = Vec::new();
            for source in &sources {
                let report = catalog.ingest_source(source, manifest.as_deref(), prefix_ids, Path::new(DEFAULT_CACHE_DIR))?;
                reports.push(report.to_value());
            }
            let db = catalog.save_sqlite(&db)?;
            let stats = catalog.stats();
            if json {
                pretty(&json!({"db_path": db, "stats": stats, "reports": reports}));
            } else {
                println!(
                    "Ingested {} verified skills (rejected={}) -> {}",
                    stats["total_skills"], stats["rejected_count"], db.display()
                );
                for report in &reports {
                    println!(
                        "  [{}] discovered={} accepted={} rejected={}",
                        text(&report["source_id"]), report["discovered"], report["accepted_count"], report["rejected_count"]
                    );
                }
            }
        }
        Command::Search { query, db, remote, limit, json } => {
            let catalog = SkillCatalog::load_sqlite(&db)?;
            let payload = remote.indexed()?.search(&catalog, &query, limit)?;
            if json {
                pretty(&payload);
            } else {
                print_search(&payload);
            }
        }
        Command::Load { skill_ids, db, remote, token_budget, json } => {
            let catalog = SkillCatalog::load_sqlite(&db)?;
            let payload = remote.indexed()?.load(&catalog, &skill_ids, token_budget)?;
            if json {
                pretty(&payload);
            } else {
                print_load(&payload);
            }
        }
        Command::Audit { path, default_license, policy, json } => {
            let dir = resolve(path);
            let skill = parse_skill_dir(&dir, "")?;
            let license = evaluate_license(&skill, &policy.license(), default_license.as_deref(), None);
            let security = audit_skill(&skill, policy.max_risk);
            let passed = license.allowed && security.passed;
            if json {
                pretty(&json!({"skill_id": skill.skill_id, "name": skill.name, "path": dir, "passed": passed,
                               "license": license, "security": security}));
            } else {
                println!(
                    "{}: {} (license={} allowed={}, security={})",
                    if passed { "PASS" } else { "BLOCKED" },
                    skill.name, license.spdx_id, license.allowed, security.summary
                );
                for f in &security.findings {
                    println!(
                        "  [{}] {} {}:{} - {}",
                        f.severity.as_str(), f.rule_id, f.file_path, f.line_number, f.description
                    );
                }
            }
            return Ok(i32::from(!passed));
        }
        Command::Stats { db, json } => {
            let stats = SkillCatalog::load_sqlite(&db)?.stats();
            if json {
                pretty(&stats);
            } else {
                println!("Skills: {} (avg risk={})", stats["total_skills"], stats["avg_risk_score"]);
                println!("Licenses: {}", stats["licenses"]);
                println!("Categories: {}", stats["categories"]);
                println!("Sources: {}", stats["sources"]);
            }
        }
        Command::Verify { db, lockfile, reaudit, policy, json } => {
            if let Some(lockfile) = lockfile {
                let result = verify_lockfile(&lockfile, true, &policy.license(), policy.max_risk)?;
                if json {
                    pretty(&serde_json::to_value(&result)?);
                } else if result.ok {
                    println!("OK: lockfile verified ({} skills; hashes and audit gates passed).", result.checked_skills);
                } else {
                    println!(
                        "FAILED: missing={} hash_failures={} audit_failures={}",
                        result.missing_skills.len(), result.hash_failures.len(), result.audit_failures.len()
                    );
                }
                return Ok(i32::from(!result.ok));
            }
            let catalog = SkillCatalog::load_sqlite(&db)?;
            let status = catalog.verify_on_disk_integrity();
            let mut failures = Vec::new();
            if reaudit {
                for skill in catalog.skills().filter(|s| Path::new(&s.skill_path).is_dir()) {
                    let fresh = parse_skill_dir(Path::new(&skill.skill_path), "")?;
                    let default = skill.license_verdict.as_ref().map(|l| l.spdx_id.as_str());
                    if !evaluate_license(&fresh, &policy.license(), default, None).allowed
                        || !audit_skill(&fresh, policy.max_risk).passed
                    {
                        failures.push(skill.skill_id.clone());
                    }
                }
            }
            let tampered: Vec<&str> = status.iter().filter(|(_, ok)| !**ok).map(|(s, _)| s.as_str()).collect();
            let ok = tampered.is_empty() && failures.is_empty();
            if json {
                pretty(&json!({"ok": ok, "skills": status, "reaudit_failures": failures}));
            } else if ok {
                println!("OK: all {} indexed skills match their recorded SHA-256 tree hash.", status.len());
            } else {
                if !tampered.is_empty() {
                    println!("TAMPERED/MISSING ({}): {}", tampered.len(), tampered.join(", "));
                }
                if !failures.is_empty() {
                    println!("REAUDIT FAILED ({}): {}", failures.len(), failures.join(", "));
                }
            }
            return Ok(i32::from(!ok));
        }
        Command::Sync { config, cache_dir, lockfile, db, policy, json } => {
            let sources = load_trusted_sources(&config)?;
            let mut catalog = policy.catalog();
            let results = sync_all(&sources, &mut catalog, &cache_dir)?;
            let db = catalog.save_sqlite(&db)?;
            let lock = write_lockfile(&catalog, &results, &lockfile)?;
            let stats = catalog.stats();
            if json {
                let sources: Vec<Value> = results.iter().map(SourceSyncResult::to_value).collect();
                pretty(&json!({"db_path": db, "lockfile": lock, "stats": stats, "sources": sources}));
            } else {
                println!(
                    "Synced {} source(s): {} verified skills (rejected={}) -> {} (lock: {})",
                    results.len(), stats["total_skills"], stats["rejected_count"], db.display(), lock.display()
                );
            }
        }
        Command::CheckUpdates { config, db, source_id, reference, json } => {
            let sources = load_trusted_sources(&config)?;
            let db = resolve(db);
            let catalog = db.is_file().then(|| SkillCatalog::load_sqlite(&db)).transpose()?;
            let statuses = check_trusted_source_updates(&sources, catalog.as_ref(), &reference, source_id.as_deref());
            if json {
                pretty(&json!({"has_updates": statuses.iter().any(|s| s.has_update), "sources": statuses}));
            } else {
                for s in &statuses {
                    if let Some(error) = &s.error {
                        println!("[{}] ERROR: {error}", s.source_id);
                    } else if !s.has_update {
                        println!("[{}] up to date", s.source_id);
                    } else if s.kind == "git_repo" {
                        let show = |r: &Option<String>| r.clone().unwrap_or_default();
                        println!(
                            "[{}] UPDATE AVAILABLE ({} -> {})",
                            s.source_id, show(&s.current_revision), show(&s.latest_revision)
                        );
                    } else {
                        println!(
                            "[{}] UPDATE AVAILABLE (new={} updated={} removed={})",
                            s.source_id, s.new_skills.len(), s.updated_skills.len(), s.removed_skills.len()
                        );
                    }
                }
            }
        }
        Command::Update {
            config, source_id, revision, reference, cache_dir, lockfile, db, allow_partial_security, policy, json,
        } => {
            let sources = load_trusted_sources(&config)?;
            let license = policy.license();
            let mut updated = Vec::new();
            let mut results = Vec::new();
            for source in &sources {
                let selected = source_id.as_deref().is_none_or(|id| source.source_id == id);
                if !selected || source.kind != "git_repo" {
                    updated.push(source.clone());
                    continue;
                }
                let (next, result) = update_trusted_source(
                    source, revision.as_deref(), &reference, &cache_dir, &license, policy.max_risk, !allow_partial_security,
                )?;
                updated.push(next);
                results.push(result);
            }
            if let Some(id) = source_id.filter(|_| results.is_empty()) {
                eprintln!("Error: git_repo source_id '{id}' not found in {}", config.display());
                return Ok(2);
            }
            save_trusted_sources(&updated, &config)?;
            let mut catalog = policy.catalog();
            let all = sync_all(&updated, &mut catalog, &cache_dir)?;
            let db = catalog.save_sqlite(&db)?;
            let lock = write_lockfile(&catalog, &all, &lockfile)?;
            if json {
                let changed: Vec<Value> = results.iter().map(SourceSyncResult::to_value).collect();
                pretty(&json!({"db_path": db, "lockfile": lock, "updated": changed, "stats": catalog.stats()}));
            } else {
                println!(
                    "Updated {} git source(s); catalog rebuilt ({} skills).",
                    results.len(), catalog.stats()["total_skills"]
                );
            }
        }
        Command::Mcp {
            db, transport, http_host, http_port, http_path, sources_config, lockfile, remote, allow_dir, exposure,
        } => {
            let public = exposure.public;
            if public && transport != Transport::Http {
                return Err(Error::value("--public requires --transport http"));
            }
            let guard = RemoteGuard {
                time_budget: exposure.remote_time_budget_secs.or(public.then_some(20)).map(Duration::from_secs),
                min_free_disk: exposure.min_free_disk_bytes.unwrap_or(if public { 1 << 30 } else { 0 }),
                single_slot: public,
            };
            let catalog = SkillCatalog::load_sqlite(&db)?;
            let server = McpServer::new(
                catalog,
                remote.indexed()?.guard(guard),
                remote.cache_dir.clone(),
                McpOptions {
                    allowed_roots: allow_dir,
                    sources_config,
                    db_path: Some(db),
                    lock_path: lockfile,
                    public,
                    max_token_budget: exposure.max_token_budget.or(public.then_some(8000)),
                },
            );
            if transport == Transport::Http {
                let options = HttpOptions {
                    allowed_hosts: exposure.allow_host,
                    allowed_origins: exposure.allow_origin,
                    max_concurrent: exposure.max_concurrent_requests.or(public.then_some(8)),
                    max_response_bytes: exposure.max_response_bytes.or(public.then_some(256 * 1024)),
                };
                serve_http_with(Arc::new(server), bind_http(&http_host, http_port)?, &http_path, options);
            } else {
                server.serve_stdio(std::io::stdin().lock(), std::io::stdout().lock())?;
            }
        }
        Command::Uninstall { names, dir, json } => {
            let removed = uninstall_skills(&dir, &names)?;
            if json {
                pretty(&json!({"removed": removed}));
            } else {
                println!("{}", removed.join("\n"));
            }
        }
    }
    Ok(0)
}

/// Run the CLI and return the process exit code.
pub fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return error.exit_code();
        }
    };
    execute(cli.command).unwrap_or_else(|error| {
        eprintln!("error: {error}");
        1
    })
}

//! SQLite cache: HTTP metadata, provider cooldowns, observed trees and the LFU package index.
//! The schema is unchanged from the 0.15 releases.

use crate::util::{now, sha256_hex};
use crate::{Error, Result, SkillRecord};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

const HTTP_CACHE_MAX_ROWS: i64 = 256;
pub const HTTP_CACHE_MAX_BYTES: usize = 512 * 1024;
const ENRICH_CACHE_ROWS: i64 = 2048;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS http_cache (url TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, expires REAL, body BLOB, updated_at REAL);
CREATE TABLE IF NOT EXISTS provider_state (provider TEXT PRIMARY KEY, rate_limited_until REAL, last_error TEXT, updated_at REAL);
CREATE TABLE IF NOT EXISTS catalog_skills (skill_id TEXT PRIMARY KEY, identity TEXT NOT NULL, repo TEXT NOT NULL,
    skill_path TEXT NOT NULL, revision TEXT NOT NULL, basis TEXT NOT NULL, retrieval TEXT NOT NULL, license_path TEXT,
    name TEXT NOT NULL, description TEXT NOT NULL, license_spdx TEXT NOT NULL, token_estimate INTEGER NOT NULL,
    payload_json TEXT NOT NULL, cached INTEGER NOT NULL DEFAULT 0, cache_dir TEXT, disk_bytes INTEGER NOT NULL DEFAULT 0,
    use_count INTEGER NOT NULL DEFAULT 0, last_used_at REAL NOT NULL DEFAULT 0, last_used_seq INTEGER NOT NULL DEFAULT 0,
    cached_at REAL NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_catalog_skills_lfu ON catalog_skills (cached, use_count, last_used_seq, cached_at);
CREATE TABLE IF NOT EXISTS skill_popularity (skill_id TEXT PRIMARY KEY, installs INTEGER, stars INTEGER);
CREATE TABLE IF NOT EXISTS skill_rejections (skill_id TEXT, basis TEXT, revision TEXT, code TEXT, reason TEXT, checked_at REAL,
    PRIMARY KEY (skill_id, basis, revision));
CREATE INDEX IF NOT EXISTS idx_skill_rejections_recent ON skill_rejections (skill_id, basis, checked_at DESC);
CREATE TABLE IF NOT EXISTS discovered_skills (skill_id TEXT PRIMARY KEY, repo TEXT NOT NULL, path TEXT NOT NULL,
    revision TEXT NOT NULL, present INTEGER NOT NULL, stars INTEGER, UNIQUE (repo, path));
CREATE INDEX IF NOT EXISTS idx_catalog_skills_repo ON catalog_skills (repo);
CREATE TABLE IF NOT EXISTS repo_tree_observations (repo TEXT PRIMARY KEY, revision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS search_metadata (url TEXT PRIMARY KEY, fields TEXT NOT NULL, refresh_after REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_search_metadata_refresh ON search_metadata (refresh_after);
";

pub struct CachedHttp {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub expires: f64,
    pub body: Vec<u8>,
}

pub struct CachedPackage {
    pub revision: String,
    pub skill_path: String,
    pub cache_dir: Option<String>,
    pub payload: String,
    pub basis: String,
}

pub struct Observation {
    pub skill_id: String,
    pub repo: String,
    pub path: String,
    pub revision: String,
    pub present: bool,
    pub stars: Option<i64>,
}

pub struct PackageRecord<'a> {
    pub skill: &'a SkillRecord,
    pub repo: &'a str,
    pub skill_path: &'a str,
    pub revision: &'a str,
    pub basis: &'a str,
    pub cache_dir: &'a str,
    pub disk_bytes: u64,
}

/// Directory name (or repository name for a root skill) used as the preferred ID slug.
pub fn tree_slug(repo: &str, path: &str) -> String {
    match path.rsplit_once('/') {
        Some((parent, _)) => parent.rsplit('/').next().unwrap_or(parent).to_lowercase(),
        None => repo.split_once('/').map_or(repo, |(_, name)| name).to_string(),
    }
}

pub fn is_slug(value: &str) -> bool {
    let mut chars = value.bytes();
    value.len() <= 96
        && chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

fn placeholders(count: usize) -> String {
    vec!["?"; count].join(",")
}

pub struct Store {
    pub db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_millis(5000))?;
        let _ = db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
    }

    /// Run `work` in one write transaction.
    pub fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let result = work().and_then(|value| {
            self.db.execute_batch("COMMIT")?;
            Ok(value)
        });
        if result.is_err() {
            let _ = self.db.execute_batch("ROLLBACK");
        }
        result
    }

    pub fn search_metadata(&self, url: &str) -> Result<(Map<String, Value>, f64)> {
        let row: Option<(String, f64)> = self
            .db
            .query_row("SELECT fields, refresh_after FROM search_metadata WHERE url = ?", [url], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        Ok(match row {
            Some((fields, refresh)) => (serde_json::from_str(&fields)?, refresh),
            None => (Map::new(), 0.0),
        })
    }

    pub fn put_search_metadata(&self, url: &str, fields: &Map<String, Value>, ttl: f64) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO search_metadata VALUES (?, ?, ?)",
            params![url, serde_json::to_string(fields)?, now() + ttl],
        )?;
        self.db.execute(
            "DELETE FROM search_metadata WHERE url IN (SELECT url FROM search_metadata \
             ORDER BY refresh_after DESC, url LIMIT -1 OFFSET ?)",
            [ENRICH_CACHE_ROWS],
        )?;
        Ok(())
    }

    fn pairs(&self, sql: &str, repo: &str) -> Result<Vec<(String, String)>> {
        let mut statement = self.db.prepare(sql)?;
        let rows = statement.query_map([repo], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Record every safely addressable `SKILL.md` path of a complete tree and return ID -> path.
    /// An assigned ID stays reserved for its original path, even after removal.
    pub fn record_tree(
        &self,
        repo: &str,
        revision: &str,
        paths: &BTreeSet<String>,
        stars: Option<i64>,
    ) -> Result<BTreeMap<String, String>> {
        let mut known: HashMap<String, String> = self
            .pairs("SELECT path, skill_id FROM discovered_skills WHERE repo = ?", repo)?
            .into_iter()
            .collect();
        let legacy = self.pairs("SELECT skill_path, skill_id FROM catalog_skills WHERE repo = ? ORDER BY skill_id", repo)?;
        let mut reserved: HashSet<String> = known.values().cloned().chain(legacy.iter().map(|(_, s)| s.clone())).collect();
        let slugs: BTreeMap<&String, String> = paths.iter().map(|p| (p, tree_slug(repo, p))).collect();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for slug in slugs.values() {
            *counts.entry(slug.clone()).or_default() += 1;
        }
        for (path, sid) in &legacy {
            known.entry(path.clone()).or_insert_with(|| sid.clone());
        }
        let mut current = BTreeMap::new();
        for path in paths {
            let sid = match known.get(path) {
                Some(sid) => sid.clone(),
                None => {
                    let slug = &slugs[path];
                    let simple = format!("{repo}/{slug}");
                    let sid = if is_slug(slug) && counts[slug] == 1 && !reserved.contains(&simple) {
                        simple
                    } else {
                        (0..)
                            .map(|salt| format!("path-{}", sha256_hex(format!("{salt}:{path}").as_bytes())))
                            .find(|s| !reserved.contains(&format!("{repo}/{s}")) && !counts.contains_key(s))
                            .map(|s| format!("{repo}/{s}"))
                            .expect("unused path digest")
                    };
                    reserved.insert(sid.clone());
                    sid
                }
            };
            current.insert(sid, path.clone());
        }
        self.db.execute(
            "UPDATE discovered_skills SET present = 0, revision = ? WHERE repo = ? AND revision != ?",
            params![revision, repo, revision],
        )?;
        for (path, sid) in legacy.iter().filter(|(p, _)| !paths.contains(p)) {
            self.db.execute(
                "INSERT INTO discovered_skills VALUES (?, ?, ?, ?, 0, ?) ON CONFLICT DO NOTHING",
                params![sid, repo, path, revision, stars],
            )?;
        }
        for (sid, path) in &current {
            self.db.execute(
                "INSERT INTO discovered_skills VALUES (?, ?, ?, ?, 1, ?) ON CONFLICT (skill_id) DO UPDATE SET \
                 revision = excluded.revision, present = 1, stars = excluded.stars \
                 WHERE present = 0 OR revision != excluded.revision OR stars IS NOT excluded.stars",
                params![sid, repo, path, revision, stars],
            )?;
        }
        self.db.execute(
            "INSERT INTO repo_tree_observations VALUES (?, ?) ON CONFLICT(repo) DO UPDATE SET revision = excluded.revision",
            params![repo, revision],
        )?;
        Ok(current)
    }

    pub fn record_popularity(&self, sid: &str, installs: Option<i64>, stars: Option<i64>) -> Result<()> {
        if installs.is_some() || stars.is_some() {
            self.db.execute(
                "INSERT INTO skill_popularity VALUES (?, ?, ?) ON CONFLICT (skill_id) DO UPDATE SET \
                 installs = COALESCE(excluded.installs, installs), stars = COALESCE(excluded.stars, stars) \
                 WHERE (excluded.installs IS NOT NULL AND installs IS NOT excluded.installs) \
                 OR (excluded.stars IS NOT NULL AND stars IS NOT excluded.stars)",
                params![sid, installs, stars],
            )?;
        }
        Ok(())
    }

    pub fn get_http(&self, url: &str) -> Result<Option<CachedHttp>> {
        Ok(self
            .db
            .query_row("SELECT etag, last_modified, expires, body FROM http_cache WHERE url = ?", [url], |r| {
                Ok(CachedHttp { etag: r.get(0)?, last_modified: r.get(1)?, expires: r.get(2)?, body: r.get(3)? })
            })
            .optional()?)
    }

    pub fn put_http(&self, url: &str, body: &[u8], etag: Option<&str>, last_modified: Option<&str>, ttl: f64) -> Result<()> {
        if body.len() > HTTP_CACHE_MAX_BYTES {
            return Ok(());
        }
        let now = now();
        self.db.execute(
            "INSERT OR REPLACE INTO http_cache VALUES (?, ?, ?, ?, ?, ?)",
            params![url, etag, last_modified, now + ttl, body, now],
        )?;
        self.db.execute(
            "DELETE FROM http_cache WHERE url NOT IN (SELECT url FROM http_cache ORDER BY updated_at DESC LIMIT ?)",
            [HTTP_CACHE_MAX_ROWS],
        )?;
        Ok(())
    }

    pub fn delete_http(&self, url: &str) -> Result<()> {
        self.db.execute("DELETE FROM http_cache WHERE url = ?", [url])?;
        Ok(())
    }

    pub fn touch_http(&self, url: &str, ttl: f64, etag: Option<&str>, last_modified: Option<&str>) -> Result<()> {
        let now = now();
        self.db.execute(
            "UPDATE http_cache SET expires = ?, updated_at = ?, etag = COALESCE(?, etag), \
             last_modified = COALESCE(?, last_modified) WHERE url = ?",
            params![now + ttl, now, etag, last_modified, url],
        )?;
        Ok(())
    }

    pub fn is_rate_limited(&self, provider: &str) -> bool {
        let until: rusqlite::Result<f64> = self.db.query_row(
            "SELECT rate_limited_until FROM provider_state WHERE provider = ?",
            [provider],
            |r| r.get(0),
        );
        until.is_ok_and(|until| until > now())
    }

    pub fn mark_rate_limited(&self, provider: &str, cooldown: f64) -> Result<()> {
        let now = now();
        self.db.execute(
            "INSERT OR REPLACE INTO provider_state VALUES (?, ?, 'rate_limited', ?)",
            params![provider, now + cooldown, now],
        )?;
        Ok(())
    }

    /// Evict package files in LFU (then oldest-used) order, keeping metadata.
    /// Returns the evicted directories and whether the cache is still over capacity.
    pub fn evict_to_capacity(
        &self,
        max_skills: u64,
        max_bytes: u64,
        protected: &BTreeSet<String>,
        keep_dir: Option<&str>,
    ) -> Result<(Vec<String>, bool)> {
        let (mut skills, mut bytes): (u64, u64) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0) FROM catalog_skills WHERE cached = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let exclude = if protected.is_empty() {
            String::new()
        } else {
            format!("AND skill_id NOT IN ({})", placeholders(protected.len()))
        };
        let sql = format!(
            "SELECT skill_id, cache_dir, disk_bytes, payload_json FROM catalog_skills WHERE cached = 1 {exclude} \
             ORDER BY use_count ASC, last_used_seq ASC, cached_at ASC, skill_id ASC LIMIT 1"
        );
        let mut evicted = Vec::new();
        while skills > max_skills || bytes > max_bytes {
            let victim: Option<(String, Option<String>, u64, String)> = self
                .db
                .query_row(&sql, params_from_iter(protected), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .optional()?;
            let Some((sid, dir, size, payload)) = victim else { break };
            let payload = match serde_json::from_str::<Map<String, Value>>(&payload) {
                Ok(mut data) => {
                    data.insert("materialized".into(), Value::Bool(false));
                    data.insert("skill_path".into(), Value::String(String::new()));
                    serde_json::to_string(&data)?
                }
                Err(_) => payload,
            };
            self.db.execute(
                "UPDATE catalog_skills SET cached = 0, cache_dir = NULL, disk_bytes = 0, cached_at = 0, \
                 payload_json = ?, updated_at = ? WHERE skill_id = ?",
                params![payload, now(), sid],
            )?;
            if let Some(dir) = dir.filter(|d| !d.is_empty() && keep_dir != Some(d)) {
                evicted.push(dir);
            }
            skills -= 1;
            bytes = bytes.saturating_sub(size);
        }
        Ok((evicted, skills > max_skills || bytes > max_bytes))
    }

    /// Record a verified on-disk package and enforce LFU capacity.
    pub fn commit_cached_skill(
        &self,
        record: &PackageRecord<'_>,
        max_skills: u64,
        max_bytes: u64,
        protected: &BTreeSet<String>,
    ) -> Result<Vec<String>> {
        if record.disk_bytes > max_bytes {
            return Err(Error::discovery("package_exceeds_cache_capacity"));
        }
        let skill = record.skill;
        let now = now();
        let existing: Option<(i64, f64, i64)> = self
            .db
            .query_row(
                "SELECT use_count, last_used_at, last_used_seq FROM catalog_skills WHERE skill_id = ?",
                [&skill.skill_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (use_count, used_at, used_seq) = existing.unwrap_or((0, 0.0, 0));
        self.db.execute(
            "INSERT OR REPLACE INTO catalog_skills (skill_id, identity, repo, skill_path, revision, basis, retrieval, \
             license_path, name, description, license_spdx, token_estimate, payload_json, cached, cache_dir, disk_bytes, \
             use_count, last_used_at, last_used_seq, cached_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, 'github_api', NULL, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)",
            params![
                skill.skill_id,
                skill.skill_id,
                record.repo,
                record.skill_path,
                record.revision,
                record.basis,
                skill.name,
                skill.description,
                skill.license_verdict.as_ref().map_or("UNKNOWN", |l| &l.spdx_id),
                skill.token_estimate,
                serde_json::to_string(&skill.to_value())?,
                record.cache_dir,
                record.disk_bytes,
                use_count,
                used_at,
                used_seq,
                now,
                now
            ],
        )?;
        let mut protected = protected.clone();
        protected.insert(skill.skill_id.clone());
        Ok(self.evict_to_capacity(max_skills, max_bytes, &protected, Some(record.cache_dir))?.0)
    }

    pub fn record_successful_load(&self, sid: &str) -> Result<()> {
        self.db.execute(
            "UPDATE catalog_skills SET use_count = use_count + 1, last_used_at = ?, \
             last_used_seq = (SELECT COALESCE(MAX(last_used_seq), 0) + 1 FROM catalog_skills) WHERE skill_id = ?",
            params![now(), sid],
        )?;
        Ok(())
    }

    pub fn cached_package(&self, sid: &str) -> Result<Option<CachedPackage>> {
        Ok(self
            .db
            .query_row(
                "SELECT revision, skill_path, cache_dir, payload_json, basis FROM catalog_skills WHERE skill_id = ?",
                [sid],
                |r| {
                    Ok(CachedPackage {
                        revision: r.get(0)?,
                        skill_path: r.get(1)?,
                        cache_dir: r.get(2)?,
                        payload: r.get(3)?,
                        basis: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn rejection(&self, sid: &str, basis: &str, revision: &str) -> Result<Option<(String, String)>> {
        Ok(self
            .db
            .query_row(
                "SELECT code, reason FROM skill_rejections WHERE skill_id = ? AND basis = ? AND revision = ?",
                [sid, basis, revision],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Latest rejection as `(revision, code, reason, checked_at)`.
    pub fn latest_rejection(&self, sid: &str, basis: &str, revision: Option<&str>) -> Result<Option<(String, String, String, f64)>> {
        Ok(self
            .db
            .query_row(
                "SELECT revision, code, reason, checked_at FROM skill_rejections \
                 WHERE skill_id = ?1 AND basis = ?2 AND (?3 IS NULL OR revision = ?3) ORDER BY checked_at DESC LIMIT 1",
                params![sid, basis, revision],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?)
    }

    pub fn touch_rejection(&self, sid: &str, basis: &str, revision: &str) -> Result<()> {
        self.db.execute(
            "UPDATE skill_rejections SET checked_at = ? WHERE skill_id = ? AND basis = ? AND revision = ?",
            params![now(), sid, basis, revision],
        )?;
        Ok(())
    }

    pub fn put_rejection(&self, sid: &str, basis: &str, revision: &str, code: &str, reason: &str) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO skill_rejections VALUES (?, ?, ?, ?, ?, ?)",
            params![sid, basis, revision, code, reason, now()],
        )?;
        Ok(())
    }

    fn observations(&self, sql: &str, args: &[String]) -> Result<Vec<Observation>> {
        let mut statement = self.db.prepare(sql)?;
        let rows = statement.query_map(params_from_iter(args), |r| {
            Ok(Observation {
                skill_id: r.get(0)?,
                repo: r.get(1)?,
                path: r.get(2)?,
                revision: r.get(3)?,
                present: r.get(4)?,
                stars: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Observed tree entries for the given IDs, then literal ID/path matches.
    pub fn discovered(&self, ids: &[String], parts: &[String], limit: u64) -> Result<Vec<Observation>> {
        let base = "SELECT skill_id, repo, path, revision, present, stars FROM discovered_skills WHERE ";
        let mut rows = if ids.is_empty() {
            Vec::new()
        } else {
            self.observations(&format!("{base}skill_id IN ({})", placeholders(ids.len())), ids)?
        };
        let literal = vec!["instr(skill_id, ?) OR instr(lower(substr(path, 1, length(path) - 8)), ?)"; parts.len()].join(" OR ");
        let args: Vec<String> = parts.iter().flat_map(|p| [p.to_lowercase(), p.to_lowercase()]).collect();
        rows.extend(self.observations(&format!("{base}({literal}) ORDER BY present DESC, skill_id LIMIT {limit}"), &args)?);
        Ok(rows)
    }

    pub fn observation(&self, sid: &str) -> Result<Option<Observation>> {
        let sql = "SELECT skill_id, repo, path, revision, present, stars FROM discovered_skills WHERE skill_id = ?";
        Ok(self.observations(sql, &[sid.to_string()])?.pop())
    }

    /// The last complete tree of a repository: its revision and the paths present in it.
    pub fn tree_observation(&self, repo: &str) -> Result<Option<(String, Vec<String>)>> {
        let revision: Option<String> = self
            .db
            .query_row("SELECT revision FROM repo_tree_observations WHERE repo = ?", [repo], |r| r.get(0))
            .optional()?;
        let Some(revision) = revision else { return Ok(None) };
        let mut statement = self.db.prepare("SELECT path FROM discovered_skills WHERE repo = ? AND present = 1")?;
        let paths = statement.query_map([repo], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(Some((revision, paths)))
    }

    /// Verified rows matching the IDs or literal query parts, as result fields.
    pub fn verified_matches(&self, basis: &str, ids: &[String], parts: &[String], limit: u64) -> Result<Vec<VerifiedRow>> {
        let base = "SELECT c.skill_id, c.repo, c.name, c.description, c.token_estimate, c.revision, p.installs, p.stars, \
                    c.skill_path FROM catalog_skills c LEFT JOIN skill_popularity p USING (skill_id) \
                    LEFT JOIN discovered_skills d ON d.repo = c.repo AND d.path = c.skill_path \
                    WHERE c.basis = ? AND d.present IS NOT 0 AND ";
        let query = |sql: String, args: Vec<String>| -> Result<Vec<VerifiedRow>> {
            let mut statement = self.db.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(args), |r| {
                Ok(VerifiedRow {
                    skill_id: r.get(0)?,
                    repo: r.get(1)?,
                    name: r.get(2)?,
                    description: r.get(3)?,
                    tokens: r.get(4)?,
                    revision: r.get(5)?,
                    installs: r.get(6)?,
                    stars: r.get(7)?,
                    path: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        let mut rows = Vec::new();
        if !ids.is_empty() {
            let args = std::iter::once(basis.to_string()).chain(ids.iter().cloned()).collect();
            rows = query(format!("{base}c.skill_id IN ({})", placeholders(ids.len())), args)?;
        }
        let literal = vec![
            "instr(lower(c.skill_id), ?) OR instr(lower(c.name), ?) OR instr(lower(c.description), ?)";
            parts.len()
        ]
        .join(" OR ");
        let args = std::iter::once(basis.to_string())
            .chain(parts.iter().flat_map(|p| std::iter::repeat_n(p.to_lowercase(), 3)))
            .collect();
        for row in query(format!("{base}({literal}) ORDER BY c.skill_id LIMIT {limit}"), args)? {
            if !rows.iter().any(|r| r.skill_id == row.skill_id) {
                rows.push(row);
            }
        }
        Ok(rows)
    }
}

pub struct VerifiedRow {
    pub skill_id: String,
    pub repo: String,
    pub name: String,
    pub description: String,
    pub tokens: i64,
    pub revision: String,
    pub installs: Option<i64>,
    pub stars: Option<i64>,
    pub path: String,
}

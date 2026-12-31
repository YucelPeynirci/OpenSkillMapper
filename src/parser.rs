//! Parser for Agent Skills (`SKILL.md`) bundles.

use crate::provenance::MAX_FILE_BYTES;
use crate::util::{file_name, head_chars, posix, resolve, split_lines, walk};
use crate::{Error, Result, RuntimeRequirements, SkillRecord};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SKILL_FILENAMES: [&str; 3] = ["SKILL.md", "skill.md", "skills.md"];
const SKIP_DIRS: [&str; 4] = [".git", ".venv", "node_modules", "__pycache__"];

static FRONTMATTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\A\s*---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\z)").unwrap());
static HEADING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^#{1,3}\s+(.+?)\s*$").unwrap());
static USE_WHEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:use when|when to use|trigger(?:s)?):?\s*([^.\n]+)").unwrap());
static INTEGER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A-?\d+\z").unwrap());
static DECIMAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A-?\d+\.\d+\z").unwrap());
static LIST_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[,;]\s*").unwrap());
static WHITESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static NON_SLUG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").unwrap());

fn parse_scalar(raw: &str) -> Value {
    let val = raw.trim();
    if val.is_empty() {
        return Value::String(String::new());
    }
    for quote in ['"', '\''] {
        if val.starts_with(quote) && val.ends_with(quote) {
            return Value::String(val.get(1..val.len() - 1).unwrap_or("").to_string());
        }
    }
    match val.to_lowercase().as_str() {
        "true" => return Value::Bool(true),
        "false" => return Value::Bool(false),
        "null" | "none" | "~" => return Value::Null,
        _ => {}
    }
    if let Some(inner) = val.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        return Value::Array(inner.split(',').filter(|p| !p.trim().is_empty()).map(parse_scalar).collect());
    }
    if INTEGER.is_match(val) {
        if let Ok(n) = val.parse::<i64>() {
            return Value::from(n);
        }
    }
    if DECIMAL.is_match(val) {
        if let Ok(n) = val.parse::<f64>() {
            return Value::from(n);
        }
    }
    Value::String(val.to_string())
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Safe YAML subset for common Agent Skills frontmatter.
pub fn parse_yaml_subset(text: &str) -> Map<String, Value> {
    let mut root = Value::Object(Map::new());
    // Each open container is addressed by its key path from the root.
    let mut stack: Vec<(isize, Vec<String>)> = vec![(-1, Vec::new())];
    let lines = split_lines(text);
    let mut idx = 0;
    while idx < lines.len() {
        let raw = lines[idx];
        let stripped = raw.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = indent_of(raw);
        while stack.len() > 1 && indent as isize <= stack[stack.len() - 1].0 {
            stack.pop();
        }
        let path = stack[stack.len() - 1].1.clone();
        let mut parent = &mut root;
        for key in &path {
            parent = &mut parent[key.as_str()];
        }
        if let Some(item) = stripped.strip_prefix("- ") {
            if let Value::Array(list) = parent {
                list.push(parse_scalar(item.trim()));
            }
            idx += 1;
            continue;
        }
        if let (Some((key, rest)), Value::Object(map)) = (stripped.split_once(':'), parent) {
            let key = key.trim().trim_matches(['\'', '"']).to_string();
            let rest = rest.trim();
            if matches!(rest, "|" | ">" | "|-" | ">-") {
                let mut block = Vec::new();
                idx += 1;
                while idx < lines.len() {
                    let next = lines[idx];
                    if !next.trim().is_empty() && indent_of(next) <= indent {
                        break;
                    }
                    block.push(next.trim());
                    idx += 1;
                }
                block.retain(|b| !b.is_empty());
                map.insert(key, Value::String(block.join(" ")));
                continue;
            }
            if rest.is_empty() {
                let next = lines[idx + 1..]
                    .iter()
                    .map(|l| l.trim())
                    .find(|l| !l.is_empty() && !l.starts_with('#'));
                let container = if next.is_some_and(|l| l.starts_with("- ")) {
                    Value::Array(Vec::new())
                } else {
                    Value::Object(Map::new())
                };
                map.insert(key.clone(), container);
                let mut child = path;
                child.push(key);
                stack.push((indent as isize, child));
            } else {
                map.insert(key, parse_scalar(rest));
            }
        }
        idx += 1;
    }
    match root {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Split a `SKILL.md` string into its frontmatter map and markdown body.
pub fn parse_frontmatter(markdown: &str) -> (Map<String, Value>, String) {
    match FRONTMATTER.captures(markdown) {
        None => (Map::new(), markdown.trim().to_string()),
        Some(found) => {
            let body = markdown[found.get(0).unwrap().end()..].trim().to_string();
            (parse_yaml_subset(&found[1]), body)
        }
    }
}

/// The text of a scalar the way it appears in a manifest.
fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn str_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => {
            LIST_SPLIT.split(s).map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
        }
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| scalar_text(v).trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn as_map(value: Option<&Value>) -> Map<String, Value> {
    value.and_then(Value::as_object).cloned().unwrap_or_default()
}

pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values.into_iter().filter(|v| seen.insert(v.clone())).collect()
}

fn infer_category(skill_dir: &Path, meta: &Map<String, Value>, nested: &[&Map<String, Value>], front: &Map<String, Value>, tags: &[String]) -> String {
    let candidates = [front.get("category"), meta.get("category")]
        .into_iter()
        .chain(nested.iter().map(|sub| sub.get("category")));
    for candidate in candidates.flatten().filter_map(Value::as_str) {
        if !candidate.trim().is_empty() {
            return candidate.trim().to_lowercase();
        }
    }
    let parent = skill_dir.parent().map(file_name).unwrap_or_default().to_lowercase();
    if !matches!(parent.as_str(), "" | "skills" | "shared-skills" | ".") {
        return parent;
    }
    tags.first().map(|t| t.to_lowercase()).unwrap_or_else(|| "general".into())
}

fn extract_requirements(front: &Map<String, Value>) -> RuntimeRequirements {
    let meta = as_map(front.get("metadata"));
    let nested: Vec<&Map<String, Value>> = meta.values().filter_map(Value::as_object).collect();
    let mut blocks = vec![as_map(front.get("requires")), as_map(meta.get("requires"))];
    blocks.extend(nested.iter().map(|sub| as_map(sub.get("requires"))));

    let mut os = BTreeSet::new();
    let (mut bins, mut any_bins, mut env, mut tools) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    os.extend(str_list(front.get("os")));
    os.extend(str_list(meta.get("os")));
    tools.extend(str_list(front.get("allowed-tools")));
    for sub in &nested {
        os.extend(str_list(sub.get("os")));
        if let Some(primary) = sub.get("primaryEnv").and_then(Value::as_str) {
            if !primary.trim().is_empty() {
                env.insert(primary.trim().to_string());
            }
        }
    }
    for block in &blocks {
        os.extend(str_list(block.get("os")));
        bins.extend(str_list(block.get("bins")));
        any_bins.extend(str_list(block.get("anyBins")));
        any_bins.extend(str_list(block.get("any_bins")));
        env.extend(str_list(block.get("env")));
        tools.extend(str_list(block.get("tools")));
    }
    let mut os_list: Vec<String> = os.into_iter().map(|o| o.to_lowercase()).collect();
    os_list.sort();
    RuntimeRequirements {
        os_list,
        required_bins: bins.into_iter().collect(),
        any_bins: any_bins.into_iter().collect(),
        required_env: env.into_iter().collect(),
        required_tools: tools.into_iter().collect(),
    }
}

pub fn find_skill_file(skill_dir: &Path) -> Option<PathBuf> {
    SKILL_FILENAMES.iter().map(|name| skill_dir.join(name)).find(|p| p.is_file())
}

fn read_skill_file(path: &Path) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    fs::File::open(path)?.take(MAX_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        return Err(Error::UnsafeTree(format!("Skill file is too large: {}", path.display())));
    }
    Ok(raw)
}

/// Parse a skill directory containing `SKILL.md` and optional supporting files.
pub fn parse_skill_dir(skill_dir: &Path, source_prefix: &str) -> Result<SkillRecord> {
    let skill_dir = resolve(skill_dir);
    let skill_file = find_skill_file(&skill_dir)
        .ok_or_else(|| Error::NotFound(format!("No SKILL.md found in {}", skill_dir.display())))?;
    if crate::util::is_symlink(&skill_file) {
        return Err(Error::UnsafeTree(format!("Skill file is a symlink: {}", skill_file.display())));
    }
    let raw = String::from_utf8_lossy(&read_skill_file(&skill_file)?).replace("\r\n", "\n").replace('\r', "\n");
    let (front, body) = parse_frontmatter(&raw);
    let meta = as_map(front.get("metadata"));
    let nested: Vec<&Map<String, Value>> = meta.values().filter_map(Value::as_object).collect();

    let dir_name = file_name(&skill_dir);
    let text_of = |key: &str| front.get(key).filter(|v| truthy(v)).map(scalar_text);
    let name = text_of("name").unwrap_or_else(|| dir_name.clone()).trim().to_string();
    let mut description = text_of("description").unwrap_or_default().trim().to_string();
    if description.is_empty() {
        if let Some(para) = body.split("\n\n").map(str::trim).find(|p| !p.is_empty() && !p.starts_with('#')) {
            description = head_chars(&WHITESPACE.replace_all(para, " "), 280).to_string();
        }
    }

    let collect = |key: &str| {
        let mut out = str_list(front.get(key));
        out.extend(str_list(meta.get(key)));
        for sub in &nested {
            out.extend(str_list(sub.get(key)));
        }
        out
    };
    let tags = unique(collect("tags").into_iter().map(|t| t.to_lowercase()));
    let mut triggers = collect("triggers");
    let scanned = format!("{description}\n{}", head_chars(&body, 2000));
    for found in USE_WHEN.captures_iter(&scanned) {
        let phrase = found[1].trim_matches([' ', '.', ':', ';', ',', '-']);
        if phrase.chars().count() >= 4 {
            triggers.push(phrase.to_string());
        }
    }
    let mut triggers = unique(triggers);
    triggers.truncate(12);
    let headings = HEADING.captures_iter(&body).take(6).map(|c| c[1].trim().to_lowercase());
    let capabilities = unique(tags.iter().cloned().chain(headings));

    let supporting_files = walk(&skill_dir, &["__pycache__"])?
        .into_iter()
        .filter(|(path, _)| path.is_file() && *path != skill_file)
        .filter_map(|(path, _)| {
            let rel = path.strip_prefix(&skill_dir).ok()?;
            let hidden = rel.components().any(|c| c.as_os_str().to_string_lossy().starts_with(".git"));
            (!hidden).then(|| posix(rel))
        })
        .collect();

    let slug_source = if name.is_empty() { &dir_name } else { &name };
    let slug = NON_SLUG
        .replace_all(&slug_source.trim().to_lowercase(), "-")
        .trim_matches('-')
        .to_string();
    let base_id = if slug.is_empty() { "unnamed-skill".to_string() } else { slug };
    let skill_id = if source_prefix.is_empty() { base_id } else { format!("{source_prefix}:{base_id}") };

    Ok(SkillRecord {
        skill_id,
        category: infer_category(&skill_dir, &meta, &nested, &front, &tags),
        related_skills: unique(collect("related_skills").into_iter().map(|r| r.to_lowercase())),
        conflicts_with: unique(collect("conflicts_with").into_iter().map(|c| c.to_lowercase())),
        name,
        description,
        body,
        tags,
        triggers,
        capabilities,
        token_estimate: estimate_tokens(&raw),
        skill_path: skill_dir.to_string_lossy().into_owned(),
        supporting_files,
        requirements: extract_requirements(&front),
        frontmatter: front,
        provenance: None,
        license_verdict: None,
        security_report: None,
        materialized: true,
    })
}

/// Recursively find skill directories under `root` without following symlinks.
pub fn discover_skill_dirs(root: &Path) -> Result<Vec<PathBuf>> {
    let root = resolve(root);
    if find_skill_file(&root).is_some() {
        return Ok(vec![root]);
    }
    let mut found = BTreeSet::new();
    for (path, meta) in walk(&root, &SKIP_DIRS)? {
        if !meta.is_dir() && SKILL_FILENAMES.iter().any(|n| file_name(&path) == *n) {
            if let Some(parent) = path.parent() {
                found.insert(parent.to_path_buf());
            }
        }
    }
    Ok(found.into_iter().collect())
}

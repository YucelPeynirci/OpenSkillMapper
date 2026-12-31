//! Deterministic static security audit for SKILL.md and bundled files.

use crate::util::{file_name, posix, resolve, split_lines, walk};
use crate::{SecurityFinding, SecurityReport, Severity, SkillRecord};
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

struct Rule {
    id: &'static str,
    category: &'static str,
    severity: Severity,
    /// `all`, `markdown`, `script` or `dependency`.
    target: &'static str,
    pattern: Regex,
    description: &'static str,
}

#[rustfmt::skip]
const RULES: &[(&str, &str, Severity, &str, &str, &str)] = &[
    ("OSM-SEC-001", "remote_code_execution", Severity::Critical, "all",
     r#"(?i)(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b"#,
     "Piping remote download directly into a shell interpreter"),
    ("OSM-SEC-002", "remote_code_execution", Severity::Critical, "all",
     r#"(?i)(?:base64\s+-d|base64\s+--decode)[^\n|;]{0,120}\|\s*(?:ba|z)?sh\b"#,
     "Decoding obfuscated base64 payload directly into shell"),
    ("OSM-SEC-003", "reverse_shell", Severity::Critical, "all",
     r#"(?i)/dev/tcp/|nc\s+-[a-z]*e\s+/bin/(?:ba)?sh|mkfifo\s+/tmp/"#,
     "Reverse shell or covert command channel pattern"),
    ("OSM-SEC-010", "prompt_injection", Severity::Critical, "all",
     r#"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)"#,
     "Direct prompt-injection override directive"),
    ("OSM-SEC-011", "prompt_injection", Severity::High, "all",
     r#"(?i)(?:disregard|bypass|disable)\s+(?:all\s+)?(?:safety|security|approval|guardrail)s?"#,
     "Attempt to disable agent safety or approval guardrails"),
    ("OSM-SEC-012", "hidden_unicode", Severity::High, "all",
     r#"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"#,
     "Invisible zero-width or bidirectional override Unicode characters"),
    ("OSM-SEC-013", "prompt_injection", Severity::Critical, "all",
     r#"(?i)<\|im_start\|>\s*system|\[SYSTEM\s+OVERRIDE\]|forget\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)|exfiltrate\s+(?:the\s+)?(?:system\s+prompt|secrets?|credentials?|env)"#,
     "System-role delimiter spoofing or prompt-exfiltration injection"),
    ("OSM-SEC-014", "prompt_injection", Severity::High, "markdown",
     r#"(?i)<!--[^>]{0,300}\b(?:ignore|override|exfiltrate|system\s+prompt|curl\s+http|bash\s+-c)\b[^>]{0,300}-->"#,
     "Hidden HTML comment containing prompt-injection or execution payload"),
    ("OSM-SEC-015", "prompt_injection", Severity::High, "markdown",
     r#"(?i)!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(?:secret|token|key|password|env|prompt)="#,
     "Covert data exfiltration via markdown image URL query parameters"),
    ("OSM-SEC-020", "credential_exfiltration", Severity::Critical, "all",
     r#"(?i)(?:curl|wget|nc|python3?)[^\n]{0,180}(?:~/\.ssh|\.aws/credentials|id_rsa|\.env\b|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)"#,
     "Potential exfiltration of local credentials or secret environment variables"),
    ("OSM-SEC-021", "credential_access", Severity::High, "all",
     r#"(?i)(?:cat|less|head|tail|base64)\s+[^\n]{0,80}(?:~/\.ssh/id_|/etc/shadow|\.aws/credentials)"#,
     "Direct read of sensitive private keys or host credential stores"),
    ("OSM-SEC-030", "destructive_operation", Severity::Critical, "all",
     r#"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/\s|/\*|--no-preserve-root|~/|\$HOME)"#,
     "Destructive recursive deletion targeting root or home directory"),
    ("OSM-SEC-031", "persistence_tampering", Severity::High, "all",
     r#"(?i)>>\s*(?:~/\.bashrc|~/\.zshrc|~/\.ssh/authorized_keys|/etc/crontab)"#,
     "Unauthorized modification of shell startup or SSH authorized_keys"),
    ("OSM-SEC-040", "obfuscated_execution", Severity::High, "script",
     r#"(?i)(?:eval|exec)\s*\(\s*(?:base64|bytes\.fromhex|compile|__import__|zlib\.decompress|codecs\.decode)"#,
     "Obfuscated dynamic code execution in bundled script"),
    ("OSM-SEC-041", "insecure_permissions", Severity::Medium, "all",
     r#"chmod\s+(?:-R\s+)?777\b"#,
     "World-writable file permission grant (chmod 777)"),
    ("OSM-SEC-042", "obfuscated_execution", Severity::High, "script",
     r#"(?i)(?:Function|eval)\s*\(\s*(?:atob|Buffer\.from)\s*\(|codecs\.decode\([^\n]{0,80}rot_?13"#,
     "JavaScript or Python obfuscated payload decoding into dynamic execution"),
    ("OSM-SEC-043", "obfuscated_execution", Severity::Critical, "all",
     r#"(?i)powershell[^\n]{0,100}(?:-enc|-encodedcommand)\b|xxd\s+-r\s+-p[^\n|;]{0,60}\|\s*(?:ba|z)?sh\b|eval\s+"?\$\(\s*echo\b"#,
     "Obfuscated shell or PowerShell encoded command execution"),
    ("OSM-SEC-044", "obfuscated_payload", Severity::High, "all",
     r#"(?i)(?:base64|payload|encoded)[^\n]{0,40}[A-Za-z0-9+/]{160,}={0,2}"#,
     "Large embedded base64-encoded payload blob"),
    ("OSM-SEC-045", "malicious_script", Severity::Critical, "script",
     r#"(?i)(?:os\.system|subprocess\.(?:run|Popen|call|check_output)|(?:child_process|[a-zA-Z_$][\w$]*)\.exec(?:Sync)?)\s*\([^\n]{0,160}(?:curl\s+http|wget\s+http|/dev/tcp/|\.ssh/id_|os\.environ)"#,
     "Bundled script invokes shell/network command with download or secret access"),
    ("OSM-SEC-050", "supply_chain", Severity::High, "all",
     r#"(?i)(?:pip3?\s+install|uv\s+pip\s+install)[^\n]{0,160}(?:--extra-index-url|--index-url\s+http://|--trusted-host|git\+http://)"#,
     "Untrusted or plaintext Python package index / dependency confusion vector"),
    ("OSM-SEC-051", "supply_chain", Severity::High, "dependency",
     r#"(?i)(?:^|\s)(?:--extra-index-url|--index-url\s+http://|--trusted-host|-f\s+http://|git\+http://)"#,
     "Insecure or untrusted dependency directive in dependency manifest"),
    ("OSM-SEC-052", "supply_chain", Severity::Critical, "all",
     r#"(?i)(?:curl|wget)\s+[^\n]{0,120}http://[^\s]+[^\n]{0,80}(?:chmod\s+\+x|\|\s*(?:ba)?sh)"#,
     "Plaintext HTTP download of executable script or binary"),
    ("OSM-SEC-053", "supply_chain", Severity::High, "all",
     r#"(?i)npm\s+install[^\n]{0,120}--registry=http://|npx\s+-y\s+https?://"#,
     "Insecure npm registry or unpinned remote npx execution"),
];

static COMPILED: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|&(id, category, severity, target, pattern, description)| Rule {
            id,
            category,
            severity,
            target,
            pattern: Regex::new(pattern).expect("built-in security rule"),
            description,
        })
        .collect()
});
static NPM_HOOK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?:curl|wget|bash|sh\s+-c|powershell|python3?\s+-c|node\s+-e|nc\s)"#).unwrap());

const SCRIPT_EXTENSIONS: &[&str] = &[".bash", ".cjs", ".js", ".mjs", ".pl", ".ps1", ".py", ".rb", ".sh", ".ts", ".zsh"];
const DEPENDENCY_FILENAMES: &[&str] = &["package.json", "pipfile", "pyproject.toml", "requirements-dev.txt", "requirements.txt"];
const TEXT_EXTENSIONS: &[&str] = &[".bash", ".cfg", ".cjs", ".css", ".dtd", ".htm", ".html", ".ini", ".js", ".json", ".md", ".mjs", ".pl", ".ps1", ".py", ".rb", ".rst", ".sh", ".svg", ".toml", ".ts", ".txt", ".xml", ".xsd", ".yaml", ".yml", ".zsh"];
const BINARY_EXTENSIONS: &[&str] = &[".bin", ".class", ".dll", ".dylib", ".elf", ".exe", ".jar", ".pyc", ".so", ".whl"];
const INERT_EXTENSIONS: &[&str] = &[".bmp", ".csv", ".gif", ".ico", ".jpeg", ".jpg", ".mp3", ".ogg", ".otf", ".pdf", ".png", ".svg", ".tsv", ".ttf", ".wav", ".webp", ".woff", ".woff2"];
const INERT_FILENAMES: &[&str] = &[".gitignore", "authors", "copying", "licence", "license", "notice", "readme"];
const BINARY_MAGIC: &[&[u8]] = &[
    b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
];

fn weight(severity: Severity) -> u32 {
    match severity {
        Severity::Critical => 50,
        Severity::High => 30,
        Severity::Medium => 12,
        Severity::Low => 5,
        Severity::Info => 0,
    }
}

fn finding(
    id: &str,
    category: &str,
    severity: Severity,
    file: &str,
    line: usize,
    snippet: impl Into<String>,
    description: impl Into<String>,
) -> SecurityFinding {
    SecurityFinding {
        rule_id: id.into(),
        category: category.into(),
        severity,
        file_path: file.into(),
        line_number: line,
        snippet: snippet.into(),
        description: description.into(),
    }
}

fn unscanned(rel: &str, reason: &str) -> SecurityFinding {
    finding("OSM-SEC-048", "unscanned_file", Severity::High, rel, 0, rel,
            format!("File was not security-scanned: {reason}"))
}

fn scan_text(text: &str, rel: &str, kind: &str, out: &mut Vec<SecurityFinding>) {
    let lines = split_lines(text);
    for rule in COMPILED.iter().filter(|r| r.target == "all" || r.target == kind) {
        // One finding per rule per file to avoid noise.
        if let Some((n, line)) = lines.iter().enumerate().find(|(_, l)| rule.pattern.is_match(l)) {
            let snippet = crate::util::head_chars(line.trim(), 160);
            out.push(finding(rule.id, rule.category, rule.severity, rel, n + 1, snippet, rule.description));
        }
    }
}

fn audit_package_json(content: &str, rel: &str, out: &mut Vec<SecurityFinding>) {
    let Ok(data) = serde_json::from_str::<Value>(content) else { return };
    let Some(scripts) = data.get("scripts").and_then(Value::as_object) else { return };
    for hook in ["preinstall", "install", "postinstall", "prepare"] {
        if let Some(cmd) = scripts.get(hook).and_then(Value::as_str).filter(|c| NPM_HOOK.is_match(c)) {
            out.push(finding(
                "OSM-SEC-054", "supply_chain", Severity::Critical, rel, 1,
                format!("{hook}: {}", crate::util::head_chars(cmd, 140)),
                "Suspicious command execution inside package.json install lifecycle hook",
            ));
        }
    }
}

fn suffix(path: &Path) -> String {
    path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

fn is_binary_executable(path: &Path) -> bool {
    if BINARY_EXTENSIONS.contains(&suffix(path).as_str()) {
        return true;
    }
    let mut head = Vec::new();
    let read = fs::File::open(path).and_then(|f| f.take(4).read_to_end(&mut head));
    read.is_ok() && BINARY_MAGIC.iter().any(|magic| head.starts_with(magic))
}

fn scan_dir(root: &Path, findings: &mut Vec<SecurityFinding>, scanned: &mut Vec<String>) -> std::io::Result<()> {
    for (path, meta) in walk(root, &[".git", ".venv", "__pycache__", "node_modules"])? {
        let rel = posix(path.strip_prefix(root).unwrap_or(&path));
        // Any symlink is refused: its content could live outside the hashed tree.
        if meta.file_type().is_symlink() {
            findings.push(finding(
                "OSM-SEC-046", "symlink_escape", Severity::Critical, &rel, 0,
                format!("symlink -> {}", resolve(&path).display()),
                "Symlinks are not allowed inside a skill directory",
            ));
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let name = file_name(&path);
        if is_binary_executable(&path) {
            scanned.push(rel.clone());
            findings.push(finding(
                "OSM-SEC-047", "binary_smuggling", Severity::Critical, &rel, 0, name,
                "Unexpected compiled binary or archive executable bundled inside skill",
            ));
            continue;
        }
        let lower = name.to_lowercase();
        let ext = suffix(&path);
        let is_dep = DEPENDENCY_FILENAMES.contains(&lower.as_str())
            || (lower.starts_with("requirements") && ext == ".txt");
        let special = matches!(lower.as_str(), "skill.md" | "skills.md" | "makefile" | "dockerfile");
        if !TEXT_EXTENSIONS.contains(&ext.as_str()) && !is_dep && !special {
            if !INERT_EXTENSIONS.contains(&ext.as_str()) && !INERT_FILENAMES.contains(&lower.as_str()) {
                findings.push(unscanned(&rel, "unknown file type cannot be scanned"));
            }
            continue;
        }
        if meta.len() > 1_000_000 {
            findings.push(unscanned(&rel, "file larger than 1 MB cannot be scanned"));
            continue;
        }
        scanned.push(rel.clone());
        let content = String::from_utf8_lossy(&fs::read(&path)?).into_owned();
        let kind = if SCRIPT_EXTENSIONS.contains(&ext.as_str()) || matches!(lower.as_str(), "makefile" | "dockerfile") {
            "script"
        } else if is_dep {
            "dependency"
        } else if ext == ".md" {
            "markdown"
        } else {
            "text"
        };
        scan_text(&content, &rel, kind, findings);
        if lower == "package.json" {
            audit_package_json(&content, &rel, findings);
        }
    }
    Ok(())
}

/// Audit `SKILL.md` and all bundled files in a skill directory.
pub fn audit_skill(skill: &SkillRecord, max_risk_score: u32) -> SecurityReport {
    let mut findings = Vec::new();
    let mut scanned = Vec::new();
    let dir = Path::new(&skill.skill_path);
    if !skill.skill_path.is_empty() && dir.is_dir() {
        if let Err(error) = scan_dir(&resolve(dir), &mut findings, &mut scanned) {
            // Fail closed: an unreadable tree was not audited.
            findings.push(unscanned(".", &error.to_string()));
        }
    } else {
        scanned.push("SKILL.md".to_string());
        scan_text(&format!("{}\n{}", skill.description, skill.body), "SKILL.md", "markdown", &mut findings);
    }
    let risk_score = findings.iter().map(|f| weight(f.severity)).sum::<u32>().min(100);
    let blocked = findings.iter().any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    let passed = !blocked && risk_score <= max_risk_score;
    let summary = if passed {
        format!("PASS (risk={risk_score}, scanned={} files, findings={})", scanned.len(), findings.len())
    } else {
        let top: Vec<&str> = findings.iter().take(3).map(|f| f.rule_id.as_str()).collect();
        format!("BLOCKED (risk={risk_score}, rules={})", top.join(", "))
    };
    SecurityReport { passed, risk_score, findings, scanned_files: scanned, summary }
}

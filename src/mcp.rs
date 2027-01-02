//! MCP server: JSON-RPC 2.0 over stdio or Streamable HTTP (2025-03-26).

use crate::catalog::{object, SkillCatalog, MAX_LOAD_SKILLS};
use crate::license::evaluate_license;
use crate::parser::parse_skill_dir;
use crate::security::audit_skill;
use crate::sources::{refresh_trusted_sources, Refresh};
use crate::util::{head_chars, random_hex, resolve};
use crate::{Error, IndexedSkills, LicensePolicy, Result, VERSION};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 2] = ["2025-03-26", "2024-11-05"];
const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const PUBLIC_BODY_BYTES: usize = 16 * 1024;
const SEARCH_GUIDANCE: &str = "Use public search expressions, preferably 1–3 words each. Separate independent \
capabilities with commas (e.g. game-design, playwright, neural-network). Avoid long or overly specific queries. \
If results are insufficient or the selected skill cannot be loaded, search again with broader keywords.";

pub struct McpServer {
    catalog: RwLock<Arc<SkillCatalog>>,
    indexed: IndexedSkills,
    cache_dir: PathBuf,
    allowed_roots: Vec<PathBuf>,
    sources_config: Option<PathBuf>,
    db_path: Option<PathBuf>,
    lock_path: Option<PathBuf>,
    public: bool,
    max_token_budget: Option<u64>,
    refresh: Mutex<()>,
}

#[derive(Default)]
pub struct McpOptions {
    pub allowed_roots: Vec<PathBuf>,
    pub sources_config: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub lock_path: Option<PathBuf>,
    /// Expose only search and verified loading; ignores the management and audit settings.
    pub public: bool,
    /// Upper bound on the tokens one load returns, applied even when the client omits a budget.
    pub max_token_budget: Option<u64>,
}

/// HTTP transport limits. Empty allowlists keep the loopback-only defaults.
#[derive(Default)]
pub struct HttpOptions {
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub max_concurrent: Option<usize>,
    pub max_response_bytes: Option<usize>,
}

fn int_argument(arguments: &Map<String, Value>, key: &str, default: i64) -> Result<usize> {
    let value = match arguments.get(key) {
        None => Some(default),
        Some(Value::String(s)) => s.trim().parse().ok(),
        Some(other) => other.as_i64().or_else(|| other.as_f64().map(|f| f as i64)),
    };
    value
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| Error::value(format!("{key} must be a non-negative integer")))
}

fn text_argument<'a>(arguments: &'a Map<String, Value>, key: &str) -> &'a str {
    arguments.get(key).and_then(Value::as_str).unwrap_or("")
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str], annotations: Value) -> Value {
    let mut schema = json!({"type": "object", "properties": properties});
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    json!({"name": name, "description": description, "inputSchema": schema, "annotations": annotations})
}

fn annotations(read_only: bool, idempotent: bool, open_world: bool) -> Value {
    json!({"readOnlyHint": read_only, "destructiveHint": false, "idempotentHint": idempotent,
           "openWorldHint": open_world})
}

fn rpc_error(id: Value, code: i64, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

impl McpServer {
    /// `indexed` supplies remote search and loading; `cache_dir` holds synced sources.
    pub fn new(catalog: SkillCatalog, indexed: IndexedSkills, cache_dir: PathBuf, options: McpOptions) -> Self {
        McpServer {
            catalog: RwLock::new(Arc::new(catalog)),
            indexed,
            cache_dir: resolve(cache_dir),
            allowed_roots: options.allowed_roots.iter().filter(|_| !options.public).map(resolve).collect(),
            sources_config: options.sources_config.filter(|_| !options.public).map(resolve),
            db_path: options.db_path.map(resolve),
            lock_path: options.lock_path.map(resolve),
            public: options.public,
            max_token_budget: options.max_token_budget,
            refresh: Mutex::new(()),
        }
    }

    pub fn catalog(&self) -> Arc<SkillCatalog> {
        self.catalog.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn check_allowed(&self, raw: &str) -> Result<PathBuf> {
        if self.allowed_roots.is_empty() {
            return Err(Error::Permission(
                "audit_skill is disabled: start the server with --allow-dir <directory> to permit reads".into(),
            ));
        }
        let path = resolve(raw);
        if self.allowed_roots.iter().any(|root| path.starts_with(root)) {
            return Ok(path);
        }
        Err(Error::Permission(format!("Path is outside the allowed directories: {raw}")))
    }

    fn instructions(&self) -> String {
        let catalog = self.catalog();
        let mut skills: Vec<_> = catalog.skills().collect();
        skills.sort_by(|a, b| (&a.category, &a.name).cmp(&(&b.category, &b.name)));
        let summary = if skills.is_empty() {
            "0 verified skills loaded.".to_string()
        } else {
            let names: Vec<&str> = skills.iter().take(18).map(|s| s.name.as_str()).collect();
            let more = skills.len() - names.len();
            let suffix = if more > 0 { format!(", ... (+{more} more)") } else { String::new() };
            format!("{} verified skills ({}{suffix})", skills.len(), names.join(", "))
        };
        format!(
            "OpenSkillMapper provides {summary}. Use a two-stage workflow: (1) call `search_skills` to inspect \
             matching skill metadata and token estimates, then (2) call `load_skills` with the exact `skill_ids` you \
             choose to retrieve verified original SKILL.md contents in one call. Use `load_skill_file` only when you \
             need a specific supporting file. {SEARCH_GUIDANCE}"
        )
    }

    fn list_tools(&self) -> Vec<Value> {
        let online = !self.indexed.is_offline();
        let search = format!(
            "Rank skills.sh and local metadata matches. {SEARCH_GUIDANCE} Up to three candidates may be enriched; \
             at most one may be verified. Returns metadata, not instructions. Do not submit secrets."
        );
        let mut tools = vec![
            tool(
                "search_skills",
                &search,
                json!({"query": {"type": "string", "maxLength": 512, "description": SEARCH_GUIDANCE},
                       "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50}}),
                &["query"],
                json!({"readOnlyHint": true, "openWorldHint": online}),
            ),
            tool(
                "load_skills",
                "Load verified original SKILL.md contents for a list of selected skill_ids in one call. Re-verifies \
                 SHA-256 integrity on disk (fail-closed on tampering). Never silently truncates or rewrites skill \
                 contents; when optional token_budget is provided, skills that do not fit are reported in \
                 `skipped_budget`. Read-only, never executes code.",
                json!({"skill_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                     "maxItems": MAX_LOAD_SKILLS,
                                     "description": "Exact skill_id values selected from search_skills."},
                       "token_budget": {"type": "integer", "minimum": 1, "description":
                            "Optional total token budget. Skills that do not fit are skipped and reported in skipped_budget without truncation."}}),
                &["skill_ids"],
                annotations(false, false, online && self.sources_config.is_some()),
            ),
            tool(
                "load_skill_file",
                "Read a specific verified supporting file (theme, reference, template, or script source) listed under \
                 supporting_files from a previous load_skills call. Re-verifies SHA-256; read-only, never executes code.",
                json!({"skill_id": {"type": "string"},
                       "file_path": {"type": "string", "description":
                            "Relative POSIX path listed in supporting_files (e.g. themes/midnight-galaxy.md)."},
                       "offset": {"type": "integer", "default": 0, "minimum": 0},
                       "max_chars": {"type": "integer", "default": 24000, "minimum": 200}}),
                &["skill_id", "file_path"],
                annotations(true, true, false),
            ),
        ];
        if self.sources_config.is_some() {
            tools.push(tool(
                "refresh_skills",
                "On-demand check for newly released skills and updates from configured trusted sources. Set apply=true \
                 to stage, license/security-audit, and promote updates into the catalog.",
                json!({"source_id": {"type": "string", "description": "Optional single source_id to check/refresh."},
                       "apply": {"type": "boolean", "default": false},
                       "ref": {"type": "string", "default": "HEAD"}}),
                &[],
                annotations(false, false, true),
            ));
        }
        if !self.allowed_roots.is_empty() {
            tools.push(tool(
                "audit_skill",
                "Run deterministic license and static security audit on a local skill directory.",
                json!({"path": {"type": "string"}}),
                &["path"],
                annotations(true, true, false),
            ));
        }
        tools
    }

    fn list_resources(&self) -> Vec<Value> {
        self.catalog()
            .skills()
            .map(|s| {
                json!({"uri": format!("skill://{}", s.skill_id), "name": s.name,
                       "description": head_chars(&s.description, 200), "mimeType": "text/markdown"})
            })
            .collect()
    }

    fn read_resource(&self, uri: &str) -> Result<Value> {
        let rest = uri
            .strip_prefix("skill://")
            .ok_or_else(|| Error::value(format!("Unsupported resource URI: {uri}")))?;
        let catalog = self.catalog();
        let (mime, mut entry) = match rest.split_once('/') {
            Some((skill, path)) => ("text/plain", catalog.load_skill_file(skill, path, 0, self.max_file_chars())?),
            None => ("text/markdown", crate::catalog::read_skill_entry(catalog.get_skill(rest)?)?),
        };
        let tokens = entry.get("token_estimate").and_then(Value::as_u64).unwrap_or(0);
        if mime == "text/markdown" && self.max_token_budget.is_some_and(|max| tokens > max) {
            return Err(Error::value("The skill exceeds the server's token budget."));
        }
        let text = entry.remove("content").unwrap_or_else(|| "".into());
        Ok(json!({"contents": [{"uri": uri, "mimeType": mime, "text": text}]}))
    }

    /// About four characters per token.
    fn max_file_chars(&self) -> Option<usize> {
        self.max_token_budget.map(|max| usize::try_from(max.saturating_mul(4)).unwrap_or(usize::MAX).max(200))
    }

    /// Filesystem and database errors can name server paths; public clients do not see them.
    fn client_message(&self, error: &Error) -> String {
        match error {
            Error::Io(_) | Error::Sqlite(_) | Error::UnsafeTree(_) | Error::Install(_) if self.public => {
                "The server could not complete the request.".to_string()
            }
            other => other.to_string(),
        }
    }

    pub fn call_tool(&self, name: &str, arguments: &Map<String, Value>) -> Result<Value> {
        if self.public && !matches!(name, "search_skills" | "load_skills" | "load_skill_file") {
            return Err(Error::value(format!("Unknown tool: {name}")));
        }
        match name {
            "search_skills" => {
                let query = arguments.get("query").and_then(Value::as_str).ok_or_else(|| {
                    Error::value("query must be a comma-separated string of at most 512 characters")
                })?;
                let limit = match arguments.get("limit") {
                    None => Some(10),
                    Some(value) => value.as_u64(),
                };
                let limit = limit.ok_or_else(|| Error::value("limit must be an integer from 1 to 50"))?;
                self.indexed.search(&self.catalog(), query, limit)
            }
            "load_skills" => {
                let ids: Vec<String> = arguments
                    .get("skill_ids")
                    .filter(|v| v.is_array())
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .ok_or_else(|| Error::value("skill_ids must be a list of skill IDs"))?;
                let budget = match arguments.get("token_budget") {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(
                        value.as_u64().filter(|b| *b > 0)
                            .ok_or_else(|| Error::value("token_budget must be a positive integer"))?,
                    ),
                };
                let budget = match self.max_token_budget {
                    Some(max) => Some(budget.map_or(max, |b| b.min(max))),
                    None => budget,
                };
                self.indexed.load(&self.catalog(), &ids, budget)
            }
            "load_skill_file" => {
                let offset = int_argument(arguments, "offset", 0)?;
                let mut max_chars = int_argument(arguments, "max_chars", 24_000)?;
                if let Some(limit) = self.max_file_chars() {
                    max_chars = max_chars.min(limit);
                }
                let entry = self.indexed.load_file(
                    &self.catalog(),
                    text_argument(arguments, "skill_id"),
                    text_argument(arguments, "file_path"),
                    offset,
                    max_chars,
                )?;
                Ok(Value::Object(entry))
            }
            "refresh_skills" => {
                let config = self.sources_config.as_deref().ok_or_else(|| {
                    Error::Permission("refresh_skills is disabled: start with --sources-config <file>".into())
                })?;
                let _guard = self.refresh.lock().unwrap_or_else(PoisonError::into_inner);
                let reference = arguments.get("ref").and_then(Value::as_str).unwrap_or("HEAD");
                let apply = !matches!(arguments.get("apply"), None | Some(Value::Null) | Some(Value::Bool(false)));
                let source_id = arguments.get("source_id").and_then(Value::as_str).filter(|s| !s.is_empty());
                let (report, rebuilt) = refresh_trusted_sources(Refresh {
                    config,
                    catalog: &self.catalog(),
                    db_path: self.db_path.as_deref(),
                    lock_path: self.lock_path.as_deref(),
                    cache_dir: &self.cache_dir,
                    source_id,
                    reference,
                    apply,
                })?;
                if let Some(rebuilt) = rebuilt {
                    *self.catalog.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(rebuilt);
                }
                Ok(report)
            }
            "audit_skill" => {
                let dir = self.check_allowed(text_argument(arguments, "path"))?;
                let skill = parse_skill_dir(&dir, "")?;
                let license = evaluate_license(&skill, &LicensePolicy::default(), None, None);
                let security = audit_skill(&skill, 25);
                let passed = license.allowed && security.passed;
                Ok(json!({"skill_id": skill.skill_id, "name": skill.name, "license": license,
                          "security": security, "passed": passed}))
            }
            other => Err(Error::value(format!("Unknown tool: {other}"))),
        }
    }

    pub fn handle_request(&self, request: &Value) -> Option<Value> {
        let Some(request) = request.as_object() else {
            return Some(rpc_error(Value::Null, -32600, "Invalid Request".into()));
        };
        let method = text_argument(request, "method");
        let id = request.get("id")?.clone();
        if method.starts_with("notifications/") {
            return None;
        }
        let params = request.get("params").and_then(Value::as_object).cloned().unwrap_or_default();
        let result = match method {
            "initialize" => {
                let client = text_argument(&params, "protocolVersion");
                let version = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|v| **v == client).unwrap_or(&SUPPORTED_PROTOCOL_VERSIONS[0]);
                Ok(json!({"protocolVersion": version, "capabilities": {"tools": {}, "resources": {}},
                          "serverInfo": {"name": "openskillmapper", "version": VERSION},
                          "instructions": self.instructions()}))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": self.list_tools()})),
            "tools/call" => {
                let arguments = params.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default();
                let (payload, failed) = match self.call_tool(text_argument(&params, "name"), &arguments) {
                    Ok(payload) => (payload, false),
                    Err(error) => (Value::Object(object(json!({"error": self.client_message(&error)}))), true),
                };
                Ok(json!({"content": [{"type": "text", "text": payload.to_string()}], "isError": failed}))
            }
            "resources/list" => Ok(json!({"resources": self.list_resources()})),
            "resources/read" => self.read_resource(text_argument(&params, "uri")),
            other => return Some(rpc_error(id, -32601, format!("Method not found: {other}"))),
        };
        Some(match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => rpc_error(id, -32000, self.client_message(&error)),
        })
    }

    pub fn serve_stdio(&self, mut input: impl BufRead, mut output: impl Write) -> Result<()> {
        let mut line = Vec::new();
        loop {
            line.clear();
            // One byte over the limit is enough to tell that a message is too large.
            if input.by_ref().take(MAX_MESSAGE_BYTES as u64 + 1).read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let oversized = line.len() > MAX_MESSAGE_BYTES && !line.ends_with(b"\n");
            if oversized {
                input.skip_until(b'\n')?;
            } else if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let response = if oversized {
                Some(rpc_error(Value::Null, -32600, "Message too large".into()))
            } else {
                match serde_json::from_slice::<Value>(&line) {
                    Ok(request) => self.handle_request(&request),
                    Err(error) => Some(rpc_error(Value::Null, -32700, format!("Parse error: {error}"))),
                }
            };
            if let Some(response) = response {
                writeln!(output, "{response}")?;
                output.flush()?;
            }
        }
        Ok(())
    }
}

fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")) else {
        return false;
    };
    is_loopback_authority(rest.split(['/', '?', '#']).next().unwrap_or(""))
}

/// `host[:port]` naming this machine; userinfo is never accepted.
fn is_loopback_authority(authority: &str) -> bool {
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(inner) => inner.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1")
}

type Reply = tiny_http::Response<std::io::Cursor<Vec<u8>>>;

fn header(name: &str, value: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("ASCII header")
}

fn empty(status: u16) -> Reply {
    tiny_http::Response::from_data(Vec::new()).with_status_code(status)
}

fn json_reply(status: u16, body: &Value) -> Reply {
    tiny_http::Response::from_data(body.to_string().into_bytes())
        .with_status_code(status)
        .with_header(header("Content-Type", "application/json; charset=utf-8"))
}

struct Http {
    server: Arc<McpServer>,
    endpoint: String,
    loopback: bool,
    options: HttpOptions,
    active: AtomicUsize,
    sessions: Mutex<BTreeSet<String>>,
}

impl Http {
    fn reply(&self, request: &mut tiny_http::Request) -> Reply {
        use tiny_http::Method;
        let path = request.url().split(['?', '#']).next().unwrap_or("").to_string();
        if path != self.endpoint {
            return empty(404);
        }
        if !header_values(request, "Origin").all(|o| o.is_empty() || self.origin_allowed(o)) {
            return json_reply(403, &json!({"error": "Forbidden Origin"}));
        }
        if !self.host_allowed(request) {
            return json_reply(403, &json!({"error": "Forbidden Host"}));
        }
        match request.method() {
            Method::Post => self.post(request),
            _ if self.server.public => empty(405).with_header(header("Allow", "POST")),
            // Stateless on-demand server: no background SSE stream.
            Method::Get => empty(405).with_header(header("Allow", "POST, DELETE")),
            Method::Delete => {
                if let Some(id) = header_values(request, "Mcp-Session-Id").next() {
                    self.sessions.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
                }
                empty(204)
            }
            _ => empty(501),
        }
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        match self.options.allowed_origins.as_slice() {
            [] => is_loopback_origin(origin),
            allowed => allowed.iter().any(|a| a.eq_ignore_ascii_case(origin)),
        }
    }

    fn host_allowed(&self, request: &tiny_http::Request) -> bool {
        let allowed = &self.options.allowed_hosts;
        let mut hosts = header_values(request, "Host").peekable();
        if allowed.is_empty() {
            // DNS rebinding: a loopback listener only answers to loopback host names.
            return !self.loopback || hosts.all(is_loopback_authority);
        }
        hosts.peek().is_some() && hosts.all(|host| allowed.iter().any(|a| a.eq_ignore_ascii_case(host)))
    }

    fn post(&self, request: &mut tiny_http::Request) -> Reply {
        let public = self.server.public;
        let invalid = || json_reply(400, &json!({"error": "Invalid or out-of-bounds MCP request"}));
        if public {
            let media = header_values(request, "Content-Type").next().and_then(|v| v.split(';').next());
            if !media.is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")) {
                return invalid();
            }
        }
        let limit = if public { PUBLIC_BODY_BYTES } else { MAX_MESSAGE_BYTES };
        let length = request.body_length().unwrap_or(0);
        if public && length > limit {
            return json_reply(413, &json!({"error": "Request too large"}));
        }
        if length == 0 || length > limit {
            return json_reply(400, &json!({"error": "Invalid body size"}));
        }
        let mut raw = Vec::with_capacity(length);
        if request.as_reader().take(length as u64).read_to_end(&mut raw).is_err() {
            return json_reply(400, &json!({"error": "Invalid body size"}));
        }
        let payload: Value = match serde_json::from_slice(&raw) {
            Ok(payload) => payload,
            Err(error) => return json_reply(400, &rpc_error(Value::Null, -32700, format!("Parse error: {error}"))),
        };
        match &payload {
            // A batch would multiply the work behind one rate-limited request.
            Value::Array(_) if public => invalid(),
            Value::Array(items) => {
                let replies: Vec<Value> =
                    items.iter().filter(|i| i.is_object()).filter_map(|i| self.server.handle_request(i)).collect();
                if replies.is_empty() {
                    empty(202)
                } else {
                    json_reply(200, &Value::Array(replies))
                }
            }
            Value::Object(object) => {
                let Some(response) = self.server.handle_request(&payload) else { return empty(202) };
                let initialized = object.get("method").and_then(Value::as_str) == Some("initialize")
                    && response.get("result").is_some();
                let reply = json_reply(200, &response);
                // A public server keeps no per-client state.
                if !initialized || public {
                    return reply;
                }
                let id = random_hex(16);
                let session = header("Mcp-Session-Id", &id);
                self.sessions.lock().unwrap_or_else(PoisonError::into_inner).insert(id);
                reply.with_header(session)
            }
            _ => json_reply(400, &json!({"error": "JSON-RPC payload must be an object or array"})),
        }
    }
}

fn header_values<'a>(request: &'a tiny_http::Request, name: &'static str) -> impl Iterator<Item = &'a str> {
    request.headers().iter().filter(move |h| h.field.equiv(name)).map(|h| h.value.as_str())
}

/// One request being handled; releases its place even if the handler panics.
struct Active(Arc<Http>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Http {
    fn handle(&self, request: &mut tiny_http::Request, busy: bool) -> Reply {
        let mut reply = if busy {
            json_reply(503, &json!({"error": "Server busy"}))
        } else {
            self.reply(request)
        };
        if self.options.max_response_bytes.is_some_and(|max| reply.data_length().is_some_and(|n| n > max)) {
            reply = json_reply(413, &json!({"error": "Response too large"}));
        }
        if self.server.public {
            reply = reply
                .with_header(header("Cache-Control", "no-store"))
                .with_header(header("X-Content-Type-Options", "nosniff"));
        }
        reply
    }
}

/// Serve every request on `listener`, one thread per request, until it is unblocked.
pub fn serve_http(server: Arc<McpServer>, listener: Arc<tiny_http::Server>, endpoint: &str) {
    serve_http_with(server, listener, endpoint, HttpOptions::default());
}

/// [`serve_http`] with allowlists and limits, for a server behind a reverse proxy.
pub fn serve_http_with(server: Arc<McpServer>, listener: Arc<tiny_http::Server>, endpoint: &str, options: HttpOptions) {
    let loopback = listener.server_addr().to_ip().is_some_and(|a| a.ip().is_loopback());
    let http = Arc::new(Http {
        server,
        endpoint: endpoint.to_string(),
        loopback,
        options,
        active: AtomicUsize::new(0),
        sessions: Mutex::default(),
    });
    for mut request in listener.incoming_requests() {
        let running = http.active.fetch_add(1, Ordering::SeqCst);
        let active = Active(http.clone());
        let busy = http.options.max_concurrent.is_some_and(|max| running >= max);
        std::thread::spawn(move || {
            let reply = active.0.handle(&mut request, busy);
            drop(active);
            let _ = request.respond(reply);
        });
    }
}

/// Bind the Streamable HTTP listener.
pub fn bind_http(host: &str, port: u16) -> Result<Arc<tiny_http::Server>> {
    tiny_http::Server::http((host, port))
        .map(Arc::new)
        .map_err(|e| Error::value(format!("Cannot listen on {host}:{port}: {e}")))
}

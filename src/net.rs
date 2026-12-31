//! Bounded public HTTP access: no proxies, no redirects, request/byte/time budgets.

use crate::store::{CachedHttp, Store, HTTP_CACHE_MAX_BYTES};
use crate::util::now;
use crate::{Error, Result};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::time::{Duration, Instant};

const HTTP_CACHE_TTL: f64 = 1800.0;
const TOTAL_BYTES_LIMIT: usize = 16 * 1024 * 1024;
const MAX_REQUESTS: u32 = 24;
pub const DEADLINE: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);

/// A response with a lowercase header map. The body holds at most `limit + 1` bytes.
pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub enum TransportError {
    Timeout,
    Unavailable,
}

/// The only way the engine reaches the network.
pub trait Transport: Send + Sync {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, String)],
        timeout: Duration,
        limit: usize,
    ) -> std::result::Result<Response, TransportError>;
}

pub struct HttpTransport(ureq::Agent);

impl Default for HttpTransport {
    fn default() -> Self {
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .build();
        HttpTransport(config.new_agent())
    }
}

impl Transport for HttpTransport {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, String)],
        timeout: Duration,
        limit: usize,
    ) -> std::result::Result<Response, TransportError> {
        let classify = |error: ureq::Error| match error {
            ureq::Error::Timeout(_) => TransportError::Timeout,
            _ => TransportError::Unavailable,
        };
        let mut request = self.0.get(url);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut response = request.config().timeout_global(Some(timeout)).build().call().map_err(classify)?;
        let headers: BTreeMap<String, String> = response
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_string())))
            .collect();
        let status = response.status().as_u16();
        let mut body = Vec::new();
        let declared = headers.get("content-length").and_then(|v| v.parse::<usize>().ok());
        if status == 200 && declared.is_none_or(|n| n <= limit) {
            let reader = response.body_mut().as_reader();
            reader.take(limit as u64 + 1).read_to_end(&mut body).map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    TransportError::Timeout
                } else {
                    TransportError::Unavailable
                }
            })?;
        } else if status == 200 {
            body = vec![0; limit + 1];
        }
        Ok(Response { status, headers, body })
    }
}

/// Percent-encode everything except unreserved characters and `safe`.
pub fn quote(text: &str, safe: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) || safe.as_bytes().contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn provider(url: &str) -> Result<&'static str> {
    if url.starts_with("https://skills.sh/") {
        Ok("skills.sh")
    } else if url.starts_with("https://api.github.com/") {
        Ok("github")
    } else {
        Err(Error::discovery("network_unavailable"))
    }
}

/// Only provider searches and repository records are cached; never trees or package blobs.
fn cache_ttl(url: &str) -> f64 {
    let is_repo = url
        .strip_prefix("https://api.github.com/repos/")
        .is_some_and(|rest| !rest.contains(['?', '#']) && is_repo_name(rest));
    if url.starts_with("https://skills.sh/") || is_repo {
        HTTP_CACHE_TTL
    } else {
        0.0
    }
}

/// `owner/name` in the lowercase public GitHub namespace.
pub fn is_repo_name(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else { return false };
    let lower = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let part = |text: &str, max: usize, first: fn(u8) -> bool, rest: &str| {
        !text.is_empty()
            && text.len() <= max
            && first(text.as_bytes()[0])
            && text.bytes().all(|c| lower(c) || rest.as_bytes().contains(&c))
    };
    part(owner, 39, |c| c.is_ascii_lowercase() || c.is_ascii_digit(), "-")
        && part(name, 100, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_', "_.-")
}

fn cooldown(headers: &BTreeMap<String, String>) -> f64 {
    let number = |key: &str| headers.get(key).and_then(|v| v.trim().parse::<f64>().ok()).filter(|n| n.is_finite());
    if let Some(retry) = number("retry-after") {
        return retry.clamp(60.0, 3600.0);
    }
    match number("x-ratelimit-reset").map(|reset| reset - now()) {
        Some(delta) if delta > 0.0 => delta.clamp(60.0, 3600.0),
        _ => 300.0,
    }
}

/// One budgeted unit of upstream work.
pub struct Network<'a> {
    transport: &'a dyn Transport,
    store: &'a Store,
    pub deadline: Instant,
    pub requests: u32,
    pub bytes: usize,
    pub cache_hits: u32,
    memo: HashMap<String, Vec<u8>>,
}

fn bounded(body: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
    if body.len() > limit {
        return Err(Error::discovery("response_too_large"));
    }
    Ok(body)
}

impl<'a> Network<'a> {
    pub fn new(transport: &'a dyn Transport, store: &'a Store, deadline: Duration) -> Self {
        Network {
            transport,
            store,
            deadline: Instant::now() + deadline,
            requests: 0,
            bytes: 0,
            cache_hits: 0,
            memo: HashMap::new(),
        }
    }

    pub fn get(&mut self, url: &str, limit: usize, raw: bool, revalidate: bool) -> Result<Vec<u8>> {
        if let Some(data) = self.memo.get(url) {
            return bounded(data.clone(), limit);
        }
        let provider = provider(url)?;
        let ttl = cache_ttl(url);
        let cached: Option<CachedHttp> = if ttl > 0.0 { self.store.get_http(url)? } else { None };
        if let Some(hit) = cached.as_ref().filter(|c| c.expires > now() && !revalidate) {
            self.cache_hits += 1;
            let body = bounded(hit.body.clone(), limit)?;
            self.memo.insert(url.to_string(), body.clone());
            return Ok(body);
        }
        if self.store.is_rate_limited(provider) {
            return Err(Error::discovery("rate_limited_cooldown"));
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || self.requests >= MAX_REQUESTS || self.bytes >= TOTAL_BYTES_LIMIT {
            return Err(Error::discovery("network_budget"));
        }
        let limit = limit.min(TOTAL_BYTES_LIMIT - self.bytes);
        self.requests += 1;

        let accept = if raw { "application/vnd.github.raw+json" } else { "application/json" };
        let mut headers = vec![("Accept", accept.to_string()), ("User-Agent", "OpenSkillMapper".to_string())];
        if let Some(cached) = &cached {
            if let Some(etag) = cached.etag.as_ref().filter(|e| !e.is_empty()) {
                headers.push(("If-None-Match", etag.clone()));
            } else if let Some(modified) = cached.last_modified.as_ref().filter(|m| !m.is_empty()) {
                headers.push(("If-Modified-Since", modified.clone()));
            }
        }
        let response = match self.transport.get(url, &headers, remaining.min(REQUEST_TIMEOUT), limit) {
            Ok(response) => response,
            Err(TransportError::Unavailable) => return Err(Error::discovery("network_unavailable")),
            Err(TransportError::Timeout) => {
                let code = if Instant::now() >= self.deadline { "network_budget" } else { "request_timeout" };
                return Err(Error::discovery(code));
            }
        };
        let header = |key: &str| response.headers.get(key).map(String::as_str);
        match response.status {
            200 => {
                if Instant::now() >= self.deadline {
                    return Err(Error::discovery("network_budget"));
                }
                self.bytes += response.body.len();
                let payload = bounded(response.body.clone(), limit)?;
                if ttl > 0.0 {
                    self.store.put_http(url, &payload, header("etag"), header("last-modified"), ttl)?;
                }
                if payload.len() <= HTTP_CACHE_MAX_BYTES {
                    self.memo.insert(url.to_string(), payload.clone());
                }
                Ok(payload)
            }
            304 if cached.is_some() => {
                self.cache_hits += 1;
                self.store.touch_http(url, ttl, header("etag"), header("last-modified"))?;
                let body = bounded(cached.expect("checked").body, limit)?;
                self.memo.insert(url.to_string(), body.clone());
                Ok(body)
            }
            status => {
                let limited = status == 429
                    || (status == 403
                        && (header("x-ratelimit-remaining") == Some("0") || header("retry-after").is_some()));
                if limited {
                    self.store.mark_rate_limited(provider, cooldown(&response.headers))?;
                    return Err(Error::discovery("rate_limited"));
                }
                Err(Error::discovery(match status {
                    404 => "not_found",
                    401 => "provider_auth_required",
                    _ => "provider_http_error",
                }))
            }
        }
    }

    pub fn json(&mut self, url: &str, limit: usize, revalidate: bool) -> Result<Map<String, Value>> {
        let body = self.get(url, limit, false, revalidate)?;
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(map)) => Ok(map),
            _ => Err(Error::discovery("invalid_metadata")),
        }
    }
}

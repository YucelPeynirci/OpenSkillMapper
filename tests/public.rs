//! Limits of the public, reverse-proxied HTTP mode.
mod common;
mod upstream;

use common::*;
use openskillmapper::mcp::{bind_http, serve_http_with, HttpOptions, McpOptions, McpServer};
use openskillmapper::{IndexedSkills, RemoteGuard};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use upstream::{id, Lab};

fn public_server(root: &Path, max_token_budget: Option<u64>) -> McpServer {
    let skills = root.join("skills");
    skill(&skills, "postgres-tuning", "Tune PostgreSQL.", "Apache-2.0", &"Inspect the query plan. ".repeat(40));
    let cache = root.join("cache");
    let options = McpOptions {
        public: true,
        max_token_budget,
        // Management settings are ignored by a public server.
        allowed_roots: vec![skills.clone()],
        sources_config: Some(root.join("sources.json")),
        ..McpOptions::default()
    };
    McpServer::new(ingest(&skills).0, IndexedSkills::new(&cache).offline(true), cache, options)
}

fn rpc(server: &McpServer, method: &str, params: Value) -> Value {
    server.handle_request(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap()
}

#[test]
fn public_server_exposes_only_search_and_load_tools() {
    let tmp = tempdir().unwrap();
    let server = public_server(tmp.path(), None);
    let listed = rpc(&server, "tools/list", json!({}));
    let names: Vec<&str> = listed["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["search_skills", "load_skills", "load_skill_file"]);
    for name in ["audit_skill", "refresh_skills"] {
        let reply = rpc(&server, "tools/call", json!({"name": name, "arguments": {"path": "/"}}));
        assert_eq!(reply["result"]["isError"], true);
        assert!(reply["result"]["content"][0]["text"].as_str().unwrap().contains("Unknown tool"));
    }
}

#[test]
fn token_ceiling_applies_with_and_without_a_client_budget() {
    let tmp = tempdir().unwrap();
    let server = public_server(tmp.path(), Some(50));
    for budget in [None, Some(100_000)] {
        let mut arguments = json!({"skill_ids": ["postgres-tuning"]});
        if let Some(budget) = budget {
            arguments["token_budget"] = budget.into();
        }
        let result = server.call_tool("load_skills", arguments.as_object().unwrap()).unwrap();
        assert_eq!(result["token_budget"], 50);
        assert_eq!(result["loaded_skills"], json!([]));
        assert_eq!(result["failed"][0]["error_code"], "token_budget_exceeded");
    }
    // Resources must not be a way around the ceiling.
    let read = rpc(&server, "resources/read", json!({"uri": "skill://postgres-tuning"}));
    assert!(read["error"]["message"].as_str().unwrap().contains("token budget"), "{read}");
}

fn code(result: &Value) -> &str {
    result["failed"][0]["error_code"].as_str().unwrap_or("")
}

#[test]
fn disk_reserve_and_time_budget_stop_downloads() {
    let lab = Lab::new();
    let full = lab.guarded(RemoteGuard { min_free_disk: u64::MAX, ..RemoteGuard::default() });
    assert_eq!(code(&full.load(&["alpha"])), "insufficient_disk_space");
    full.call("search_skills", &json!({"query": "growth"}));
    assert!(lab.calls_to("/repos/example/skills/git/blobs").is_empty());

    let lab = Lab::new();
    let hurried = lab.guarded(RemoteGuard { time_budget: Some(Duration::ZERO), ..RemoteGuard::default() });
    assert_eq!(code(&hurried.load(&["alpha"])), "network_budget");
    assert!(lab.calls().is_empty());
}

#[test]
fn only_one_remote_load_runs_at_a_time() {
    let lab = Lab::new();
    let server = lab.guarded(RemoteGuard { single_slot: true, ..RemoteGuard::default() });
    lab.edit(|u| u.delay = Some(("/repos/example/skills".into(), Duration::from_millis(1500))));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| server.load(&["alpha"]));
        while lab.calls().is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let busy = server.load(&["beta", "gamma"]);
        assert_eq!(code(&busy), "load_busy");
        assert_eq!(busy["failed"].as_array().unwrap().len(), 2);
        let file = json!({"skill_id": id("alpha"), "file_path": "references/note.md"});
        assert!(server.try_call("load_skill_file", &file).unwrap_err().to_string().contains("in progress"));
        assert_eq!(upstream::loaded(&first.join().unwrap()).len(), 1);
    });
    assert_eq!(upstream::loaded(&server.load(&["beta"])).len(), 1);
}

fn send(address: &str, head: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    write!(stream, "{head}Connection: close\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
    // The server may answer an oversized request before reading all of it.
    let _ = stream.write_all(body.as_bytes());
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    (reply[9..12].parse().unwrap(), reply)
}

const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

fn post(address: &str, host: &str, extra: &str, body: &str) -> (u16, String) {
    let head = format!("POST /mapper/mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{extra}");
    send(address, &head, body)
}

fn with_http(options: HttpOptions, test: impl FnOnce(&str)) {
    let tmp = tempdir().unwrap();
    let server = Arc::new(public_server(tmp.path(), None));
    let listener = bind_http("127.0.0.1", 0).unwrap();
    let address = listener.server_addr().to_ip().unwrap().to_string();
    let running = listener.clone();
    let worker = std::thread::spawn(move || serve_http_with(server, running, "/mapper/mcp", options));
    test(&address);
    listener.unblock();
    worker.join().unwrap();
}

#[test]
fn public_http_enforces_allowlists_and_request_bounds() {
    let options = HttpOptions {
        allowed_hosts: strings(&["example.org", "127.0.0.1:18766"]),
        allowed_origins: strings(&["https://example.org"]),
        max_response_bytes: Some(300),
        ..HttpOptions::default()
    };
    with_http(options, |address| {
        let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (status, reply) = post(address, "example.org", "Origin: https://example.org\r\n", PING);
        assert_eq!(status, 200);
        assert!(reply.contains("Cache-Control: no-store") && reply.contains("X-Content-Type-Options: nosniff"));
        assert_eq!(post(address, "127.0.0.1:18766", "", PING).0, 200);
        assert_eq!(post(address, "evil.example", "", PING).0, 403);
        assert_eq!(post(address, address, "", PING).0, 403);
        assert_eq!(post(address, "example.org", "Host: evil.example\r\n", PING).0, 403);
        // Loopback origins are not implied once an allowlist exists.
        for origin in ["http://localhost", "https://example.org.evil.example", "null"] {
            assert_eq!(post(address, "example.org", &format!("Origin: {origin}\r\n"), PING).0, 403);
        }

        let (status, reply) = post(address, "example.org", "", initialize);
        assert_eq!(status, 413, "the instructions exceed the tiny response bound: {reply}");
        assert!(!reply.contains("Mcp-Session-Id"));
        assert_eq!(post(address, "example.org", "", &format!("[{PING}]")).0, 400);
        assert_eq!(post(address, "example.org", "", "").0, 400);
        assert_eq!(post(address, "example.org", "", &" ".repeat(16 * 1024 + 1)).0, 413);
        let plain = "POST /mapper/mcp HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\n";
        assert_eq!(send(address, plain, PING).0, 400);
        for method in ["GET", "DELETE", "OPTIONS"] {
            let (status, reply) = send(address, &format!("{method} /mapper/mcp HTTP/1.1\r\nHost: example.org\r\n"), "");
            assert_eq!(status, 405);
            assert!(reply.contains("Allow: POST\r\n"), "{reply}");
        }
    });
}

#[test]
fn full_server_answers_503() {
    with_http(HttpOptions { max_concurrent: Some(0), ..HttpOptions::default() }, |address| {
        assert_eq!(post(address, address, "", PING).0, 503);
    });
}

#[test]
fn cli_refuses_unsafe_public_combinations() {
    for arguments in [&["mcp", "--public"][..], &["mcp", "--transport", "http", "--public", "--allow-dir", "."]] {
        let tmp = tempdir().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_osm")).args(arguments).current_dir(tmp.path()).output().unwrap();
        assert!(!output.status.success(), "{arguments:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--"));
    }
}

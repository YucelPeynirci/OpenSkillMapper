//! Indexed search and verified remote loading against a synthetic upstream.
mod common;
mod upstream;

use openskillmapper::license::evaluate_license;
use serde_json::{json, Value};
use std::time::Duration;
use upstream::*;

#[test]
fn search_keeps_provider_queries_ranks_and_caches() {
    let lab = Lab::new();
    let server = lab.server();
    let args = json!({"query": " CSS layout , SwiftUI, CSS layout", "limit": 4});
    let result = server.call("search_skills", &args);
    assert_eq!(lab.calls_to("/api/search").len(), 2);
    assert_eq!(ids(&result), [id("gamma"), id("beta"), id("alpha")]);
    let rows = result["results"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["verification"] == "unverified" && r.get("content").is_none()));
    assert!(rows[2]["description"].is_null() && rows[2]["token_estimate"].is_null() && rows[2]["installs"] == 2);
    assert_eq!((rows[0]["description"].as_str(), rows[0]["token_estimate"].as_u64()), (Some("SwiftUI guide"), Some(500)));
    assert_eq!(result["network"]["requests"], 3);
    assert!(rows.iter().all(|r| r["repository_pushed_at"] == "2026-01-01T12:00:00Z"));
    let warm = lab.server().call("search_skills", &args);
    assert_eq!(warm["results"], result["results"]);
    assert_eq!(warm["network"], json!({"requests": 0, "response_bytes": 0, "cache_hits": 2}));
    assert_eq!(lab.calls().len(), 3);
    assert!(server.rows().is_empty());
    let partial = server.call("search_skills", &json!({"query": "CSS layout, unknown"}));
    assert_eq!(partial["errors"], json!([{"query": "unknown", "error_code": "invalid_metadata"}]));
    assert!(server.try_call("search_skills", &json!({"query": null})).is_err());
}

#[test]
fn mixed_batch_checks_license_security_hashes_and_returns_original_content() {
    let lab = Lab::new();
    lab.put("LICENSE", "MIT License\nPermission is hereby granted, free of charge.\n");
    lab.put("unrelated.bin", "x".repeat(256 * 1024 + 1));
    let server = lab.server();
    let cold = server.load(&["alpha"]);
    assert_eq!(cold["loaded_skills"][0]["pinned_revision"], REV);
    let expected: Vec<String> = [
        format!("/repos/{REPO}"),
        format!("/repos/{REPO}/branches/release%2Fmain"),
        format!("/repos/{REPO}/git/trees/{TREE}?recursive=1"),
    ]
    .into_iter()
    .chain(["LICENSE", "skills/alpha/SKILL.md", "skills/alpha/references/note.md"].map(|p| lab.blob_path(p)))
    .collect();
    assert_eq!(lab.calls(), expected);
    lab.edit(|u| u.revision = "c".repeat(40));
    assert_eq!(lab.server().load(&["alpha"]), cold);
    assert_eq!(lab.calls().len(), expected.len());

    let mut wanted = vec!["example/missing/alpha".to_string()];
    wanted.extend(["bad-license", "alpha", "bad-security", "bad-blob", "bad-file", "absent", "beta", "alpha"].map(id));
    let result = server.call("load_skills", &json!({"skill_ids": wanted}));
    let contents: Vec<&str> = loaded(&result).iter().map(|s| s["content"].as_str().unwrap()).collect();
    assert_eq!(contents, [lab.text("skills/alpha/SKILL.md"), lab.text("skills/beta/SKILL.md")]);
    let failed: Vec<(String, String)> = result["failed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["skill_id"].as_str().unwrap().into(), f["error_code"].as_str().unwrap().into()))
        .collect();
    let want = [
        ("example/missing/alpha".to_string(), "repository_unavailable"),
        (id("bad-license"), "license_rejected"),
        (id("bad-security"), "security_rejected"),
        (id("bad-blob"), "blob_integrity_failed"),
        (id("bad-file"), "unsafe_package_file"),
        (id("absent"), "skill_not_at_pinned_revision"),
    ];
    assert_eq!(failed, want.map(|(s, c)| (s, c.to_string())));
    assert_eq!(server.rows().keys().cloned().collect::<Vec<_>>(), ["alpha", "beta"]);
    let file = server.call("load_skill_file", &json!({"skill_id": id("alpha"), "file_path": "references/note.md"}));
    assert_eq!(file["content"], "Read the style guide.\n");

    let count = lab.calls().len();
    let offline = lab.offline();
    assert_eq!(loaded(&offline.load(&["alpha", "beta"])).len(), 2);
    assert_eq!(offline.load(&["gamma"])["failed"][0]["error_code"], "offline_cache_miss");
    assert_eq!(lab.calls().len(), count);
    std::fs::write(server.rows()["alpha"].2.clone() + "/SKILL.md", "changed").unwrap();
    let mixed = offline.load(&["alpha", "beta"]);
    assert_eq!(mixed["failed"][0]["error_code"], "integrity_verification_failed");
    assert_eq!(mixed["loaded_skills"][0]["skill_id"], id("beta"));
}

#[test]
fn lfu_frequency_tie_break_budget_and_byte_caps() {
    let lab = Lab::new();
    let server = lab.capped(Some(2), None);
    assert_eq!(loaded(&server.load(&["alpha", "beta"])).len(), 2);
    server.load(&["alpha"]);
    let skipped = server.call("load_skills", &json!({"skill_ids": [id("beta")], "token_budget": 1}));
    assert_eq!(skipped["failed"][0]["error_code"], "token_budget_exceeded");
    assert_eq!(server.rows()["beta"].1, 1);
    server.load(&["gamma"]);
    let state = |server: &Server| -> Vec<(String, bool, i64)> {
        server.rows().into_iter().map(|(k, v)| (k, v.0, v.1)).collect()
    };
    let row = |name: &str, cached, uses| (name.to_string(), cached, uses);
    assert_eq!(state(&server), [row("alpha", true, 2), row("beta", false, 1), row("gamma", true, 1)]);
    let count = lab.calls().len();
    assert_eq!(loaded(&server.load(&["beta", "gamma"])).len(), 2);
    assert_eq!(lab.calls().len() - count, 4);
    assert_eq!(state(&server), [row("alpha", false, 2), row("beta", true, 2), row("gamma", true, 2)]);
    let small = lab.fresh().capped(None, Some(10));
    assert_eq!(small.load(&["beta"])["failed"][0]["error_code"], "package_exceeds_cache_capacity");
    assert!(small.rows().is_empty());
}

#[test]
fn repository_validation_and_ambiguity_stop_before_download() {
    let cases: [(&str, Value, &str); 4] = [
        ("private", json!(true), "repository_not_public"),
        ("visibility", json!("internal"), "repository_not_public"),
        ("full_name", json!("different/skills"), "repository_not_public"),
        ("default_branch", json!("../outside"), "invalid_metadata"),
    ];
    for (key, value, code) in cases {
        let lab = Lab::new();
        lab.edit(|u| u.repository[key] = value.clone());
        let result = lab.server().load(&["alpha"]);
        assert!(loaded(&result).is_empty());
        assert_eq!(result["failed"][0]["error_code"], code);
        assert_eq!(lab.calls(), [format!("/repos/{REPO}")]);
    }
    let lab = Lab::new();
    lab.put("other/alpha/SKILL.md", markdown("alpha", "MIT", "Body."));
    assert_eq!(lab.server().load(&["alpha"])["failed"][0]["error_code"], "ambiguous_skill_path");
    assert_eq!(lab.calls().len(), 3);
}

#[test]
fn leading_candidates_are_enriched_without_trusting_packages() {
    let lab = Lab::new();
    lab.edit(|u| u.repository["stargazers_count"] = json!(70));
    let server = lab.server();
    server.load(&["alpha"]);
    let missing = lab.remove("skills/gamma/SKILL.md");
    lab.clear();
    let args = json!({"query": "manifest ranking", "limit": 5});
    let first = server.call("search_skills", &args);
    let contents = |slug| format!("/repos/{REPO}/contents/skills/{slug}/SKILL.md?ref={REV}");
    assert_eq!(lab.calls()[1..], [contents("bad-blob"), contents("beta"), contents("gamma")]);
    assert_eq!(first["network"]["requests"], 4);
    let rows = first["results"].as_array().unwrap().clone();
    assert_eq!(ids(&first), ["bad-blob", "beta", "gamma", "bad-file"].map(id));
    assert!(rows.iter().all(|r| r["verification"] == "unverified" && r["stars"] == 70));
    assert!(rows[..2].iter().all(|r| r["declared_license"] == "MIT" && r["token_estimate"].as_u64() > Some(0)));
    assert_eq!(rows[0]["description"], "Guide for bad-blob.");
    assert!(rows[2]["description"].is_null() && rows[3]["description"].is_null());
    assert_eq!(server.rows().len(), 1);
    let offline = lab.offline();
    let one = offline.call("search_skills", &json!({"query": "bad-blob"}));
    assert_eq!(one["results"][0]["description"], rows[0]["description"]);
    assert_eq!(one["network"]["requests"], 0);
    let warm = lab.server().call("search_skills", &args);
    assert_eq!((&warm["results"], &warm["network"]["requests"]), (&first["results"], &json!(0)));
    server.sql("UPDATE search_metadata SET refresh_after = 0 WHERE url LIKE '%/gamma/SKILL.md?%'");
    lab.put("skills/gamma/SKILL.md", missing);
    let fresh = server.call("search_skills", &args);
    assert_eq!(fresh["network"]["requests"], 1);
    assert_eq!(fresh["results"][2]["description"], "Guide for gamma.");
}

#[test]
fn negative_cache_survives_restart_and_deadline_spares_unattempted_repos() {
    let lab = Lab::new();
    let args = json!({"query": "unknown paths", "limit": 1});
    let result = lab.server().call("search_skills", &args);
    assert_eq!(lab.calls()[1..], ["/repos/example/missing", "/repos/example/other", "/repos/example/project"]);
    let item = &result["results"][0];
    assert_eq!((item["skill_id"].as_str(), item["stars"].as_u64()), (Some("example/other/tool"), Some(1200)));
    assert!(item["declared_license"].is_null());
    let replay = lab.server().call("search_skills", &args);
    assert_eq!((&replay["results"], &replay["network"]["requests"]), (&result["results"], &json!(0)));

    let lab = Lab::new();
    lab.edit(|u| u.delay = Some(("/repos/example/missing".into(), Duration::from_millis(2600))));
    let args = json!({"query": "unknown paths"});
    let result = lab.server().call("search_skills", &args);
    assert_eq!(result["results"].as_array().unwrap().len(), 4);
    assert_eq!(result["network"]["requests"], 2);
    let retry = lab.server().call("search_skills", &args);
    assert_eq!(lab.calls()[2..], ["/repos/example/other", "/repos/example/project"]);
    assert_eq!(retry["network"]["requests"], 2);
}

#[test]
fn verified_is_a_bonus_and_stale_is_demoted() {
    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    let result = server.call("search_skills", &json!({"query": "CSS layout", "limit": 2}));
    assert_eq!(statuses(&result), [(id("beta"), "unverified"), (id("alpha"), "verified_at_revision")].map(owned));
    lab.edit(|u| u.revision = "c".repeat(40));
    server.load(&["gamma"]);
    let stale = lab.offline().call("search_skills", &json!({"query": "alpha, beta"}));
    assert_eq!(ids(&stale), [id("beta"), id("alpha")]);
    assert_eq!(stale["results"][1]["pinned_revision"], REV);
    assert_eq!(stale["results"][1]["observed_revision"], "c".repeat(40));
}

#[test]
fn verified_metadata_survives_eviction_offline() {
    let lab = Lab::new();
    let server = lab.capped(Some(1), None);
    server.load(&["alpha", "beta"]);
    let result = server.call("search_skills", &json!({"query": "CSS layout"}));
    let alpha = result["results"].as_array().unwrap().iter().find(|r| r["skill_id"] == id("alpha")).unwrap();
    assert_eq!(alpha["description"], "Guide for alpha.");
    assert_eq!(alpha["verification"], "verified_at_revision");
    assert!(!server.rows()["alpha"].0);
    let offline = lab.offline().call("search_skills", &json!({"query": "alpha"}));
    assert_eq!(&offline["results"][0], alpha);
    assert_eq!(offline["network"]["requests"], 0);
}

#[test]
fn install_growth_verifies_once_and_warm_search_is_free() {
    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    lab.clear();
    let args = json!({"query": "growth"});
    let result = server.call("search_skills", &args);
    let named: Vec<(&str, &str)> = result["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["name"].as_str().unwrap(), r["verification"].as_str().unwrap()))
        .collect();
    let v = "verified_at_revision";
    assert_eq!(named, [("gamma", v), ("Beta", "unverified"), ("alpha", v)]);
    assert_eq!((result["network"]["requests"].as_u64(), lab.calls().len()), (Some(6), 6));
    let blobs: Vec<String> = lab.calls().into_iter().filter(|c| c.contains("/blobs/")).collect();
    assert_eq!(blobs, [lab.blob_path("skills/gamma/SKILL.md")]);
    let warm = lab.server().call("search_skills", &args);
    assert_eq!(warm["results"], result["results"]);
    assert_eq!(warm["network"], json!({"requests": 0, "response_bytes": 0, "cache_hits": 1}));
    assert_eq!(loaded(&lab.offline().load(&["gamma"])).len(), 1);
}

#[test]
fn auto_verification_deadline_does_not_cache_a_timeout() {
    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    lab.clear();
    lab.edit(|u| u.delay = Some((format!("/repos/{REPO}"), Duration::from_millis(7100))));
    let result = server.call("search_skills", &json!({"query": "growth"}));
    let verified: Vec<String> = statuses(&result).into_iter().filter(|s| s.1 == "verified_at_revision").map(|s| s.0).collect();
    assert_eq!(verified, [id("alpha")]);
    assert!(lab.calls().iter().all(|c| !c.contains("/git/")));
    assert_eq!(server.rows().len(), 1);
    lab.edit(|u| u.delay = None);
    let next = server.call("search_skills", &json!({"query": "growth"}));
    assert_eq!(ids(&next)[0], id("gamma"));
}

#[test]
fn star_growth_uses_one_repository_and_warm_shortlist_stays_free() {
    let lab = Lab::new();
    lab.edit(|u| u.repository["stargazers_count"] = json!(100));
    let server = lab.server();
    server.load(&["alpha"]);
    lab.clear();
    let args = json!({"query": "star growth"});
    let result = server.call("search_skills", &args);
    assert_eq!(statuses(&result), [("example/other/beta".to_string(), "verified_at_revision"), (id("alpha"), "verified_at_revision")].map(owned));
    assert_eq!(result["results"][0]["stars"], 1200);
    assert_eq!(lab.calls().len(), 5);
    assert_eq!(lab.server().call("search_skills", &args)["results"], result["results"]);
    assert_eq!(lab.calls().len(), 5);

    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    lab.clear();
    let args = json!({"query": "warm shortlist"});
    let cold = server.call("search_skills", &args);
    assert_eq!(ids(&cold).last().unwrap(), "example/fourth/tool");
    let warm = lab.server().call("search_skills", &args);
    assert_eq!(warm["results"], cold["results"]);
    assert_eq!(warm["network"]["requests"], 0);
    assert!(!lab.calls().iter().any(|c| c == "/repos/example/fourth"));
}

#[test]
fn pinned_rejections_survive_restart_and_a_new_commit_is_checked() {
    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    let args = json!({"query": "rejection"});
    let first = server.call("search_skills", &args);
    let rejected = first["results"].as_array().unwrap().last().unwrap().clone();
    assert_eq!((rejected["verification"].as_str(), rejected["error_code"].as_str()), (Some("rejected_at_revision"), Some("security_rejected")));
    let replay = lab.server().call("search_skills", &args);
    assert_eq!(ids(&replay)[0], id("beta"));
    assert_eq!(replay["results"].as_array().unwrap().last().unwrap(), &rejected);
    let bad = lab.blob_path("skills/bad-security/SKILL.md");
    assert_eq!(lab.calls().iter().filter(|c| **c == bad).count(), 1);
    lab.clear();
    assert_eq!(lab.server().load(&["bad-security"])["failed"][0]["reason"], rejected["reason"]);
    assert_eq!(lab.calls().len(), 2);
    server.sql("UPDATE skill_rejections SET checked_at = 0");
    lab.edit(|u| u.revision = "c".repeat(40));
    lab.put("skills/bad-security/SKILL.md", markdown("bad-security", "MIT", "Safe."));
    let refreshed = lab.server().call("search_skills", &json!({"query": "retry"}))["results"][0].clone();
    assert_eq!(refreshed["verification"], "verified_at_revision");
    assert_eq!(refreshed["pinned_revision"], "c".repeat(40));
    assert!(refreshed.get("reason").is_none());
}

#[test]
fn tree_discovery_is_metadata_only_and_missing_paths_need_a_complete_tree() {
    let lab = Lab::new();
    let server = lab.capped(Some(1), None);
    assert_eq!(server.load(&["bad-license"])["failed"][0]["error_code"], "license_rejected");
    assert_eq!(lab.calls().len(), 4);
    let offline = lab.offline();
    let result = offline.call("search_skills", &json!({"query": REPO, "limit": 50}));
    let rows = result["results"].as_array().unwrap();
    assert_eq!(rows.len(), lab.manifest_count());
    assert!(rows.iter().all(|r| {
        let status = if r["name"] == "bad-license" { "rejected_at_revision" } else { "unverified" };
        r["verification"] == status && r["token_estimate"].is_null()
    }));
    assert_eq!(lab.calls().len(), 4);

    let old = lab.remove("skills/alpha/SKILL.md");
    server.load(&["beta"]);
    lab.put("skills/alpha/SKILL.md", old.clone());
    server.load(&["alpha"]);
    lab.remove("skills/alpha/SKILL.md");
    lab.put("replacement/alpha/SKILL.md", old.clone());
    lab.edit(|u| {
        u.revision = "c".repeat(40);
        u.truncated = true;
    });
    assert_eq!(server.load(&["gamma"])["failed"][0]["error_code"], "incomplete_git_tree");
    lab.edit(|u| u.truncated = false);
    server.load(&["gamma"]);
    let found = offline.call("search_skills", &json!({"query": "alpha"}));
    let by_status = statuses(&found);
    let missing = by_status.iter().find(|s| s.0 == id("alpha")).unwrap();
    assert_eq!(missing.1, "missing_at_revision");
    assert!(by_status.iter().any(|s| s.0 != id("alpha") && s.1 == "unverified"));
}

#[test]
fn nested_and_colliding_paths_are_independent_packages() {
    let lab = Lab::new();
    lab.put("skills/alpha/child/SKILL.md", markdown("child", "PROPRIETARY", "Body."));
    lab.put("another/child/SKILL.md", markdown("child", "MIT", "Body."));
    let server = lab.server();
    server.load(&["alpha"]);
    assert_eq!(lab.calls().len(), 5);
    let offline = lab.offline();
    let args = json!({"query": "child"});
    let mut rows = offline.call("search_skills", &args)["results"].as_array().unwrap().clone();
    rows.sort_by_key(|r| r["skill_path"].as_str().unwrap().to_string());
    let (good, bad) = (rows[0]["skill_id"].clone(), rows[1]["skill_id"].clone());
    assert_ne!(good, bad);
    let report = server.call("load_skills", &json!({"skill_ids": [bad, good]}));
    assert_eq!(report["failed"][0]["error_code"], "license_rejected");
    assert_eq!(report["loaded_skills"][0]["skill_id"], good);
}

#[test]
fn license_evidence_is_found_and_conflicts_are_reported() {
    let lab = Lab::new();
    let path = "plugins/py/skills/testing-patterns/SKILL.md";
    lab.put(path, "---\r\nname: testing-patterns\r\ndescription: Guide.\r\n---\r\nBody.\r\n");
    lab.put("LICENSE", "MIT License\nPermission is hereby granted, free of charge.\nThe software is provided \"as is\".\n");
    let result = lab.server().load(&["testing-patterns"]);
    assert_eq!(result["loaded_skills"][0]["license"], "MIT", "{result}");

    let lab = Lab::new();
    lab.put("LICENSE", "Apache License\nVersion 2.0\n");
    let failure = lab.server().load(&["alpha"])["failed"][0].clone();
    assert_eq!(failure["error_code"], "license_rejected");
    let reason = failure["reason"].as_str().unwrap();
    assert!(["MIT", "Apache-2.0", "Conflicting LICENSE"].iter().all(|w| reason.contains(w)), "{reason}");

    // License files above the boundary or behind symlinks are never consulted.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    common::write(&root, "pkg/SKILL.md", "---\nname: pkg\n---\nBody.\n");
    common::write(tmp.path(), "LICENSE", "MIT License\nPermission is hereby granted, free of charge.\nThe software is provided \"as is\".\n");
    std::os::unix::fs::symlink(tmp.path().join("LICENSE"), root.join("LICENSE")).unwrap();
    let skill = openskillmapper::parser::parse_skill_dir(&root.join("pkg"), "").unwrap();
    let verdict = evaluate_license(&skill, &Default::default(), None, Some(&root));
    assert_eq!(verdict.spdx_id, "UNKNOWN");
}

#[test]
fn a_stale_provider_slug_is_marked_without_extra_requests() {
    let lab = Lab::new();
    let server = lab.server();
    server.load(&["alpha"]);
    lab.clear();
    let result = server.call("search_skills", &json!({"query": "stale index"}));
    let status = statuses(&result);
    assert!(status.contains(&(id("removed"), "missing_at_revision".to_string())));
    assert!(status.contains(&(id("beta"), "unverified".to_string())));
    assert_eq!(lab.calls().len(), 2);
}

#[test]
fn rate_limits_start_a_cooldown_and_redirects_are_refused() {
    let lab = Lab::new();
    lab.edit(|u| u.status = Some((429, vec![("retry-after".into(), "120".into())])));
    let server = lab.server();
    assert_eq!(server.load(&["alpha"])["failed"][0]["error_code"], "rate_limited");
    assert_eq!(server.load(&["beta"])["failed"][0]["error_code"], "rate_limited_cooldown");
    assert_eq!(lab.calls().len(), 1);
    let lab = Lab::new();
    lab.edit(|u| u.status = Some((302, Vec::new())));
    assert_eq!(lab.server().load(&["alpha"])["failed"][0]["error_code"], "provider_http_error");
}

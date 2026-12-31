#![allow(dead_code)]
use openskillmapper::{SkillCatalog, TrustedSource};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn write(root: &Path, rel: &str, content: impl AsRef<[u8]>) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// `root/name/SKILL.md` with standard frontmatter.
pub fn skill(root: &Path, name: &str, description: &str, license: &str, body: &str) -> PathBuf {
    let text = format!("---\nname: {name}\ndescription: {description}\nlicense: {license}\n---\n{body}\n");
    write(root, &format!("{name}/SKILL.md"), text);
    root.join(name)
}

pub fn ingest(root: &Path) -> (SkillCatalog, openskillmapper::catalog::IngestionReport) {
    let mut catalog = SkillCatalog::default();
    let source = TrustedSource::local("local", root.to_string_lossy());
    let report = catalog.ingest_source(&source, None, false, &root.join(".cache")).unwrap();
    (catalog, report)
}

pub fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git").arg("-C").arg(repo).args(args).output().unwrap();
    assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

pub fn commit(repo: &Path, message: &str) -> String {
    git(repo, &["add", "."]);
    git(repo, &["-c", "user.name=CI", "-c", "user.email=ci@example.com", "commit", "-qm", message]);
    git(repo, &["rev-parse", "HEAD"])
}

pub fn skill_repo(repo: &Path) -> String {
    skill(&repo.join("skills"), "sql-tuning", "Optimize PostgreSQL queries.", "Apache-2.0", "# SQL Tuning\nInspect plans.");
    git(repo, &["init", "-q", "-b", "main"]);
    commit(repo, "Initial verified skill")
}

pub fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

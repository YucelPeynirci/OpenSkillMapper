use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Trust classification for skill sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    #[default]
    VerifiedLocal,
    PinnedGit,
    CuratedRegistry,
    Untrusted,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustTier::VerifiedLocal => "verified_local",
            TrustTier::PinnedGit => "pinned_git",
            TrustTier::CuratedRegistry => "curated_registry",
            TrustTier::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseCategory {
    Permissive,
    WeakCopyleft,
    StrongCopyleft,
    Proprietary,
    Unknown,
}

impl LicenseCategory {
    pub fn is_open_source(self) -> bool {
        matches!(self, Self::Permissive | Self::WeakCopyleft | Self::StrongCopyleft)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

/// A declared trusted source for skill ingestion.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TrustedSource {
    pub source_id: String,
    /// `local_dir` or `git_repo`.
    pub kind: String,
    pub location: String,
    pub trust_tier: TrustTier,
    pub default_license: Option<String>,
    pub pinned_revision: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub require_manifest_hash: bool,
    /// Optional relative directory inside the source that holds the skills.
    pub subpath: String,
}

impl TrustedSource {
    pub fn local(source_id: impl Into<String>, location: impl Into<String>) -> Self {
        TrustedSource {
            source_id: source_id.into(),
            kind: "local_dir".into(),
            location: location.into(),
            ..Default::default()
        }
    }
}

/// Which SPDX licenses are accepted during ingestion.
#[derive(Debug, Clone)]
pub struct LicensePolicy {
    pub allow_permissive: bool,
    pub allow_weak_copyleft: bool,
    pub allow_strong_copyleft: bool,
    pub allow_unknown: bool,
    pub require_commercial_safe: bool,
    pub explicit_allow: Vec<String>,
    pub explicit_deny: Vec<String>,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        LicensePolicy {
            allow_permissive: true,
            allow_weak_copyleft: true,
            allow_strong_copyleft: false,
            allow_unknown: false,
            require_commercial_safe: true,
            explicit_allow: Vec::new(),
            explicit_deny: Vec::new(),
        }
    }
}

impl LicensePolicy {
    /// Stable key for cached verdicts. The text matches the 0.15 releases so their caches stay valid.
    pub(crate) fn cache_key(&self) -> String {
        fn flag(value: bool) -> &'static str {
            if value {
                "True"
            } else {
                "False"
            }
        }
        fn tuple(values: &[String]) -> String {
            let items: Vec<String> = values.iter().map(|v| format!("'{v}'")).collect();
            match items.len() {
                1 => format!("({},)", items[0]),
                _ => format!("({})", items.join(", ")),
            }
        }
        crate::util::sha256_hex(
            format!(
                "LicensePolicy(allow_permissive={}, allow_weak_copyleft={}, allow_strong_copyleft={}, \
                 allow_unknown={}, require_commercial_safe={}, explicit_allow={}, explicit_deny={})",
                flag(self.allow_permissive),
                flag(self.allow_weak_copyleft),
                flag(self.allow_strong_copyleft),
                flag(self.allow_unknown),
                flag(self.require_commercial_safe),
                tuple(&self.explicit_allow),
                tuple(&self.explicit_deny),
            )
            .as_bytes(),
        )
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseVerdict {
    pub spdx_id: String,
    pub category: LicenseCategory,
    pub allowed: bool,
    pub commercial_safe: bool,
    /// `frontmatter`, `license_file:NAME`, `source_default` or `none`.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub file_path: String,
    pub line_number: usize,
    pub snippet: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub passed: bool,
    /// 0 (clean) to 100 (critical).
    pub risk_score: u32,
    #[serde(default)]
    pub findings: Vec<SecurityFinding>,
    #[serde(default)]
    pub scanned_files: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub source_id: String,
    pub trust_tier: TrustTier,
    pub origin_path: String,
    pub content_sha256: String,
    #[serde(default)]
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub pinned_revision: Option<String>,
    #[serde(default = "yes")]
    pub verified: bool,
    #[serde(default)]
    pub verification_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeRequirements {
    pub os_list: Vec<String>,
    pub required_bins: Vec<String>,
    pub any_bins: Vec<String>,
    pub required_env: Vec<String>,
    pub required_tools: Vec<String>,
}

fn general() -> String {
    "general".into()
}

/// Normalized representation of an agent skill.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillRecord {
    pub skill_id: String,
    pub name: String,
    pub description: String,
    #[serde(skip)]
    pub body: String,
    #[serde(default = "general")]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub related_skills: Vec<String>,
    #[serde(default)]
    pub conflicts_with: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub token_estimate: u64,
    #[serde(default)]
    pub skill_path: String,
    #[serde(default)]
    pub supporting_files: Vec<String>,
    #[serde(default)]
    pub frontmatter: Map<String, Value>,
    #[serde(default)]
    pub requirements: RuntimeRequirements,
    #[serde(default)]
    pub provenance: Option<ProvenanceRecord>,
    #[serde(default)]
    pub license_verdict: Option<LicenseVerdict>,
    #[serde(default)]
    pub security_report: Option<SecurityReport>,
    #[serde(default = "yes")]
    pub materialized: bool,
}

impl SkillRecord {
    pub fn is_verified(&self) -> bool {
        self.provenance.as_ref().is_some_and(|p| p.verified)
            && self.license_verdict.as_ref().is_some_and(|l| l.allowed)
            && self.security_report.as_ref().is_some_and(|s| s.passed)
    }

    /// Public metadata: the body and raw frontmatter are never included.
    pub fn to_value(&self) -> Value {
        let mut value = serde_json::to_value(self).expect("skill records serialize");
        if let Some(map) = value.as_object_mut() {
            map.shift_remove("frontmatter");
        }
        value
    }
}

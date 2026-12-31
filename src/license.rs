//! SPDX license detection, normalization, and policy gate.

use crate::util::resolve;
use crate::{LicenseCategory, LicensePolicy, LicenseVerdict, SkillRecord};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const PERMISSIVE: &[&str] = &[
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSD-0-Clause", "0BSD", "ISC", "Unlicense",
    "CC0-1.0", "Zlib", "BSL-1.0", "Artistic-2.0", "Python-2.0", "BlueOak-1.0.0",
];
const WEAK_COPYLEFT: &[&str] = &[
    "MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "EPL-2.0",
    "CC-BY-4.0", "CC-BY-SA-4.0",
];
const STRONG_COPYLEFT: &[&str] = &[
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only",
    "AGPL-3.0-or-later",
];
const PROPRIETARY_MARKERS: &[&str] = &[
    "all rights reserved", "proprietary", "non-commercial", "cc-by-nc", "no-commercial", "confidential",
    "source-available", "bsl-1.1", "sspl",
];
const ALIASES: &[(&str, &str)] = &[
    ("mit", "MIT"),
    ("mit license", "MIT"),
    ("apache 2.0", "Apache-2.0"),
    ("apache-2.0", "Apache-2.0"),
    ("apache 2", "Apache-2.0"),
    ("apache license 2.0", "Apache-2.0"),
    ("apache license, version 2.0", "Apache-2.0"),
    ("bsd-3-clause", "BSD-3-Clause"),
    ("bsd 3-clause", "BSD-3-Clause"),
    ("bsd-2-clause", "BSD-2-Clause"),
    ("bsd 2-clause", "BSD-2-Clause"),
    ("0bsd", "0BSD"),
    ("isc", "ISC"),
    ("unlicense", "Unlicense"),
    ("cc0", "CC0-1.0"),
    ("cc0-1.0", "CC0-1.0"),
    ("mpl-2.0", "MPL-2.0"),
    ("mpl 2.0", "MPL-2.0"),
    ("lgpl-3.0", "LGPL-3.0-or-later"),
    ("lgpl-2.1", "LGPL-2.1-or-later"),
    ("gpl-3.0", "GPL-3.0-or-later"),
    ("gpl-2.0", "GPL-2.0-or-later"),
    ("agpl-3.0", "AGPL-3.0-or-later"),
    ("cc-by-4.0", "CC-BY-4.0"),
    ("cc-by-sa-4.0", "CC-BY-SA-4.0"),
];

pub const LICENSE_FILENAMES: [&str; 5] = ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.txt"];

fn open_spdx() -> impl Iterator<Item = &'static str> {
    PERMISSIVE.iter().chain(WEAK_COPYLEFT).chain(STRONG_COPYLEFT).copied()
}

pub fn normalize_spdx(raw: Option<&str>) -> String {
    let Some(raw) = raw.filter(|r| !r.is_empty()) else {
        return "UNKNOWN".into();
    };
    let cleaned = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let low = cleaned.to_lowercase();
    if let Some((_, id)) = ALIASES.iter().find(|(alias, _)| *alias == low) {
        return id.to_string();
    }
    if let Some(id) = open_spdx().find(|id| id.to_lowercase() == low) {
        return id.to_string();
    }
    if PROPRIETARY_MARKERS.iter().any(|m| low.contains(m)) {
        return "PROPRIETARY".into();
    }
    cleaned
}

pub fn detect_license_from_text(text: &str) -> Option<&'static str> {
    let low = text.to_lowercase();
    let has = |needle: &str| low.contains(needle);
    let id = if has("apache license") && has("version 2.0") {
        "Apache-2.0"
    } else if has("permission is hereby granted, free of charge") && has("the software is provided \"as is\"") {
        "MIT"
    } else if has("redistribution and use in source and binary forms") {
        if has("neither the name of") {
            "BSD-3-Clause"
        } else {
            "BSD-2-Clause"
        }
    } else if has("mozilla public license") && has("2.0") {
        "MPL-2.0"
    } else if has("gnu affero general public license") {
        "AGPL-3.0-or-later"
    } else if has("gnu lesser general public license") {
        if has("version 3") {
            "LGPL-3.0-or-later"
        } else {
            "LGPL-2.1-or-later"
        }
    } else if has("gnu general public license") {
        if has("version 3") {
            "GPL-3.0-or-later"
        } else {
            "GPL-2.0-or-later"
        }
    } else if has("permission to use, copy, modify, and/or distribute this software for any purpose") {
        "ISC"
    } else if has("this is free and unencumbered software released into the public domain") {
        "Unlicense"
    } else if PROPRIETARY_MARKERS.iter().any(|m| has(m)) {
        "PROPRIETARY"
    } else {
        return None;
    };
    Some(id)
}

fn read_license_text(path: &Path) -> Option<String> {
    if crate::util::is_symlink(path) || !path.is_file() {
        return None;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    file.take(12_000).read_to_end(&mut data).ok()?;
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn find_license_file(skill_dir: &Path, stop_at: Option<&Path>) -> Option<(&'static str, PathBuf)> {
    let mut current = resolve(skill_dir);
    let boundary = match stop_at {
        Some(root) => resolve(root),
        None => current.parent()?.to_path_buf(),
    };
    while current.starts_with(&boundary) {
        for name in LICENSE_FILENAMES {
            let candidate = current.join(name);
            if let Some(id) = read_license_text(&candidate).and_then(|t| detect_license_from_text(&t)) {
                return Some((id, candidate));
            }
        }
        if current == boundary || !current.pop() {
            break;
        }
    }
    None
}

pub fn classify_license(spdx_id: &str) -> (LicenseCategory, bool) {
    if PERMISSIVE.contains(&spdx_id) {
        (LicenseCategory::Permissive, true)
    } else if WEAK_COPYLEFT.contains(&spdx_id) {
        (LicenseCategory::WeakCopyleft, true)
    } else if STRONG_COPYLEFT.contains(&spdx_id) {
        (LicenseCategory::StrongCopyleft, false)
    } else if spdx_id == "PROPRIETARY" {
        (LicenseCategory::Proprietary, false)
    } else {
        (LicenseCategory::Unknown, false)
    }
}

/// Determine a skill's SPDX license and check it against the active policy.
pub fn evaluate_license(
    skill: &SkillRecord,
    policy: &LicensePolicy,
    source_default: Option<&str>,
    source_root: Option<&Path>,
) -> LicenseVerdict {
    let declared = |value: Option<&Value>| {
        value.and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty()).map(String::from)
    };
    let mut raw = declared(skill.frontmatter.get("license")).or_else(|| {
        declared(skill.frontmatter.get("metadata").and_then(|m| m.get("license")))
    });
    let mut origin = if raw.is_some() { "frontmatter".to_string() } else { "none".to_string() };

    let unrecognized = raw.as_deref().is_some_and(|r| {
        let id = normalize_spdx(Some(r));
        id != "PROPRIETARY" && !open_spdx().any(|known| known == id)
    });
    if (raw.is_none() || unrecognized) && !skill.skill_path.is_empty() {
        // Missing, or free text such as "Complete terms in LICENSE.txt": consult the license file.
        if let Some((id, path)) = find_license_file(Path::new(&skill.skill_path), source_root) {
            raw = Some(id.to_string());
            origin = format!("license_file:{}", crate::util::file_name(&path));
        }
    }
    if raw.is_none() {
        if let Some(default) = source_default.filter(|d| !d.is_empty()) {
            raw = Some(default.to_string());
            origin = "source_default".into();
        }
    }

    let spdx_id = normalize_spdx(raw.as_deref());
    let (category, commercial_safe) = classify_license(&spdx_id);
    let (allowed, reason) = if policy.explicit_deny.contains(&spdx_id) {
        (false, format!("License {spdx_id} is explicitly denied by policy"))
    } else if policy.explicit_allow.contains(&spdx_id) {
        (true, format!("License {spdx_id} is explicitly allowed by policy"))
    } else {
        let pick = |allowed: bool, yes: &str, no: &str| (allowed, if allowed { yes } else { no }.to_string());
        match category {
            LicenseCategory::Permissive => pick(
                policy.allow_permissive,
                "Permissive OSI-approved license",
                "Permissive licenses disabled by policy",
            ),
            LicenseCategory::WeakCopyleft => pick(
                policy.allow_weak_copyleft,
                "Weak-copyleft open license",
                "Weak-copyleft licenses disabled by policy",
            ),
            LicenseCategory::StrongCopyleft => pick(
                policy.allow_strong_copyleft && !policy.require_commercial_safe,
                "Strong-copyleft license allowed by policy",
                &format!("Strong-copyleft license {spdx_id} blocked by commercial-safe policy"),
            ),
            LicenseCategory::Proprietary => (false, "Proprietary or non-commercial license is blocked".into()),
            LicenseCategory::Unknown => pick(
                policy.allow_unknown && !policy.require_commercial_safe,
                "Unknown license allowed by relaxed policy",
                "Missing or unrecognized open-source license",
            ),
        }
    };
    LicenseVerdict { spdx_id, category, allowed, commercial_safe, source: origin, reason }
}

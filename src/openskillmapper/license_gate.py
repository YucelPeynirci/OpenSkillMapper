"""SPDX license detection, normalization, and policy gate."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from openskillmapper.models import LicenseCategory, LicensePolicy, LicenseVerdict, SkillRecord

PERMISSIVE_SPDX = frozenset({
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-0-Clause",
    "0BSD",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Zlib",
    "BSL-1.0",
    "Artistic-2.0",
    "Python-2.0",
    "BlueOak-1.0.0",
})

WEAK_COPYLEFT_SPDX = frozenset({
    "MPL-2.0",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "EPL-2.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
})

STRONG_COPYLEFT_SPDX = frozenset({
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
})

PROPRIETARY_MARKERS = (
    "all rights reserved",
    "proprietary",
    "non-commercial",
    "cc-by-nc",
    "no-commercial",
    "confidential",
    "source-available",
    "bsl-1.1",
    "sspl",
)

_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "0bsd": "0BSD",
    "isc": "ISC",
    "unlicense": "Unlicense",
    "cc0": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "lgpl-3.0": "LGPL-3.0-or-later",
    "lgpl-2.1": "LGPL-2.1-or-later",
    "gpl-3.0": "GPL-3.0-or-later",
    "gpl-2.0": "GPL-2.0-or-later",
    "agpl-3.0": "AGPL-3.0-or-later",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
}

_LICENSE_FILENAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.txt")


def normalize_spdx(raw: str | None) -> str:
    if not raw:
        return "UNKNOWN"
    cleaned = re.sub(r"\s+", " ", raw.strip())
    low = cleaned.lower()
    if low in _ALIASES:
        return _ALIASES[low]
    for spdx in PERMISSIVE_SPDX | WEAK_COPYLEFT_SPDX | STRONG_COPYLEFT_SPDX:
        if spdx.lower() == low:
            return spdx
    for marker in PROPRIETARY_MARKERS:
        if marker in low:
            return "PROPRIETARY"
    return cleaned


def _detect_license_from_text(text: str) -> str | None:
    low = text.lower()
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in low and "the software is provided \"as is\"" in low:
        return "MIT"
    if "redistribution and use in source and binary forms" in low:
        if "neither the name of" in low:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "mozilla public license" in low and "2.0" in low:
        return "MPL-2.0"
    if "gnu affero general public license" in low:
        return "AGPL-3.0-or-later"
    if "gnu lesser general public license" in low:
        return "LGPL-3.0-or-later" if "version 3" in low else "LGPL-2.1-or-later"
    if "gnu general public license" in low:
        return "GPL-3.0-or-later" if "version 3" in low else "GPL-2.0-or-later"
    if "permission to use, copy, modify, and/or distribute this software for any purpose" in low:
        return "ISC"
    if "this is free and unencumbered software released into the public domain" in low:
        return "Unlicense"
    for marker in PROPRIETARY_MARKERS:
        if marker in low:
            return "PROPRIETARY"
    return None


def _read_license_text(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return None
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return None
        return stream.read(12000).decode('utf-8', errors='replace')


def _find_license_file(skill_dir: Path, stop_at: Path | None = None) -> tuple[str | None, Path | None]:
    current = skill_dir.resolve()
    boundary = stop_at.resolve() if stop_at is not None else current.parent
    while current.is_relative_to(boundary):
        for fname in _LICENSE_FILENAMES:
            candidate = current / fname
            text = _read_license_text(candidate)
            if text is not None and (detected := _detect_license_from_text(text)):
                return detected, candidate
        if current == boundary:
            break
        current = current.parent
    return None, None


def classify_license(spdx_id: str) -> tuple[LicenseCategory, bool]:
    if spdx_id in PERMISSIVE_SPDX:
        return LicenseCategory.PERMISSIVE, True
    if spdx_id in WEAK_COPYLEFT_SPDX:
        return LicenseCategory.WEAK_COPYLEFT, True
    if spdx_id in STRONG_COPYLEFT_SPDX:
        return LicenseCategory.STRONG_COPYLEFT, False
    if spdx_id == "PROPRIETARY":
        return LicenseCategory.PROPRIETARY, False
    return LicenseCategory.UNKNOWN, False


def evaluate_license(
    skill: SkillRecord,
    policy: LicensePolicy | None = None,
    source_default_license: str | None = None,
    source_root: Path | None = None,
) -> LicenseVerdict:
    """Determine a skill's SPDX license and check it against the active LicensePolicy."""
    policy = policy or LicensePolicy()

    raw_license: str | None = None
    origin = "none"

    fm_license = skill.frontmatter.get("license")
    if isinstance(fm_license, str) and fm_license.strip():
        raw_license = fm_license.strip()
        origin = "frontmatter"
    else:
        meta = skill.frontmatter.get("metadata")
        if isinstance(meta, dict) and isinstance(meta.get("license"), str) and meta["license"].strip():
            raw_license = meta["license"].strip()
            origin = "frontmatter"

    if raw_license is None or (
        origin == "frontmatter"
        and normalize_spdx(raw_license) not in (PERMISSIVE_SPDX | WEAK_COPYLEFT_SPDX | STRONG_COPYLEFT_SPDX | {"PROPRIETARY"})
    ):
        # Missing, or free text such as "Complete terms in LICENSE.txt": consult the license file.
        detected, lic_path = _find_license_file(Path(skill.skill_path), stop_at=source_root) if skill.skill_path else (None, None)
        if detected:
            raw_license = detected
            origin = f"license_file:{lic_path.name}" if lic_path else "license_file"

    if raw_license is None and source_default_license:
        raw_license = source_default_license
        origin = "source_default"

    spdx_id = normalize_spdx(raw_license)
    category, commercial_safe = classify_license(spdx_id)

    if spdx_id in policy.explicit_deny:
        return LicenseVerdict(
            spdx_id=spdx_id,
            category=category,
            allowed=False,
            commercial_safe=commercial_safe,
            source=origin,
            reason=f"License {spdx_id} is explicitly denied by policy",
        )

    if spdx_id in policy.explicit_allow:
        return LicenseVerdict(
            spdx_id=spdx_id,
            category=category,
            allowed=True,
            commercial_safe=commercial_safe,
            source=origin,
            reason=f"License {spdx_id} is explicitly allowed by policy",
        )

    allowed = False
    reason = ""
    if category == LicenseCategory.PERMISSIVE:
        allowed = policy.allow_permissive
        reason = "Permissive OSI-approved license" if allowed else "Permissive licenses disabled by policy"
    elif category == LicenseCategory.WEAK_COPYLEFT:
        allowed = policy.allow_weak_copyleft
        reason = "Weak-copyleft open license" if allowed else "Weak-copyleft licenses disabled by policy"
    elif category == LicenseCategory.STRONG_COPYLEFT:
        allowed = policy.allow_strong_copyleft and not policy.require_commercial_safe
        reason = (
            "Strong-copyleft license allowed by policy"
            if allowed
            else f"Strong-copyleft license {spdx_id} blocked by commercial-safe policy"
        )
    elif category == LicenseCategory.PROPRIETARY:
        allowed = False
        reason = "Proprietary or non-commercial license is blocked"
    else:
        allowed = policy.allow_unknown and not policy.require_commercial_safe
        reason = (
            "Unknown license allowed by relaxed policy"
            if allowed
            else "Missing or unrecognized open-source license"
        )

    return LicenseVerdict(
        spdx_id=spdx_id,
        category=category,
        allowed=allowed,
        commercial_safe=commercial_safe,
        source=origin,
        reason=reason,
    )

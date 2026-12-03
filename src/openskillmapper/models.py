"""Core data models for OpenSkillMapper."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class TrustTier(str, Enum):
    """Trust classification for skill sources."""

    VERIFIED_LOCAL = "verified_local"
    PINNED_GIT = "pinned_git"
    CURATED_REGISTRY = "curated_registry"
    UNTRUSTED = "untrusted"


class LicenseCategory(str, Enum):
    """Normalized license policy bucket."""

    PERMISSIVE = "permissive"
    WEAK_COPYLEFT = "weak_copyleft"
    STRONG_COPYLEFT = "strong_copyleft"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    """Security finding severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True)
class TrustedSource:
    """A declared trusted source for skill ingestion."""

    source_id: str
    kind: str  # 'local_dir', 'git_repo', 'manifest'
    location: str
    trust_tier: TrustTier = TrustTier.VERIFIED_LOCAL
    default_license: str | None = None
    pinned_revision: str | None = None
    allowed_hosts: tuple[str, ...] = ()
    require_manifest_hash: bool = False
    subpath: str = ""  # optional relative directory inside the source that holds the skills


@dataclass(frozen=True)
class LicensePolicy:
    """Policy governing which SPDX licenses are accepted during ingestion."""

    allow_permissive: bool = True
    allow_weak_copyleft: bool = True
    allow_strong_copyleft: bool = False
    allow_unknown: bool = False
    require_commercial_safe: bool = True
    explicit_allow: tuple[str, ...] = ()
    explicit_deny: tuple[str, ...] = ()


@dataclass(frozen=True)
class LicenseVerdict:
    """Result of license normalization and policy evaluation."""

    spdx_id: str
    category: LicenseCategory
    allowed: bool
    commercial_safe: bool
    source: str  # 'frontmatter', 'license_file', 'source_default', 'none'
    reason: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        return data


@dataclass(frozen=True)
class SecurityFinding:
    """Single static security finding inside a skill bundle."""

    rule_id: str
    category: str
    severity: Severity
    file_path: str
    line_number: int
    snippet: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(frozen=True)
class SecurityReport:
    """Aggregated security audit report for a skill."""

    passed: bool
    risk_score: int  # 0 (clean) to 100 (critical)
    findings: tuple[SecurityFinding, ...] = ()
    scanned_files: tuple[str, ...] = ()
    summary: str = ""

    @property
    def blocking_findings(self) -> tuple[SecurityFinding, ...]:
        return tuple(
            f for f in self.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "scanned_files": list(self.scanned_files),
            "summary": self.summary,
        }


@dataclass(frozen=True)
class ProvenanceRecord:
    """Cryptographic provenance and source tracking for a skill."""

    source_id: str
    trust_tier: TrustTier
    origin_path: str
    content_sha256: str
    file_hashes: dict[str, str] = field(default_factory=dict)
    pinned_revision: str | None = None
    verified: bool = True
    verification_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["trust_tier"] = self.trust_tier.value
        return data


@dataclass(frozen=True)
class RuntimeRequirements:
    """Normalized runtime requirements parsed from Agent Skills metadata."""

    os_list: tuple[str, ...] = ()
    required_bins: tuple[str, ...] = ()
    any_bins: tuple[str, ...] = ()
    required_env: tuple[str, ...] = ()
    required_tools: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "os_list": list(self.os_list),
            "required_bins": list(self.required_bins),
            "any_bins": list(self.any_bins),
            "required_env": list(self.required_env),
            "required_tools": list(self.required_tools),
        }


@dataclass
class SkillRecord:
    """Normalized, verified representation of an agent skill."""

    skill_id: str
    name: str
    description: str
    body: str
    category: str = "general"
    tags: tuple[str, ...] = ()
    triggers: tuple[str, ...] = ()
    related_skills: tuple[str, ...] = ()
    conflicts_with: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    token_estimate: int = 0
    skill_path: str = ""
    supporting_files: tuple[str, ...] = ()
    frontmatter: dict[str, Any] = field(default_factory=dict)
    requirements: RuntimeRequirements = field(default_factory=RuntimeRequirements)
    provenance: ProvenanceRecord | None = None
    license_verdict: LicenseVerdict | None = None
    security_report: SecurityReport | None = None
    materialized: bool = True

    @property
    def is_verified(self) -> bool:
        return bool(
            self.provenance
            and self.provenance.verified
            and self.license_verdict
            and self.license_verdict.allowed
            and self.security_report
            and self.security_report.passed
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "tags": list(self.tags),
            "triggers": list(self.triggers),
            "related_skills": list(self.related_skills),
            "conflicts_with": list(self.conflicts_with),
            "capabilities": list(self.capabilities),
            "token_estimate": self.token_estimate,
            "skill_path": self.skill_path,
            "supporting_files": list(self.supporting_files),
            "requirements": self.requirements.to_dict(),
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "license_verdict": self.license_verdict.to_dict() if self.license_verdict else None,
            "security_report": self.security_report.to_dict() if self.security_report else None,
            "materialized": self.materialized,
        }

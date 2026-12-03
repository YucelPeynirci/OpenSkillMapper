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


@dataclass(frozen=True)
class RuntimeEnvironment:
    """Runtime capabilities used to filter incompatible skills."""

    os_name: str = "linux"  # 'linux', 'darwin', 'win32'
    available_bins: frozenset[str] = field(default_factory=frozenset)
    available_env: frozenset[str] = field(default_factory=frozenset)
    available_tools: frozenset[str] = field(default_factory=frozenset)
    strict_bins: bool = False
    strict_env: bool = False

    @classmethod
    def detect(
        cls,
        *,
        strict_bins: bool = False,
        strict_env: bool = False,
        available_tools: tuple[str, ...] | frozenset[str] = (),
    ) -> "RuntimeEnvironment":
        import os
        import sys

        os_name = sys.platform
        if os_name.startswith("linux"):
            os_name = "linux"
        elif os_name == "darwin":
            os_name = "darwin"
        elif os_name.startswith("win"):
            os_name = "win32"

        bins: set[str] = set()
        if strict_bins:
            for entry in os.environ.get("PATH", "").split(os.pathsep):
                if not entry or not os.path.isdir(entry):
                    continue
                try:
                    for item in os.listdir(entry):
                        full = os.path.join(entry, item)
                        if os.path.isfile(full) and os.access(full, os.X_OK):
                            bins.add(item)
                except OSError:
                    continue

        return cls(
            os_name=os_name,
            available_bins=frozenset(bins),
            available_env=frozenset(os.environ.keys()),
            available_tools=frozenset(available_tools),
            strict_bins=strict_bins,
            strict_env=strict_env,
        )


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
        }


@dataclass(frozen=True)
class MatchResult:
    """Ranked skill match with transparent score breakdown."""

    skill: SkillRecord
    score: float
    bm25_score: float
    semantic_score: float
    dense_score: float = 0.0
    metadata_boost: float = 0.0
    matched_terms: tuple[str, ...] = ()
    eligible: bool = True
    ineligibility_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_id": self.skill.skill_id,
            "name": self.skill.name,
            "description": self.skill.description,
            "category": self.skill.category,
            "score": round(self.score, 6),
            "bm25_score": round(self.bm25_score, 6),
            "semantic_score": round(self.semantic_score, 6),
            "dense_score": round(self.dense_score, 6),
            "metadata_boost": round(self.metadata_boost, 6),
            "matched_terms": list(self.matched_terms),
            "eligible": self.eligible,
            "ineligibility_reasons": list(self.ineligibility_reasons),
            "license": self.skill.license_verdict.spdx_id if self.skill.license_verdict else "UNKNOWN",
            "risk_score": self.skill.security_report.risk_score if self.skill.security_report else 100,
            "token_estimate": self.skill.token_estimate,
            "skill_path": self.skill.skill_path,
        }


@dataclass(frozen=True)
class CompositionPlan:
    """A compatible, deduplicated, token-budgeted set of skills for a task."""

    query: str
    facets: tuple[str, ...]
    selected: tuple[MatchResult, ...]
    excluded_conflicts: tuple[dict[str, str], ...] = ()
    excluded_budget: tuple[str, ...] = ()
    total_tokens: int = 0
    token_budget: int = 4000
    coverage_ratio: float = 0.0
    rationale: tuple[str, ...] = ()
    uncovered_facets: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = {
            "query": self.query,
            "facets": list(self.facets),
            "selected": [m.to_dict() for m in self.selected],
            "excluded_conflicts": list(self.excluded_conflicts),
            "excluded_budget": list(self.excluded_budget),
            "total_tokens": self.total_tokens,
            "token_budget": self.token_budget,
            "coverage_ratio": round(self.coverage_ratio, 4),
            "rationale": list(self.rationale),
        }
        if self.uncovered_facets:
            data["uncovered_facets"] = list(self.uncovered_facets)
        return data

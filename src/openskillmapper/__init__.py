"""OpenSkillMapper: local-first, verified Agent Skills search, auditing, and on-demand loading."""

from openskillmapper.catalog import SkillCatalog
from openskillmapper.discovery import IndexedSkills
from openskillmapper.models import (
    LicensePolicy,
    LicenseVerdict,
    ProvenanceRecord,
    SecurityFinding,
    SecurityReport,
    SkillRecord,
    TrustedSource,
)

__version__ = "0.11.0"

__all__ = [
    "__version__",
    "IndexedSkills",
    "LicensePolicy",
    "LicenseVerdict",
    "ProvenanceRecord",
    "SecurityFinding",
    "SecurityReport",
    "SkillCatalog",
    "SkillRecord",
    "TrustedSource",
]

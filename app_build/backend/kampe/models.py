"""Data models for KampeSecure."""

from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class VulnerabilityClass(str, Enum):
    EXPOSED_CREDENTIALS = "exposed_credentials"
    CICD_MISCONFIGURATION = "cicd_misconfiguration"
    VULNERABLE_DEPENDENCIES = "vulnerable_dependencies"
    XSS = "xss"
    SQL_INJECTION = "sql_injection"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    """Represents a discovered security finding."""
    model_config = ConfigDict(populate_by_name=True)

    file: str
    line: int
    col: Optional[int] = None
    vulnerability_class: VulnerabilityClass = Field(
        alias="class",
        default=VulnerabilityClass.UNKNOWN,
    )
    description: str
    severity: Severity = Severity.MEDIUM
    detector: str
    rule_id: Optional[str] = None
    snippet: Optional[str] = None
    # In-memory only; excluded from JSON serialization
    raw_secret: Optional[str] = Field(default=None, exclude=True)
    mask_label: Optional[str] = None

    def to_benchmark_dict(self) -> Dict:
        """Serialize to the exact schema expected by benchmark score.py."""
        return {
            "file": self.file,
            "line": self.line,
            "class": self.vulnerability_class.value,
            "description": self.description,
        }


class TriageVerdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_HUMAN = "needs_human"


class TriageResult(BaseModel):
    verdict: TriageVerdict
    reasoning: str
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)


class FixPlan(BaseModel):
    finding_id: str
    target_file: str
    description: str
    patch_diff: str
    env_vars_needed: List[str] = Field(default_factory=list)
    instructions: str = ""


class PRPackage(BaseModel):
    repo: str
    branch: str
    title: str
    body: str
    diff: str
    tier_label: str = "Tier: C (Static Verification)"
    rollback_notes: str

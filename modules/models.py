"""Data models shared across the scanner, analyzer, risk engine, database, and GUI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


POLICY_PROFILES = ("Standard", "Strict", "Shared")

POLICY_DESCRIPTIONS = {
    "Standard": "Balanced Least Privilege for personal machines and project folders.",
    "Strict": "Zero-trust baseline: flags any non-owner read/write access on private files.",
    "Shared": "Collaborative folder mode: permits Users read-only on non-sensitive docs.",
}

RISK_LEVELS = ("Critical", "High", "Medium", "Low", "Secure")

RISK_COLORS = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#38BDF8",
    "Secure": "#22C55E",
}

RISK_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Secure": 4,
}


@dataclass
class AclEntry:
    """Normalized representation of a Windows ACE or POSIX permission subject."""

    principal: str
    sid: str
    access_type: str  # "Allow" or "Deny"
    rights: List[str]
    rights_summary: str
    is_inherited: bool = False
    raw_mask: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "principal": self.principal,
            "sid": self.sid,
            "access_type": self.access_type,
            "rights": list(self.rights),
            "rights_summary": self.rights_summary,
            "is_inherited": self.is_inherited,
            "raw_mask": self.raw_mask,
        }


@dataclass
class PermissionInfo:
    """Platform-aware permission snapshot for a file or folder."""

    platform_name: str  # "Windows" or "POSIX"
    owner: str
    owner_sid: str = ""
    summary: str = ""
    posix_mode_octal: str = ""
    posix_mode_symbolic: str = ""
    is_readonly: bool = False
    is_world_writable: bool = False
    is_world_readable: bool = False
    has_suid_sgid: bool = False
    sddl: str = ""
    aces: List[AclEntry] = field(default_factory=list)
    inspection_error: str = ""
    limitations_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform_name": self.platform_name,
            "owner": self.owner,
            "owner_sid": self.owner_sid,
            "summary": self.summary,
            "posix_mode_octal": self.posix_mode_octal,
            "posix_mode_symbolic": self.posix_mode_symbolic,
            "is_readonly": self.is_readonly,
            "is_world_writable": self.is_world_writable,
            "is_world_readable": self.is_world_readable,
            "has_suid_sgid": self.has_suid_sgid,
            "sddl": self.sddl,
            "aces": [a.to_dict() for a in self.aces],
            "inspection_error": self.inspection_error,
            "limitations_note": self.limitations_note,
        }


@dataclass
class RiskIssue:
    """Detailed explanation of a single permission misconfiguration."""

    title: str
    severity: str
    score_contribution: int
    detected_permission: str
    danger_explanation: str
    violated_principle: str
    recommended_action: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "score_contribution": self.score_contribution,
            "detected_permission": self.detected_permission,
            "danger_explanation": self.danger_explanation,
            "violated_principle": self.violated_principle,
            "recommended_action": self.recommended_action,
        }


@dataclass
class ScanFinding:
    """Complete audit record for a single scanned file or directory."""

    name: str
    full_path: str
    is_dir: bool
    file_type: str
    size_bytes: int
    created_at: str
    modified_at: str
    owner: str
    current_permissions: str
    risk_level: str
    risk_score: int
    issue_description: str
    recommended_action: str
    recommended_config: str
    issues: List[RiskIssue] = field(default_factory=list)
    permission_info: Optional[PermissionInfo] = None
    inaccessible: bool = False
    remediated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "full_path": self.full_path,
            "is_dir": self.is_dir,
            "file_type": self.file_type,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
            "modified_at": self.modified_at,
            "owner": self.owner,
            "current_permissions": self.current_permissions,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "issue_description": self.issue_description,
            "recommended_action": self.recommended_action,
            "recommended_config": self.recommended_config,
            "issues": [i.to_dict() for i in self.issues],
            "permission_info": self.permission_info.to_dict() if self.permission_info else None,
            "inaccessible": self.inaccessible,
            "remediated": self.remediated,
        }


@dataclass
class ScanSummary:
    """Aggregate summary of a folder scan stored in SQLite."""

    scan_id: Optional[int]
    scan_date: str
    target_folder: str
    total_files: int
    total_folders: int
    secure_files: int
    risky_files: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    inaccessible_count: int
    applied_corrections: int = 0
    status: str = "Completed"
    duration_seconds: float = 0.0
    is_demo_scan: bool = False
    policy_profile: str = "Standard"

    @property
    def risk_distribution(self) -> Dict[str, int]:
        return {
            "Critical": self.critical_count,
            "High": self.high_count,
            "Medium": self.medium_count,
            "Low": self.low_count,
            "Secure": self.secure_files,
        }

    @property
    def health_score(self) -> int:
        score, _ = calculate_health_score(
            self.total_files + self.total_folders,
            self.critical_count,
            self.high_count,
            self.medium_count,
            self.low_count,
        )
        return score

    @property
    def health_grade(self) -> str:
        _, grade = calculate_health_score(
            self.total_files + self.total_folders,
            self.critical_count,
            self.high_count,
            self.medium_count,
            self.low_count,
        )
        return grade


def calculate_health_score(
    total_items: int,
    critical_count: int,
    high_count: int,
    medium_count: int,
    low_count: int,
) -> Tuple[int, str]:
    """Compute an overall 0-100 security posture score and letter grade (A-F)."""
    if total_items <= 0:
        return 100, "A"
    weighted_sum = (
        critical_count * 95.0
        + high_count * 70.0
        + medium_count * 40.0
        + low_count * 15.0
    )
    avg_penalty = weighted_sum / max(1, total_items)
    presence_penalty = min(25.0, critical_count * 8.0 + high_count * 4.0 + medium_count * 1.5)
    score = int(round(max(0.0, min(100.0, 100.0 - avg_penalty - presence_penalty))))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade

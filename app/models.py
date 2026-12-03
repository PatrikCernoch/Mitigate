"""Data models for the Windows Server vulnerability mitigation app."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class RestartType(str, Enum):
    OS_REBOOT = "OS_REBOOT"
    OS_REBOOT_POSSIBLE = "OS_REBOOT_POSSIBLE"
    APP_RESTART = "APP_RESTART"
    NONE = "NONE"

    @property
    def label_cs(self) -> str:
        labels = {
            RestartType.OS_REBOOT: "Restart OS nutný",
            RestartType.OS_REBOOT_POSSIBLE: "Možný restart OS",
            RestartType.APP_RESTART: "Restart aplikace / služby",
            RestartType.NONE: "Bez restartu",
        }
        return labels[self]

    @property
    def severity_rank(self) -> int:
        ranks = {
            RestartType.NONE: 0,
            RestartType.APP_RESTART: 1,
            RestartType.OS_REBOOT_POSSIBLE: 2,
            RestartType.OS_REBOOT: 3,
        }
        return ranks[self]


@dataclass
class ColumnMapping:
    hostname: str
    problem: str
    file_path: Optional[str] = None
    severity: Optional[str] = None
    cve: Optional[str] = None
    extra_notes: Optional[str] = None


@dataclass
class VulnerabilityRow:
    row_number: int
    hostname: str
    problem: str
    file_path: str = ""
    severity: str = ""
    cve: str = ""
    extra_notes: str = ""
    raw_data: Dict[str, str] = field(default_factory=dict)


@dataclass
class RemediationResult:
    row_number: int
    hostname: str
    problem: str
    file_path: str
    severity: str
    detected_cves: List[str]
    detected_kbs: List[str]
    rule_id: str
    rule_name: str
    category: str
    matched: bool
    confidence: str  # "Vysoká", "Střední", "Nízká (manuální kontrola)"
    restart_type: RestartType
    restart_label: str
    restart_detail: str
    description: str
    steps: List[str]
    script: str
    oneliner: str = ""
    references: List[Dict[str, str]] = field(default_factory=list)
    raw_data: Dict[str, str] = field(default_factory=dict)


@dataclass
class ServerAction:
    rule_id: str
    title: str
    category: str
    matched: bool
    restart_type: RestartType
    restart_label: str
    restart_detail: str
    steps: List[str]
    description: str
    script: str
    oneliner: str = ""
    references: List[Dict[str, str]] = field(default_factory=list)
    affected_count: int = 1
    cves: List[str] = field(default_factory=list)
    file_paths: List[str] = field(default_factory=list)


@dataclass
class ServerSummary:
    hostname: str
    total_findings: int
    matched_findings: int
    unmatched_findings: int
    unique_actions_count: int
    restart_type: RestartType
    restart_label: str
    restart_reasons: List[str]
    categories: List[str]
    action_summary: str
    combined_script: str
    actions: List[ServerAction] = field(default_factory=list)
    findings: List[RemediationResult] = field(default_factory=list)

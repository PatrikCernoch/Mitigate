"""Customer-facing 3-sheet Excel report export (Report, Remediation Summary, Product Breakdown)."""
from __future__ import annotations

import io
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

from app.models import RemediationResult, RestartType, ServerSummary

# Exact 7 buckets and their recommended waves in exact order
BUCKET_ORDER: List[Tuple[str, str]] = [
    ("Wave 1 - No restart", "Wave 1"),
    ("Wave 1 - Lightweight application", "Wave 1"),
    ("Wave 2 - Config / deferred restart", "Wave 2"),
    ("Maintenance - OS reboot required", "Maintenance window"),
    ("Maintenance - App/service restart required", "Maintenance window"),
    ("Discovery first - owner confirmation", "Discovery first"),
    ("Manual review", "Manual review"),
]

BUCKET_TO_WAVE: Dict[str, str] = dict(BUCKET_ORDER)
BUCKET_RANK: Dict[str, int] = {name: idx for idx, (name, _) in enumerate(BUCKET_ORDER)}

REPORT_HEADERS: List[str] = [
    "Bucket",
    "Plugin ID",
    "Severity",
    "Status",
    "Hostname",
    "Plugin name",
    "Mitigation action description",
    "Mitigation status",
    "Mitigation notes",
    "OS reboot",
    "Application/Service restart",
    "Description",
    "Solution",
    "Plugin Output",
    "Operating system",
    "Company",
    "Installer link",
]

OVERVIEW_HEADERS: List[str] = [
    "Bucket",
    "Recommended Wave",
    "Findings",
    "Unique Plugins",
    "Affected Hosts",
]

DETAIL_HEADERS: List[str] = [
    "Bucket",
    "Recommended Wave",
    "Plugin ID",
    "Plugin Name",
    "CVE IDs",
    "Highest Severity",
    "Findings",
    "Affected Hosts",
    "Sample Hosts",
    "OS Reboot",
    "Application/Service restart",
    "Category",
    "Action Type",
    "Remediation Pattern",
    "Approved Script",
    "Playbook",
    "Mitigation action description",
    "Reason",
]

BREAKDOWN_HEADERS: List[str] = [
    "Plugin Rank",
    "Plugin ID",
    "Severity",
    "Plugin Name",
    "Detected Product / Owner",
    "Affected Server Count",
    "Component Instance Count",
    "Example Component Paths",
    "Customer",
    "Detection Basis",
]

BREAKDOWN_NOTE = (
    "Counts are unique servers per Plugin ID and detected product. "
    "A server with multiple products appears in each product subtotal. "
    "Missing hostnames use individual source rows. "
    "Owners are inferred from Plugin Output paths; confirm them before remediation."
)

SEVERITY_RANK: Dict[str, int] = {
    "critical": 0,
    "kritická": 0,
    "high": 1,
    "vysoká": 1,
    "medium": 2,
    "střední": 2,
    "low": 3,
    "nízká": 3,
    "info": 4,
    "informational": 4,
    "": 5,
}

# Exact styling palette matching the reference workbook
HEADER_GREEN_FILL = PatternFill("solid", fgColor="2E7D32")
NOTE_BLUE_FILL = PatternFill("solid", fgColor="D9EAF7")
ZEBRA_FILL = PatternFill("solid", fgColor="F8FAFC")

FONT_HEADER = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
FONT_BODY = Font(name="Calibri", size=11, bold=False, color="000000")
FONT_SECTION = Font(name="Calibri", size=12, bold=True, color="2E7D32")
FONT_TITLE = Font(name="Calibri", size=14, bold=True, color="2E7D32")
FONT_NOTE = Font(name="Calibri", size=11, bold=False, color="1E293B")

THIN_BORDER = Border(
    left=Side(style="thin", color="D9E2EC"),
    right=Side(style="thin", color="D9E2EC"),
    top=Side(style="thin", color="D9E2EC"),
    bottom=Side(style="thin", color="D9E2EC"),
)

WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\r\n\"'<>|]+")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass
class CustomerRuleMeta:
    bucket: str
    os_reboot: Optional[str]  # "YES", "NO", or None (UNKNOWN on summary)
    app_restart: Optional[str]  # "YES", "NO", or None (UNKNOWN on summary)
    category: str
    action_type: str
    remediation_pattern: str
    approved_script: Optional[str]
    playbook: Optional[str]
    mitigation_action: Optional[str]  # "UPDATE", "REMOVE", "CONFIGURE", None
    reason: str


# Explicit per-rule classification matching the customer remediation taxonomy
RULE_CUSTOMER_META: Dict[str, CustomerRuleMeta] = {
    # Wave 1 - No restart
    "citrix_workspace": CustomerRuleMeta(
        bucket="Wave 1 - No restart",
        os_reboot="NO",
        app_restart="NO",
        category="APPLICATION",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="No OS reboot or application/service restart is expected.",
    ),
    "stale_installer": CustomerRuleMeta(
        bucket="Wave 1 - No restart",
        os_reboot="NO",
        app_restart="NO",
        category="HYGIENE",
        action_type="FILE_CLEANUP",
        remediation_pattern="STALE_FILE_REMOVAL",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="REMOVE",
        reason="No OS reboot or application/service restart is expected.",
    ),
    "windows_defender": CustomerRuleMeta(
        bucket="Wave 1 - No restart",
        os_reboot="NO",
        app_restart="NO",
        category="SECURITY",
        action_type="DEFINITION_UPDATE",
        remediation_pattern="DEFENDER_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="No OS reboot or application/service restart is expected.",
    ),
    # Wave 1 - Lightweight application
    "chrome": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="APPLICATION",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    "edge": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="APPLICATION",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    "firefox": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="APPLICATION",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    "visual_studio": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="TOOL",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    "vscode": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="TOOL",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    "wireshark": CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="TOOL",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    ),
    # Wave 2 - Config / deferred restart
    "rdp_nla": CustomerRuleMeta(
        bucket="Wave 2 - Config / deferred restart",
        os_reboot="NO",
        app_restart="NO",
        category="CONFIG",
        action_type="CONFIG_CHANGE",
        remediation_pattern="REGISTRY_HARDENING",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Configuration hardening; takes effect on new sessions without immediate reboot.",
    ),
    "print_spooler": CustomerRuleMeta(
        bucket="Wave 2 - Config / deferred restart",
        os_reboot="NO",
        app_restart="YES",
        category="CONFIG",
        action_type="SERVICE_CONFIG",
        remediation_pattern="SERVICE_HARDENING",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Service hardening change; can be scheduled in Wave 2.",
    ),
    "winverifytrust": CustomerRuleMeta(
        bucket="Wave 2 - Config / deferred restart",
        os_reboot="NO",
        app_restart="NO",
        category="CONFIG",
        action_type="CONFIG_CHANGE",
        remediation_pattern="REGISTRY_HARDENING",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Registry hardening (EnableCertPaddingCheck); reboot can be deferred.",
    ),
    # Maintenance - OS reboot required
    "windows_kb": CustomerRuleMeta(
        bucket="Maintenance - OS reboot required",
        os_reboot="YES",
        app_restart="YES",
        category="OS_PATCH",
        action_type="OS_PATCH",
        remediation_pattern="WINDOWS_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Windows OS security update requires a planned reboot during maintenance window.",
    ),
    "smbv1": CustomerRuleMeta(
        bucket="Maintenance - OS reboot required",
        os_reboot="YES",
        app_restart="NO",
        category="CONFIG",
        action_type="OS_HARDENING",
        remediation_pattern="PROTOCOL_DISABLE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Disabling SMBv1 feature requires an OS reboot during maintenance window.",
    ),
    "tls_weak": CustomerRuleMeta(
        bucket="Maintenance - OS reboot required",
        os_reboot="YES",
        app_restart="YES",
        category="CONFIG",
        action_type="OS_HARDENING",
        remediation_pattern="SCHANNEL_HARDENING",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="SCHANNEL protocol hardening requires an OS reboot to apply across services.",
    ),
    "vmware_tools": CustomerRuleMeta(
        bucket="Maintenance - OS reboot required",
        os_reboot="YES",
        app_restart="YES",
        category="PLATFORM",
        action_type="INSTALLER_ONLY",
        remediation_pattern="AGENT_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="VMware Tools driver upgrade may require a planned OS reboot.",
    ),
    # Maintenance - App/service restart required
    "sql_server": CustomerRuleMeta(
        bucket="Maintenance - App/service restart required",
        os_reboot="YES",
        app_restart="YES",
        category="SERVICE_APP",
        action_type="SERVICE_APP_UPDATE",
        remediation_pattern="SERVICE_APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="SQL Server CU/GDR update requires database service restart and maintenance window.",
    ),
    "ssms": CustomerRuleMeta(
        bucket="Maintenance - App/service restart required",
        os_reboot="NO",
        app_restart="YES",
        category="TOOL",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="SSMS / Visual Studio Installer update; may require reboot (exit code 1641/3010).",
    ),
    "apache_tomcat": CustomerRuleMeta(
        bucket="Maintenance - App/service restart required",
        os_reboot="NO",
        app_restart="YES",
        category="SERVICE_APP",
        action_type="SERVICE_APP_UPDATE",
        remediation_pattern="SERVICE_APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Service application update requires scheduled service restart.",
    ),
    "openssh": CustomerRuleMeta(
        bucket="Maintenance - App/service restart required",
        os_reboot="NO",
        app_restart="YES",
        category="SERVICE_APP",
        action_type="SERVICE_APP_UPDATE",
        remediation_pattern="SERVICE_APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="OpenSSH service update requires restarting sshd during maintenance window.",
    ),
    # Discovery first - owner confirmation
    "dotnet": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="YES",
        app_restart="YES",
        category="RUNTIME",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="DOTNET_USAGE",
        approved_script="scripts/approved/dotnet-runtime-usage-check.ps1",
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Shared .NET runtime requires usage discovery and application owner confirmation before update/removal.",
    ),
    "java": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="NO",
        app_restart="YES",
        category="RUNTIME",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="JAVA_USAGE",
        approved_script="scripts/approved/java7-usage-check.ps1",
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Java runtime/bundled JDK requires owner confirmation and usage verification before remediation.",
    ),
    "sql_driver": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="YES",
        app_restart="YES",
        category="LIBRARY",
        action_type="SERVICE_APP_UPDATE",
        remediation_pattern="LIBRARY_REFERENCE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Database client driver update requires application owner confirmation for compatibility.",
    ),
    "openssl": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="NO",
        app_restart="YES",
        category="LIBRARY",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="LIBRARY_REFERENCE",
        approved_script=None,
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Bundled OpenSSL library requires identifying the owning application before remediation.",
    ),
    "vcredist": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="YES",
        app_restart="YES",
        category="RUNTIME",
        action_type="INSTALLER_ONLY",
        remediation_pattern="RUNTIME_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Shared VC++ runtime update may require reboot and owner confirmation.",
    ),
    "curl": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="NO",
        app_restart="YES",
        category="LIBRARY",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="LIBRARY_REFERENCE",
        approved_script=None,
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Bundled curl binary requires confirming whether it is OS-owned or bundled with an app.",
    ),
    "nodejs": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="NO",
        app_restart="YES",
        category="RUNTIME",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="RUNTIME_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Node.js runtime update requires application owner confirmation.",
    ),
    "python": CustomerRuleMeta(
        bucket="Discovery first - owner confirmation",
        os_reboot="NO",
        app_restart="YES",
        category="RUNTIME",
        action_type="SCRIPT_THEN_DECIDE",
        remediation_pattern="RUNTIME_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-runtime.md",
        mitigation_action="UPDATE",
        reason="Python runtime update requires confirming dependent scripts/applications with the owner.",
    ),
}

LIGHTWEIGHT_TOOLS: Set[str] = {
    "7zip",
    "notepadpp",
    "winrar",
    "putty",
    "winscp",
    "git",
    "vlc",
    "filezilla",
    "adobe_reader",
    "zoom",
    "teams",
    "keepass",
    "mremoteng",
    "postman",
    "mobaxterm",
    "beyond_compare",
}


def _classify_result(res: RemediationResult) -> CustomerRuleMeta:
    """Map an engine RemediationResult to exact customer taxonomy metadata."""
    if not res.matched or res.rule_id == "manual_review":
        return CustomerRuleMeta(
            bucket="Manual review",
            os_reboot=None,
            app_restart=None,
            category="APPLICATION",
            action_type="MANUAL_VENDOR_REVIEW",
            remediation_pattern="MANUAL_REVIEW",
            approved_script=None,
            playbook=None,
            mitigation_action=None,
            reason="Restart impact or remediation workflow is unknown or missing from KB metadata.",
        )

    if res.rule_id in RULE_CUSTOMER_META:
        return RULE_CUSTOMER_META[res.rule_id]

    if res.rule_id in LIGHTWEIGHT_TOOLS:
        return CustomerRuleMeta(
            bucket="Wave 1 - Lightweight application",
            os_reboot="NO",
            app_restart="YES",
            category="TOOL",
            action_type="INSTALLER_ONLY",
            remediation_pattern="APP_UPDATE",
            approved_script=None,
            playbook="playbooks/playbooks-core.md",
            mitigation_action="UPDATE",
            reason="Lightweight application/tool update; only the affected app may need restart.",
        )

    # Generic fallback based on restart_type for custom rules
    if res.restart_type == RestartType.NONE:
        return CustomerRuleMeta(
            bucket="Wave 1 - No restart",
            os_reboot="NO",
            app_restart="NO",
            category="APPLICATION",
            action_type="INSTALLER_ONLY",
            remediation_pattern="APP_UPDATE",
            approved_script=None,
            playbook="playbooks/playbooks-core.md",
            mitigation_action="UPDATE",
            reason="No OS reboot or application/service restart is expected.",
        )
    if res.restart_type == RestartType.OS_REBOOT:
        return CustomerRuleMeta(
            bucket="Maintenance - OS reboot required",
            os_reboot="YES",
            app_restart="YES",
            category="OS_PATCH",
            action_type="OS_PATCH",
            remediation_pattern="OS_UPDATE",
            approved_script=None,
            playbook="playbooks/playbooks-core.md",
            mitigation_action="UPDATE",
            reason="Remediation requires a planned OS reboot during a maintenance window.",
        )
    if res.restart_type == RestartType.OS_REBOOT_POSSIBLE:
        return CustomerRuleMeta(
            bucket="Maintenance - App/service restart required",
            os_reboot="YES",
            app_restart="YES",
            category="SERVICE_APP",
            action_type="SERVICE_APP_UPDATE",
            remediation_pattern="SERVICE_APP_UPDATE",
            approved_script=None,
            playbook="playbooks/playbooks-core.md",
            mitigation_action="UPDATE",
            reason="Application or service update may require a restart during maintenance window.",
        )
    return CustomerRuleMeta(
        bucket="Wave 1 - Lightweight application",
        os_reboot="NO",
        app_restart="YES",
        category="APPLICATION",
        action_type="INSTALLER_ONLY",
        remediation_pattern="APP_UPDATE",
        approved_script=None,
        playbook="playbooks/playbooks-core.md",
        mitigation_action="UPDATE",
        reason="Lightweight application/tool update; only the affected app may need restart.",
    )


def _raw_lookup(raw_data: Dict[str, str], candidates: List[str]) -> str:
    """Case-insensitive lookup across original raw_data columns."""
    if not raw_data:
        return ""
    lowered = {k.strip().lower(): v for k, v in raw_data.items() if k}
    for cand in candidates:
        val = lowered.get(cand.lower(), "")
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return ""


def _extract_plugin_id(res: RemediationResult) -> Tuple[Any, str]:
    """Return (excel_value, string_key) for Plugin ID."""
    raw_pid = _raw_lookup(
        res.raw_data,
        ["plugin id", "plugin_id", "pluginid", "qid", "id", "vuln id"],
    )
    if raw_pid:
        cleaned = raw_pid.strip()
        if cleaned.isdigit():
            return int(cleaned), cleaned
        return cleaned, cleaned
    return "", ""


def _extract_installer_link(res: RemediationResult) -> Optional[str]:
    """Pick the best vendor installer / download URL from references."""
    if not res.references:
        return None
    for ref in res.references:
        url = (ref.get("url") or "").strip()
        if not url:
            continue
        if "nvd.nist.gov" not in url and "cve.org" not in url:
            return url
    return (res.references[0].get("url") or "").strip() or None


def _extract_all_cves(res: RemediationResult) -> List[str]:
    """Collect CVEs from detected_cves plus Description / Solution / Plugin Output."""
    found: Set[str] = set(c.upper() for c in res.detected_cves)
    for col in ("Description", "Solution", "CVE", "CVE IDs"):
        val = _raw_lookup(res.raw_data, [col])
        if val:
            for m in CVE_RE.findall(val):
                found.add(m.upper())
    return sorted(found)


def _extract_windows_paths(text: str) -> List[str]:
    """Extract all Windows filesystem paths from Plugin Output or file_path."""
    if not text:
        return []
    paths: List[str] = []
    seen: Set[str] = set()
    for match in WIN_PATH_RE.findall(text):
        cleaned = match.strip().rstrip(".,;:")
        # Stop before inline Nessus labels like "  Installed version :"
        cleaned = re.split(r"\s{2,}(?:Installed|Fixed|Version|Path)\b", cleaned, maxsplit=1)[0].strip()
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            paths.append(cleaned)
    return paths


def _infer_product_from_path(path: str) -> Tuple[str, str]:
    """Infer (Detected Product / Owner, Detection Basis) from a Windows path."""
    norm = path.replace("/", "\\").strip()
    parts = [p for p in norm.split("\\") if p]
    if len(parts) < 2:
        return "Other / unresolved", "Unresolved path evidence"

    # parts[0] is drive like "C:"
    p1 = parts[1].lower()

    # C:\Program Files\<Prod>\... or C:\Program Files (x86)\<Prod>\... or C:\ProgramData\<Prod>\...
    if p1 in ("program files", "program files (x86)", "programdata"):
        if len(parts) >= 3:
            return parts[2], "Generic Program Files/ProgramData inference"
        return parts[1], "Generic Program Files/ProgramData inference"

    # C:\Users\<user>\...
    if p1 == "users":
        lower_parts = [p.lower() for p in parts]
        if "programs" in lower_parts:
            idx = lower_parts.index("programs")
            if idx + 1 < len(parts):
                return parts[idx + 1], "Generic user-profile program inference"
        return "Other / unresolved", "Unresolved user-profile path evidence"

    # C:\Windows\System32\... or C:\Windows\SysWOW64\...
    if p1 == "windows":
        if len(parts) >= 3:
            return parts[2], "Generic custom-root inference"
        return "Windows", "Generic custom-root inference"

    # C:\Temp\<subroot>\...
    if p1 in ("temp", "tmp") and len(parts) >= 3:
        return parts[2], "Generic custom-root inference"

    # Custom root e.g. C:\oracle\..., C:\app\...
    return parts[1], "Generic custom-root inference"


def _severity_sort_key(sev: str) -> int:
    return SEVERITY_RANK.get((sev or "").strip().lower(), 5)


def _normalize_severity_display(sev: str) -> str:
    s = (sev or "").strip()
    if not s:
        return ""
    mapping = {
        "critical": "Critical",
        "kritická": "Critical",
        "high": "High",
        "vysoká": "High",
        "medium": "Medium",
        "střední": "Medium",
        "low": "Low",
        "nízká": "Low",
        "info": "Info",
        "informational": "Info",
    }
    return mapping.get(s.lower(), s)


def _style_header_row(
    ws: Any,
    row_idx: int,
    col_count: int,
    *,
    horizontal: Optional[str] = "center",
    wrap_text: bool = False,
    height: Optional[float] = None,
) -> None:
    if height is not None:
        ws.row_dimensions[row_idx].height = height
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row_idx, column=col)
        cell.font = FONT_HEADER
        cell.fill = HEADER_GREEN_FILL
        cell.alignment = Alignment(horizontal=horizontal, vertical="center", wrap_text=wrap_text)
        cell.border = THIN_BORDER


def _add_excel_table(
    ws: Any,
    name: str,
    start_row: int,
    end_row: int,
    col_count: int,
) -> None:
    """Attach a native Excel Table with auto-filter dropdowns and alternating row stripes."""
    if end_row <= start_row:
        return
    ref = f"A{start_row}:{get_column_letter(col_count)}{end_row}"
    tbl = Table(displayName=name, ref=ref)
    tbl.tableStyleInfo = TableStyleInfo(
        name="TableStyleMedium2",
        showFirstColumn=False,
        showLastColumn=False,
        showRowStripes=True,
        showColumnStripes=False,
    )
    ws.add_table(tbl)


def export_customer_excel(
    results: List[RemediationResult],
    summaries: List[ServerSummary],
    progress: Optional[Dict[str, Dict[str, Any]]] = None,
) -> bytes:
    """Generate the exact 3-sheet Customer Excel report:
    1. Report
    2. Remediation Summary
    3. Product Breakdown
    """
    progress = progress or {}
    wb = openpyxl.Workbook()

    # Pre-classify every result once
    classified: List[Tuple[RemediationResult, CustomerRuleMeta]] = [
        (r, _classify_result(r)) for r in results
    ]

    # ------------------------------------------------------------------
    # Sheet 1: Report
    # ------------------------------------------------------------------
    ws_rep = wb.active
    ws_rep.title = "Report"
    ws_rep.append(REPORT_HEADERS)
    _style_header_row(ws_rep, 1, len(REPORT_HEADERS))

    # Sort Report rows cleanly by Severity then Plugin name then Hostname
    sorted_for_report = sorted(
        classified,
        key=lambda item: (
            _severity_sort_key(item[0].severity),
            BUCKET_RANK.get(item[1].bucket, 99),
            item[0].problem.lower(),
            item[0].hostname.lower(),
        ),
    )

    for idx, (res, meta) in enumerate(sorted_for_report, start=2):
        pid_excel, _ = _extract_plugin_id(res)
        orig_host = _raw_lookup(
            res.raw_data, ["hostname", "host", "server", "asset", "dns name", "fqdn"]
        ) or res.hostname
        status_val = _raw_lookup(res.raw_data, ["status", "finding status", "state"]) or "NEW"
        desc_val = _raw_lookup(res.raw_data, ["description", "popis"]) or res.description
        sol_val = _raw_lookup(res.raw_data, ["solution", "remediation", "řešení"]) or "\n".join(res.steps)
        plugin_out = _raw_lookup(
            res.raw_data, ["plugin output", "output", "umístění souboru", "file path", "path"]
        ) or res.file_path
        os_val = _raw_lookup(
            res.raw_data, ["operating system", "os", "platform"]
        )
        company_val = _raw_lookup(
            res.raw_data, ["company", "customer", "zákazník", "organization"]
        )
        installer_link = _extract_installer_link(res) if meta.bucket != "Manual review" else None

        # Map interactive progress from UI checklist if user updated it (always English)
        srv_prog = progress.get(res.hostname, {})
        ui_status = (srv_prog.get("status") or "").strip()
        status_en_map = {
            "": None,
            "Čeká": None,
            "Pending": None,
            "Rozpracováno": "In Progress",
            "In Progress": "In Progress",
            "Hotovo": "Completed",
            "Completed": "Completed",
            "Čeká na servisní okno": "Waiting for Maintenance Window",
            "Waiting for Maintenance Window": "Waiting for Maintenance Window",
            "False Positive / Výjimka": "False Positive / Exception",
            "False Positive / Exception": "False Positive / Exception",
        }
        mit_status = status_en_map.get(ui_status, ui_status or None)
        mit_notes = (srv_prog.get("note") or "").strip() or None

        # Ensure English-only fallback when raw Description/Solution columns are absent
        if not _raw_lookup(res.raw_data, ["description", "popis"]):
            desc_val = f"Detected finding: {res.problem}."
        if not _raw_lookup(res.raw_data, ["solution", "remediation", "řešení"]):
            sol_val = meta.reason

        row_values = [
            meta.bucket,
            pid_excel if pid_excel != "" else None,
            _normalize_severity_display(res.severity),
            status_val,
            orig_host,
            res.problem,
            meta.mitigation_action,
            mit_status,
            mit_notes,
            meta.os_reboot,
            meta.app_restart,
            desc_val,
            sol_val,
            plugin_out,
            os_val or None,
            company_val or None,
            installer_link,
        ]
        ws_rep.append(row_values)

        for col in range(1, len(REPORT_HEADERS) + 1):
            c = ws_rep.cell(row=idx, column=col)
            c.font = FONT_BODY

    _add_excel_table(ws_rep, "VulnerabilityReport", 1, ws_rep.max_row, len(REPORT_HEADERS))
    ws_rep.freeze_panes = "A2"
    report_widths = {
        1: 42.7,
        2: 11.7,
        3: 10.7,
        4: 8.7,
        5: 15.0,
        6: 50.7,
        7: 31.7,
        8: 26.7,
        9: 50.7,
        10: 11.7,
        11: 29.7,
        12: 50.7,
        13: 45.0,
        14: 50.0,
        15: 36.0,
        16: 18.0,
        17: 42.0,
    }
    for col_idx, width in report_widths.items():
        ws_rep.column_dimensions[get_column_letter(col_idx)].width = width

    # ------------------------------------------------------------------
    # Sheet 2: Remediation Summary
    # ------------------------------------------------------------------
    ws_sum = wb.create_sheet(title="Remediation Summary")

    # Section 1 title (Row 1)
    ws_sum.cell(row=1, column=1, value="Remediation bucket overview").font = FONT_SECTION
    ws_sum.row_dimensions[1].height = 22

    # Section 1 headers (Row 2)
    for col_idx, h in enumerate(OVERVIEW_HEADERS, start=1):
        ws_sum.cell(row=2, column=col_idx, value=h)
    _style_header_row(ws_sum, 2, len(OVERVIEW_HEADERS))

    # Compute bucket overview aggregates
    bucket_findings: Dict[str, int] = defaultdict(int)
    bucket_plugins: Dict[str, Set[str]] = defaultdict(set)
    bucket_hosts: Dict[str, Set[str]] = defaultdict(set)

    # Group plugins for Section 2: key = (bucket, plugin_key)
    plugin_groups: Dict[Tuple[str, str], List[Tuple[RemediationResult, CustomerRuleMeta]]] = defaultdict(list)

    for res, meta in classified:
        _, pid_str = _extract_plugin_id(res)
        plugin_key = pid_str if pid_str else res.problem.strip().lower()
        orig_host = _raw_lookup(
            res.raw_data, ["hostname", "host", "server", "asset", "dns name", "fqdn"]
        ) or res.hostname

        bucket_findings[meta.bucket] += 1
        bucket_plugins[meta.bucket].add(plugin_key)
        if orig_host:
            bucket_hosts[meta.bucket].add(orig_host.lower())

        plugin_groups[(meta.bucket, plugin_key)].append((res, meta))

    # Populate Rows 3-9 (all 7 fixed buckets in exact order)
    for offset, (bucket_name, wave_name) in enumerate(BUCKET_ORDER):
        r_idx = 3 + offset
        row_vals = [
            bucket_name,
            wave_name,
            bucket_findings.get(bucket_name, 0),
            len(bucket_plugins.get(bucket_name, set())),
            len(bucket_hosts.get(bucket_name, set())),
        ]
        for col_idx, val in enumerate(row_vals, start=1):
            c = ws_sum.cell(row=r_idx, column=col_idx, value=val)
            c.font = FONT_BODY

    _add_excel_table(ws_sum, "RemediationBucketSummary", 2, 9, len(OVERVIEW_HEADERS))

    # Rows 10-11 empty
    # Section 2 title (Row 12)
    ws_sum.cell(row=12, column=1, value="Plugin remediation detail").font = FONT_SECTION

    # Section 2 headers (Row 13)
    for col_idx, h in enumerate(DETAIL_HEADERS, start=1):
        ws_sum.cell(row=13, column=col_idx, value=h)
    _style_header_row(ws_sum, 13, len(DETAIL_HEADERS))

    # Build detail rows
    detail_entries: List[Tuple[Tuple[int, int, int, str], List[Any]]] = []
    for (bucket_name, _plugin_key), items in plugin_groups.items():
        first_res, first_meta = items[0]
        _, pid_str = _extract_plugin_id(first_res)

        all_cves: Set[str] = set()
        hosts_ordered: List[str] = []
        hosts_seen: Set[str] = set()
        best_sev_rank = 99
        best_sev_label = ""

        for r, _m in items:
            for cve in _extract_all_cves(r):
                all_cves.add(cve)
            h_disp = _raw_lookup(
                r.raw_data, ["hostname", "host", "server", "asset", "dns name", "fqdn"]
            ) or r.hostname
            if h_disp and h_disp.lower() not in hosts_seen:
                hosts_seen.add(h_disp.lower())
                hosts_ordered.append(h_disp)
            s_rank = _severity_sort_key(r.severity)
            if s_rank < best_sev_rank:
                best_sev_rank = s_rank
                best_sev_label = _normalize_severity_display(r.severity)

        sample_hosts = ", ".join(hosts_ordered[:5])
        if len(hosts_ordered) > 5:
            sample_hosts += f" (+{len(hosts_ordered) - 5} more)"

        os_reboot_summary = first_meta.os_reboot or "UNKNOWN"
        app_restart_summary = first_meta.app_restart or "UNKNOWN"
        mit_action_summary = first_meta.mitigation_action or "REVIEW_REQUIRED"

        row_data = [
            bucket_name,
            BUCKET_TO_WAVE.get(bucket_name, "Manual review"),
            pid_str or None,
            first_res.problem,
            ", ".join(sorted(all_cves)) if all_cves else None,
            best_sev_label or None,
            len(items),
            len(hosts_ordered),
            sample_hosts or None,
            os_reboot_summary,
            app_restart_summary,
            first_meta.category,
            first_meta.action_type,
            first_meta.remediation_pattern,
            first_meta.approved_script,
            first_meta.playbook,
            mit_action_summary,
            first_meta.reason,
        ]
        sort_key = (
            BUCKET_RANK.get(bucket_name, 99),
            best_sev_rank,
            -len(hosts_ordered),
            first_res.problem.lower(),
        )
        detail_entries.append((sort_key, row_data))

    detail_entries.sort(key=lambda x: x[0])

    for offset, (_, row_vals) in enumerate(detail_entries):
        r_idx = 14 + offset
        for col_idx, val in enumerate(row_vals, start=1):
            c = ws_sum.cell(row=r_idx, column=col_idx, value=val)
            c.font = FONT_BODY

    _add_excel_table(ws_sum, "RemediationPluginDetails", 13, 13 + len(detail_entries), len(DETAIL_HEADERS))
    ws_sum.freeze_panes = "A14"
    summary_widths = {
        1: 42.0,
        2: 20.0,
        3: 13.0,
        4: 48.0,
        5: 34.0,
        6: 16.0,
        7: 11.0,
        8: 15.0,
        9: 32.0,
        10: 12.0,
        11: 26.0,
        12: 16.0,
        13: 22.0,
        14: 22.0,
        15: 38.0,
        16: 30.0,
        17: 26.0,
        18: 52.0,
    }
    for col_idx, width in summary_widths.items():
        ws_sum.column_dimensions[get_column_letter(col_idx)].width = width

    # ------------------------------------------------------------------
    # Sheet 3: Product Breakdown
    # ------------------------------------------------------------------
    ws_pb = wb.create_sheet(title="Product Breakdown")

    # Row 1: Title
    ws_pb.cell(row=1, column=1, value="Product Breakdown").font = FONT_TITLE
    ws_pb.row_dimensions[1].height = 26.0

    # Row 2: Blue explanatory banner across A2:J2
    ws_pb.merge_cells("A2:J2")
    note_cell = ws_pb.cell(row=2, column=1, value=BREAKDOWN_NOTE)
    note_cell.font = FONT_NOTE
    note_cell.fill = NOTE_BLUE_FILL
    note_cell.alignment = Alignment(horizontal=None, vertical="center", wrap_text=True)
    ws_pb.row_dimensions[2].height = 42.0
    for col_idx in range(1, len(BREAKDOWN_HEADERS) + 1):
        ws_pb.cell(row=2, column=col_idx).fill = NOTE_BLUE_FILL

    # Row 3: empty
    # Row 4: Green headers
    for col_idx, h in enumerate(BREAKDOWN_HEADERS, start=1):
        ws_pb.cell(row=4, column=col_idx, value=h)
    _style_header_row(ws_pb, 4, len(BREAKDOWN_HEADERS), horizontal=None, wrap_text=True, height=34.0)

    # Group all findings by plugin (Plugin ID if present, else normalized Problem)
    by_plugin: Dict[str, List[RemediationResult]] = defaultdict(list)
    for res in results:
        _, pid_str = _extract_plugin_id(res)
        key = pid_str if pid_str else res.problem.strip().lower()
        by_plugin[key].append(res)

    # Rank plugins by: highest severity, unique affected hosts desc, total findings desc
    ranked_plugins: List[Tuple[Tuple[int, int, int, str], str, List[RemediationResult]]] = []
    for pkey, p_items in by_plugin.items():
        best_sev = min(_severity_sort_key(r.severity) for r in p_items)
        unique_hosts = {
            (_raw_lookup(r.raw_data, ["hostname", "host", "server"]) or r.hostname or f"row:{r.row_number}").lower()
            for r in p_items
        }
        ranked_plugins.append(
            ((best_sev, -len(unique_hosts), -len(p_items), p_items[0].problem.lower()), pkey, p_items)
        )
    ranked_plugins.sort(key=lambda x: x[0])

    pb_row_idx = 5
    for rank, (_, _pkey, p_items) in enumerate(ranked_plugins, start=1):
        first = p_items[0]
        _, pid_str = _extract_plugin_id(first)
        best_sev_label = _normalize_severity_display(
            min(p_items, key=lambda r: _severity_sort_key(r.severity)).severity
        )
        customers = sorted(
            {
                _raw_lookup(r.raw_data, ["company", "customer", "zákazník", "organization"])
                for r in p_items
                if _raw_lookup(r.raw_data, ["company", "customer", "zákazník", "organization"])
            }
        )
        customer_str = ", ".join(customers) if customers else None

        # Aggregate per inferred (product, basis)
        product_buckets: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for r in p_items:
            host_id = (
                _raw_lookup(r.raw_data, ["hostname", "host", "server", "asset"])
                or r.hostname
                or f"__row_{r.row_number}"
            ).lower()
            plugin_out = _raw_lookup(
                r.raw_data, ["plugin output", "output", "umístění souboru", "file path", "path"]
            )
            paths = _extract_windows_paths(f"{plugin_out}\n{r.file_path}")
            if not paths:
                key = ("Not detected from Plugin Output", "No path evidence")
                entry = product_buckets.setdefault(
                    key, {"hosts": set(), "instances": 0, "paths": [], "paths_seen": set()}
                )
                entry["hosts"].add(host_id)
                entry["instances"] += 1
            else:
                for p in paths:
                    prod, basis = _infer_product_from_path(p)
                    key = (prod, basis)
                    entry = product_buckets.setdefault(
                        key, {"hosts": set(), "instances": 0, "paths": [], "paths_seen": set()}
                    )
                    entry["hosts"].add(host_id)
                    entry["instances"] += 1
                    if p.lower() not in entry["paths_seen"]:
                        entry["paths_seen"].add(p.lower())
                        entry["paths"].append(p)

        # Sort product subtotals by unique servers desc, instances desc, name asc
        sorted_products = sorted(
            product_buckets.items(),
            key=lambda kv: (-len(kv[1]["hosts"]), -kv[1]["instances"], kv[0][0].lower()),
        )

        for (prod_name, basis), info in sorted_products:
            example_paths = info["paths"][:5]
            extra_count = len(info["paths"]) - len(example_paths)
            if example_paths:
                paths_text = "\n".join(example_paths)
                if extra_count > 0:
                    paths_text += f"\n[Additional {extra_count} path(s) available on the Report sheet.]"
            else:
                paths_text = None

            row_vals = [
                rank,
                pid_str or None,
                best_sev_label or None,
                first.problem,
                prod_name,
                len(info["hosts"]),
                info["instances"],
                paths_text,
                customer_str,
                basis,
            ]
            for col_idx, val in enumerate(row_vals, start=1):
                c = ws_pb.cell(row=pb_row_idx, column=col_idx, value=val)
                c.font = FONT_BODY
                c.alignment = Alignment(vertical="top", wrap_text=True)
            path_lines = (paths_text.count("\n") + 1) if paths_text else 1
            name_lines = max(1, (len(first.problem) // 44) + 1)
            eff_lines = max(path_lines, name_lines)
            ws_pb.row_dimensions[pb_row_idx].height = max(53.0, eff_lines * 15.0 + 23.0)
            pb_row_idx += 1

    _add_excel_table(ws_pb, "ReportProductBreakdown", 4, pb_row_idx - 1, len(BREAKDOWN_HEADERS))
    ws_pb.freeze_panes = "C5"
    pb_widths = {
        1: 12.7,
        2: 13.7,
        3: 12.7,
        4: 48.7,
        5: 30.7,
        6: 20.7,
        7: 22.7,
        8: 65.7,
        9: 26.7,
        10: 38.7,
    }
    for col_idx, width in pb_widths.items():
        ws_pb.column_dimensions[get_column_letter(col_idx)].width = width

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf.read()

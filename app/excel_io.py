"""Excel/CSV parsing, column auto-mapping, and formatted Excel/ZIP export."""
from __future__ import annotations

import csv
import io
import re
import zipfile
from typing import Dict, List, Optional, Tuple

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from app.models import (
    ColumnMapping,
    RemediationResult,
    RestartType,
    ServerSummary,
    VulnerabilityRow,
)
from app.orchestrator import build_campaign_orchestrator_script

COLUMN_SYNONYMS: Dict[str, List[str]] = {
    "hostname": [
        "hostname",
        "host name",
        "host",
        "server",
        "server name",
        "device name",
        "devicename",
        "asset",
        "asset name",
        "dns",
        "dns name",
        "fqdn",
        "computer",
        "computer name",
        "název serveru",
        "nazev serveru",
        "počítač",
        "pocitac",
        "zařízení",
        "zarizeni",
        "ip address",
        "ip",
    ],
    "problem": [
        "problem",
        "problém",
        "vulnerability",
        "zranitelnost",
        "plugin name",
        "plugin",
        "title",
        "finding",
        "issue",
        "popis",
        "popis problému",
        "description",
        "name",
        "název",
        "nazev",
        "qid title",
        "software",
        "product",
        "aplikace",
    ],
    "file_path": [
        "file path",
        "filepath",
        "path",
        "umístění souboru",
        "umisteni souboru",
        "umístění",
        "umisteni",
        "cesta",
        "cesta k souboru",
        "location",
        "file",
        "soubor",
        "install path",
        "executable",
        "plugin output",
        "evidence",
    ],
    "severity": [
        "severity",
        "závažnost",
        "zavaznost",
        "risk",
        "riziko",
        "criticality",
        "priority",
        "priorita",
        "cvss",
        "level",
    ],
    "cve": [
        "cve",
        "cve id",
        "cves",
        "cve_id",
        "kb",
        "kb article",
        "vulnerability id",
    ],
    "extra_notes": [
        "solution",
        "řešení",
        "reseni",
        "remediation",
        "poznámka",
        "poznamka",
        "notes",
        "installed version",
        "version",
        "verze",
        "synopsis",
        "output",
        "detail",
    ],
}

DNS_FALLBACK_HEADERS = (
    "dns",
    "dns name",
    "fqdn",
    "host fqdn",
    "netbios",
    "netbios name",
    "computer name",
    "device name",
    "hostname",
    "host name",
    "server name",
    "asset",
    "asset name",
)

IP_FALLBACK_HEADERS = (
    "ip",
    "ip address",
    "ipv4",
    "host ip",
    "ip adresa",
)

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
WIN_PATH_RE = re.compile(r"([A-Za-z]:\\[^\r\n\"'<>|*?\t]+)")
UNC_HOST_RE = re.compile(r"^\\\\([A-Za-z0-9_-]+)\\")


def normalize_hostname(raw: str) -> str:
    """Normalize hostname: strip FQDN domain suffix (unless IPv4) and uppercase."""
    val = (raw or "").strip()
    if not val:
        return ""
    # Strip protocol or trailing port if present (e.g. https://srv01.corp.local:443)
    val = re.sub(r"^https?://", "", val, flags=re.IGNORECASE)
    val = val.split("/")[0].split(":")[0].strip()
    if not val:
        return ""
    if IPV4_RE.match(val):
        return val
    # If FQDN (e.g. win-web-02.corp.local), keep short hostname part
    short = val.split(".")[0].strip()
    return (short or val).upper()


def _resolve_hostname_from_record(
    rec: Dict[str, str], primary_col: str, file_path: str
) -> Tuple[str, Optional[str]]:
    """Return (normalized_hostname, source_note) using primary column, then DNS/FQDN, IP, or UNC path."""
    primary_raw = (rec.get(primary_col) or "").strip()
    if primary_raw:
        norm = normalize_hostname(primary_raw)
        if norm:
            # Note if FQDN was normalized to short name
            note = "fqdn_normalized" if ("." in primary_raw and not IPV4_RE.match(primary_raw)) else None
            return norm, note

    # 1. Look for DNS / FQDN / NetBIOS columns in the row
    for col, val in rec.items():
        if col == primary_col or not val:
            continue
        col_norm = _normalize_header(col)
        if any(key in col_norm for key in DNS_FALLBACK_HEADERS):
            norm = normalize_hostname(val)
            if norm:
                return norm, "dns_fallback"

    # 2. Look for IP address columns
    for col, val in rec.items():
        if col == primary_col or not val:
            continue
        col_norm = _normalize_header(col)
        if col_norm in IP_FALLBACK_HEADERS or any(key in col_norm for key in IP_FALLBACK_HEADERS):
            norm = normalize_hostname(val)
            if norm:
                return norm, "ip_fallback"

    # 3. Try UNC path (\\SRV-01\c$\...) in file_path
    if file_path:
        unc = UNC_HOST_RE.match(file_path.strip())
        if unc:
            return unc.group(1).upper(), "unc_fallback"

    # 4. Last resort: scan any cell for an IPv4 address
    for col, val in rec.items():
        if col == primary_col or not val:
            continue
        if IPV4_RE.match(val.strip()):
            return val.strip(), "ip_fallback"

    return "NEZNÁMÝ_SERVER", "missing"


def _extract_path_fallback(rec: Dict[str, str], primary_path: str, extra: str) -> Tuple[str, bool]:
    """If file_path is empty, try extracting a Windows path (C:\\...) from extra notes or Plugin Output."""
    if primary_path:
        return primary_path, False
    for text in [extra] + list(rec.values()):
        if not text:
            continue
        match = WIN_PATH_RE.search(text)
        if match:
            return match.group(1).rstrip(".,;) "), True
    return "", False


def _normalize_header(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def suggest_column_mapping(headers: List[str]) -> Dict[str, Optional[str]]:
    """Auto-detect likely column mapping from sheet headers."""
    normalized = [(h, _normalize_header(h)) for h in headers if h]
    mapping: Dict[str, Optional[str]] = {
        "hostname": None,
        "problem": None,
        "file_path": None,
        "severity": None,
        "cve": None,
        "extra_notes": None,
    }
    used_headers = set()

    # Exact match pass first
    for field_name, synonyms in COLUMN_SYNONYMS.items():
        for orig, norm in normalized:
            if orig in used_headers:
                continue
            if norm in synonyms:
                mapping[field_name] = orig
                used_headers.add(orig)
                break

    # Substring match pass for remaining fields
    for field_name, synonyms in COLUMN_SYNONYMS.items():
        if mapping[field_name] is not None:
            continue
        for orig, norm in normalized:
            if orig in used_headers:
                continue
            if any(syn in norm for syn in synonyms if len(syn) >= 4):
                mapping[field_name] = orig
                used_headers.add(orig)
                break

    return mapping


def _read_csv_rows(content: bytes) -> Tuple[List[str], List[Dict[str, str]]]:
    text = None
    for encoding in ("utf-8-sig", "utf-8", "cp1250", "latin-1"):
        try:
            text = content.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("Nepodařilo se dekódovat CSV soubor.")

    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
        if sample.count(";") > sample.count(","):
            dialect.delimiter = ";"

    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    headers = [h.strip() for h in (reader.fieldnames or []) if h and h.strip()]
    rows: List[Dict[str, str]] = []
    for raw in reader:
        cleaned = {
            (k.strip() if k else ""): (v.strip() if isinstance(v, str) else "")
            for k, v in raw.items()
            if k and k.strip()
        }
        if any(cleaned.values()):
            rows.append(cleaned)
    return headers, rows


def inspect_spreadsheet(
    content: bytes, filename: str, sheet_name: Optional[str] = None
) -> Dict[str, object]:
    """Read headers, available sheets, suggested mapping, and preview rows."""
    lower_name = (filename or "").lower()
    if lower_name.endswith(".csv"):
        headers, rows = _read_csv_rows(content)
        return {
            "sheets": ["CSV"],
            "selected_sheet": "CSV",
            "headers": headers,
            "row_count": len(rows),
            "suggested_mapping": suggest_column_mapping(headers),
            "preview": rows[:5],
        }

    wb = openpyxl.load_workbook(io.BytesIO(content), data_only=True, read_only=True)
    try:
        sheets = list(wb.sheetnames)
        if not sheets:
            raise ValueError("Excel neobsahuje žádné listy.")
        selected = sheet_name if sheet_name in sheets else sheets[0]
        ws = wb[selected]
        headers, rows = _extract_sheet_rows(ws)
    finally:
        wb.close()

    return {
        "sheets": sheets,
        "selected_sheet": selected,
        "headers": headers,
        "row_count": len(rows),
        "suggested_mapping": suggest_column_mapping(headers),
        "preview": rows[:5],
    }


def _extract_sheet_rows(ws) -> Tuple[List[str], List[Dict[str, str]]]:
    all_rows = list(ws.iter_rows(values_only=True))
    if not all_rows:
        return [], []

    # Find first row that looks like a header (at least 2 non-empty cells)
    header_idx = 0
    for idx, row in enumerate(all_rows[:15]):
        non_empty = [c for c in row if c is not None and str(c).strip() != ""]
        if len(non_empty) >= 2:
            header_idx = idx
            break

    raw_headers = all_rows[header_idx]
    headers: List[str] = []
    seen_counts: Dict[str, int] = {}
    for col_i, cell in enumerate(raw_headers):
        name = str(cell).strip() if cell is not None and str(cell).strip() else f"Sloupec_{col_i + 1}"
        if name in seen_counts:
            seen_counts[name] += 1
            name = f"{name}_{seen_counts[name]}"
        else:
            seen_counts[name] = 1
        headers.append(name)

    parsed_rows: List[Dict[str, str]] = []
    for data_row in all_rows[header_idx + 1 :]:
        record: Dict[str, str] = {}
        has_value = False
        for idx, header in enumerate(headers):
            val = data_row[idx] if idx < len(data_row) else None
            text = str(val).strip() if val is not None else ""
            if text:
                has_value = True
            record[header] = text
        if has_value:
            parsed_rows.append(record)

    return headers, parsed_rows


OS_COL_HINTS = [
    "operating system",
    "os",
    "os name",
    "platform",
    "operační systém",
    "operacni system",
]

WIN_SERVER_RE = re.compile(
    r"windows\s*(?:nt\s*)?(?:server|2008|2012|2016|2019|2022|2025)\b",
    re.IGNORECASE,
)

NON_WINDOWS_HINT_RE = re.compile(
    r"\b(?:ubuntu|debian|red\s*hat|rhel|centos|rocky\s*linux|alma\s*linux|suse|sles|"
    r"oracle\s*linux|fedora|alpine|linux\s*kernel|vmware\s*esxi|esxi|macos|os\s*x|"
    r"solaris|aix|hp-ux|freebsd|cisco\s*ios|fortios|junos|pan-os)\b",
    re.IGNORECASE,
)


def _is_windows_server_record(rec: Dict[str, str], problem: str, file_path: str) -> bool:
    """Return True if the row belongs to a Windows Server (or has no OS info and no non-Windows hints)."""
    os_val = ""
    for k, v in rec.items():
        if not v or not str(v).strip():
            continue
        if k.strip().lower() in OS_COL_HINTS:
            os_val = str(v).strip()
            break

    if os_val:
        return bool(WIN_SERVER_RE.search(os_val))

    # No OS column/value present: keep unless it clearly looks like Linux/Unix/network OS
    combined = f"{problem} {file_path}"
    if NON_WINDOWS_HINT_RE.search(combined):
        return False
    if file_path and file_path.startswith(("/usr/", "/etc/", "/var/", "/opt/", "/bin/", "/sbin/")):
        return False
    return True


def parse_vulnerabilities(
    content: bytes,
    filename: str,
    mapping: ColumnMapping,
    sheet_name: Optional[str] = None,
    cleanup_stats: Optional[Dict[str, int]] = None,
    windows_servers_only: bool = True,
) -> List[VulnerabilityRow]:
    """Parse spreadsheet rows into VulnerabilityRow objects using ColumnMapping."""
    lower_name = (filename or "").lower()
    if lower_name.endswith(".csv"):
        _, raw_rows = _read_csv_rows(content)
    else:
        wb = openpyxl.load_workbook(io.BytesIO(content), data_only=True, read_only=True)
        try:
            selected = sheet_name if sheet_name in wb.sheetnames else wb.sheetnames[0]
            ws = wb[selected]
            _, raw_rows = _extract_sheet_rows(ws)
        finally:
            wb.close()

    stats = {
        "hostname_from_dns": 0,
        "hostname_from_ip": 0,
        "hostname_from_unc": 0,
        "fqdn_normalized": 0,
        "path_extracted": 0,
        "skipped_non_windows_server": 0,
    }

    result: List[VulnerabilityRow] = []
    for idx, rec in enumerate(raw_rows, start=2):
        problem = rec.get(mapping.problem, "").strip()
        raw_file_path = rec.get(mapping.file_path, "").strip() if mapping.file_path else ""
        severity = rec.get(mapping.severity, "").strip() if mapping.severity else ""
        cve = rec.get(mapping.cve, "").strip() if mapping.cve else ""
        extra = rec.get(mapping.extra_notes, "").strip() if mapping.extra_notes else ""

        if windows_servers_only and not _is_windows_server_record(rec, problem, raw_file_path):
            stats["skipped_non_windows_server"] += 1
            continue

        file_path, extracted_path = _extract_path_fallback(rec, raw_file_path, extra)
        if extracted_path:
            stats["path_extracted"] += 1

        hostname, host_source = _resolve_hostname_from_record(rec, mapping.hostname, file_path)
        if host_source == "dns_fallback":
            stats["hostname_from_dns"] += 1
        elif host_source == "ip_fallback":
            stats["hostname_from_ip"] += 1
        elif host_source == "unc_fallback":
            stats["hostname_from_unc"] += 1
        elif host_source == "fqdn_normalized":
            stats["fqdn_normalized"] += 1

        if hostname == "NEZNÁMÝ_SERVER" and not problem and not file_path:
            continue

        result.append(
            VulnerabilityRow(
                row_number=idx,
                hostname=hostname,
                problem=problem or "(bez popisu)",
                file_path=file_path,
                severity=severity,
                cve=cve,
                extra_notes=extra,
                raw_data=rec,
            )
        )

    if cleanup_stats is not None:
        cleanup_stats.update(stats)
    return result


# --- Styling constants for Excel export ---
HEADER_FILL = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
HEADER_FONT = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
BODY_FONT = Font(name="Calibri", size=10, color="0F172A")
CODE_FONT = Font(name="Consolas", size=9, color="0F172A")
BOLD_FONT = Font(name="Calibri", size=10, bold=True, color="0F172A")

THIN_BORDER = Border(
    left=Side(style="thin", color="CBD5E1"),
    right=Side(style="thin", color="CBD5E1"),
    top=Side(style="thin", color="CBD5E1"),
    bottom=Side(style="thin", color="CBD5E1"),
)

RESTART_STYLES = {
    RestartType.OS_REBOOT: (
        PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="991B1B"),
    ),
    RestartType.OS_REBOOT_POSSIBLE: (
        PatternFill(start_color="FFEDD5", end_color="FFEDD5", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="9A3412"),
    ),
    RestartType.APP_RESTART: (
        PatternFill(start_color="DBEAFE", end_color="DBEAFE", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="1E40AF"),
    ),
    RestartType.NONE: (
        PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="166534"),
    ),
}


def _style_header_row(ws, col_widths: List[int]) -> None:
    ws.row_dimensions[1].height = 28
    for col_idx, width in enumerate(col_widths, start=1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        cell.border = THIN_BORDER
        ws.column_dimensions[get_column_letter(col_idx)].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(col_widths))}{ws.max_row}"


STATUS_STYLES = {
    "Hotovo": (
        PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="166534"),
    ),
    "Completed": (
        PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="166534"),
    ),
    "Rozpracováno": (
        PatternFill(start_color="DBEAFE", end_color="DBEAFE", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="1E40AF"),
    ),
    "In Progress": (
        PatternFill(start_color="DBEAFE", end_color="DBEAFE", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="1E40AF"),
    ),
    "Čeká na servisní okno": (
        PatternFill(start_color="FFEDD5", end_color="FFEDD5", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="9A3412"),
    ),
    "Waiting for Maintenance Window": (
        PatternFill(start_color="FFEDD5", end_color="FFEDD5", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="9A3412"),
    ),
    "False Positive / Výjimka": (
        PatternFill(start_color="E2E8F0", end_color="E2E8F0", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="334155"),
    ),
    "False Positive / Exception": (
        PatternFill(start_color="E2E8F0", end_color="E2E8F0", fill_type="solid"),
        Font(name="Calibri", size=10, bold=True, color="334155"),
    ),
}

RESTART_LABELS_EN = {
    RestartType.OS_REBOOT: "OS Reboot Required",
    RestartType.OS_REBOOT_POSSIBLE: "Possible OS Reboot",
    RestartType.APP_RESTART: "App/Service Restart",
    RestartType.NONE: "No Restart",
}

STATUS_TO_EN = {
    "Čeká": "Pending",
    "Pending": "Pending",
    "Rozpracováno": "In Progress",
    "In Progress": "In Progress",
    "Hotovo": "Completed",
    "Completed": "Completed",
    "Čeká na servisní okno": "Waiting for Maintenance Window",
    "Waiting for Maintenance Window": "Waiting for Maintenance Window",
    "False Positive / Výjimka": "False Positive / Exception",
    "False Positive / Exception": "False Positive / Exception",
}

CONFIDENCE_TO_EN = {
    "Vysoká": "High",
    "Střední": "Medium",
    "Nízká (manuální kontrola)": "Low (Manual Review)",
}


def export_excel(
    results: List[RemediationResult],
    summaries: List[ServerSummary],
    progress: Optional[Dict[str, Dict[str, object]]] = None,
    lang: str = "cs",
) -> bytes:
    """Generate formatted multi-sheet Excel workbook with server summaries, status/notes, and detailed remediations."""
    progress = progress or {}
    is_en = (lang or "cs").lower().startswith("en")
    wb = openpyxl.Workbook()

    # Sheet 1: Přehled dle serverů / Server Overview
    ws_srv = wb.active
    ws_srv.title = "Server Overview" if is_en else "Přehled dle serverů"
    srv_headers = (
        [
            "Hostname",
            "Status",
            "Notes",
            "Total Findings",
            "Unique Actions",
            "Categories",
            "Restart Impact",
            "Restart Reasons",
            "Remediation Summary",
            "Complete PowerShell Script (.ps1)",
        ]
        if is_en
        else [
            "Hostname",
            "Stav",
            "Poznámka",
            "Nálezů celkem",
            "Unikátních akcí",
            "Kategorie",
            "Nutnost restartu",
            "Důvody restartu",
            "Slovní postup mitigace pro server",
            "Kompletní PowerShell skript (.ps1)",
        ]
    )
    ws_srv.append(srv_headers)

    for srv in summaries:
        srv_prog = progress.get(srv.hostname, {})
        raw_status = str(srv_prog.get("status") or ("Pending" if is_en else "Čeká"))
        status_val = STATUS_TO_EN.get(raw_status, raw_status) if is_en else raw_status
        note_val = str(srv_prog.get("note") or "")
        restart_lbl = RESTART_LABELS_EN[srv.restart_type] if is_en else srv.restart_label
        no_restart_txt = "No restart required" if is_en else "Bez restartu"
        ws_srv.append(
            [
                srv.hostname,
                status_val,
                note_val,
                srv.total_findings,
                srv.unique_actions_count,
                ", ".join(srv.categories),
                restart_lbl,
                "\n".join(srv.restart_reasons) if srv.restart_reasons else no_restart_txt,
                srv.action_summary,
                srv.combined_script,
            ]
        )
        row_idx = ws_srv.max_row
        for col_idx in range(1, len(srv_headers) + 1):
            cell = ws_srv.cell(row=row_idx, column=col_idx)
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if col_idx == 1:
                cell.font = BOLD_FONT
            elif col_idx == 2:
                if status_val in STATUS_STYLES:
                    fill, font = STATUS_STYLES[status_val]
                    cell.fill = fill
                    cell.font = font
                else:
                    cell.font = BODY_FONT
                cell.alignment = Alignment(horizontal="center", vertical="top", wrap_text=True)
            elif col_idx == 7:
                fill, font = RESTART_STYLES[srv.restart_type]
                cell.fill = fill
                cell.font = font
                cell.alignment = Alignment(horizontal="center", vertical="top", wrap_text=True)
            elif col_idx == 10:
                cell.font = CODE_FONT
            else:
                cell.font = BODY_FONT

        line_count = max(
            srv.action_summary.count("\n") + 1,
            min(srv.combined_script.count("\n") + 1, 25),
            3,
        )
        ws_srv.row_dimensions[row_idx].height = min(max(line_count * 14, 36), 340)

    _style_header_row(ws_srv, [22, 22, 30, 14, 15, 26, 24, 34, 58, 72])

    # Sheet 2: Detailní mitigace / Detailed Mitigations
    ws_det = wb.create_sheet(title="Detailed Mitigations" if is_en else "Detailní mitigace")
    det_headers = (
        [
            "Row",
            "Hostname",
            "Server Status",
            "Notes",
            "Finding (Input)",
            "File Path",
            "Severity",
            "CVE",
            "KB",
            "Matched Rule",
            "Category",
            "Confidence",
            "Restart Impact",
            "Restart Detail",
            "Remediation Steps",
            "One-liner (PowerShell)",
            "PowerShell Script",
            "References / Links",
        ]
        if is_en
        else [
            "Řádek",
            "Hostname",
            "Stav serveru",
            "Poznámka",
            "Problém (vstup)",
            "Umístění souboru",
            "Závažnost",
            "CVE",
            "KB",
            "Pravidlo",
            "Kategorie",
            "Spolehlivost",
            "Nutnost restartu",
            "Detail restartu",
            "Slovní popis řešení",
            "One-liner (PowerShell)",
            "PowerShell skript",
            "Reference / Odkazy",
        ]
    )
    ws_det.append(det_headers)

    for res in results:
        srv_prog = progress.get(res.hostname, {})
        raw_status = str(srv_prog.get("status") or ("Pending" if is_en else "Čeká"))
        status_val = STATUS_TO_EN.get(raw_status, raw_status) if is_en else raw_status
        note_val = str(srv_prog.get("note") or "")
        steps_text = "\n".join(f"• {s}" for s in res.steps) if res.steps else res.description
        refs_text = "\n".join(
            f"{ref['label']}: {ref['url']}" for ref in (res.references or [])
        )
        conf_val = CONFIDENCE_TO_EN.get(res.confidence, res.confidence) if is_en else res.confidence
        restart_lbl = RESTART_LABELS_EN[res.restart_type] if is_en else res.restart_label
        ws_det.append(
            [
                res.row_number,
                res.hostname,
                status_val,
                note_val,
                res.problem,
                res.file_path,
                res.severity,
                ", ".join(res.detected_cves),
                ", ".join(res.detected_kbs),
                res.rule_name,
                res.category,
                conf_val,
                restart_lbl,
                res.restart_detail,
                steps_text,
                res.oneliner,
                res.script,
                refs_text,
            ]
        )
        row_idx = ws_det.max_row
        for col_idx in range(1, len(det_headers) + 1):
            cell = ws_det.cell(row=row_idx, column=col_idx)
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if col_idx == 2:
                cell.font = BOLD_FONT
            elif col_idx == 3:
                if status_val in STATUS_STYLES:
                    fill, font = STATUS_STYLES[status_val]
                    cell.fill = fill
                    cell.font = font
                else:
                    cell.font = BODY_FONT
                cell.alignment = Alignment(horizontal="center", vertical="top", wrap_text=True)
            elif col_idx == 13:
                fill, font = RESTART_STYLES[res.restart_type]
                cell.fill = fill
                cell.font = font
                cell.alignment = Alignment(horizontal="center", vertical="top", wrap_text=True)
            elif col_idx in (16, 17):
                cell.font = CODE_FONT
            else:
                cell.font = BODY_FONT

        line_count = max(
            res.description.count("\n") + 2,
            min(res.script.count("\n") + 1, 18),
            3,
        )
        ws_det.row_dimensions[row_idx].height = min(max(line_count * 14, 34), 260)

    _style_header_row(ws_det, [8, 20, 22, 28, 36, 36, 13, 20, 14, 30, 22, 18, 24, 34, 52, 56, 68, 52])

    # Sheet 3: Statistika / Statistics
    ws_stat = wb.create_sheet(title="Statistics" if is_en else "Statistika")
    ws_stat.append(["Metric", "Value"] if is_en else ["Metrika", "Hodnota"])
    total_servers = len(summaries)
    os_reboots = sum(1 for s in summaries if s.restart_type == RestartType.OS_REBOOT)
    possible_reboots = sum(
        1 for s in summaries if s.restart_type == RestartType.OS_REBOOT_POSSIBLE
    )
    app_restarts = sum(1 for s in summaries if s.restart_type == RestartType.APP_RESTART)
    no_restarts = sum(1 for s in summaries if s.restart_type == RestartType.NONE)
    matched_rows = sum(1 for r in results if r.matched)
    unmatched_rows = len(results) - matched_rows

    stats_rows = (
        [
            ("Total Servers", total_servers),
            ("Total Findings (Rows)", len(results)),
            ("Automatically Matched", matched_rows),
            ("Manual Review Required", unmatched_rows),
            ("Servers Requiring OS Reboot", os_reboots),
            ("Servers with Possible OS Reboot", possible_reboots),
            ("Servers with App/Service Restart Only", app_restarts),
            ("Servers Requiring No Restart", no_restarts),
        ]
        if is_en
        else [
            ("Celkem serverů", total_servers),
            ("Celkem nálezů (řádků)", len(results)),
            ("Automaticky rozpoznáno", matched_rows),
            ("K manuální kontrole", unmatched_rows),
            ("Servery vyžadující RESTART OS", os_reboots),
            ("Servery s MOŽNÝM restartem OS", possible_reboots),
            ("Servery pouze s restartem aplikace/služby", app_restarts),
            ("Servery bez nutnosti restartu", no_restarts),
        ]
    )
    for label, val in stats_rows:
        ws_stat.append([label, val])
        r = ws_stat.max_row
        ws_stat.cell(row=r, column=1).font = BOLD_FONT
        ws_stat.cell(row=r, column=2).font = BODY_FONT
        ws_stat.cell(row=r, column=1).border = THIN_BORDER
        ws_stat.cell(row=r, column=2).border = THIN_BORDER

    _style_header_row(ws_stat, [42, 18])

    output = io.BytesIO()
    wb.save(output)
    return output.getvalue()


def export_scripts_zip(
    summaries: List[ServerSummary], downloader_script: Optional[str] = None
) -> bytes:
    """Bundle per-server PowerShell (.ps1) scripts (and optional offline downloader) into a ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        readme_lines = [
            "MITIGACE VULNERABILIT v3.0 – PŘEHLED SERVEROVÝCH SKRIPTŮ & ORCHESTRÁTORU",
            "=========================================================================",
            "",
            "MOŽNOST A — Hromadné spuštění z Jump-Hostu přes WinRM:",
            "  1. Dry-run nanečisto:  .\\Invoke-Campaign.ps1 -Wave Wave1_NoReboot -WhatIf",
            "  2. Ostré spuštění:     .\\Invoke-Campaign.ps1 -Wave Wave1_NoReboot -ThrottleLimit 4",
            "  3. Výsledný soubor campaign_verify_results.json nahraj zpět do aplikace Mitigace.",
            "",
            "MOŽNOST B — Lokální spuštění přímo na cílovém serveru (bez WinRM):",
            "  Každý <HOST>_mitigace.ps1 spusť jako Administrátor (podporuje -WhatIf a -VerifyOnly).",
            "  Logy: C:\\Temp\\Mitigace\\Logs\\ | Rollback: C:\\Temp\\Mitigace\\Rollback\\ | Verify JSON: C:\\Temp\\Mitigace\\Verify\\",
            "",
        ]
        orchestrator_ps1 = build_campaign_orchestrator_script(summaries)
        zf.writestr("Invoke-Campaign.ps1", orchestrator_ps1.encode("utf-8-sig"))
        if downloader_script:
            zf.writestr("00_download_packages.ps1", downloader_script.encode("utf-8-sig"))
            readme_lines.extend(
                [
                    "OFFLINE / DMZ REŽIM:",
                    "1. Nejprve spusť 00_download_packages.ps1 na počítači s internetem.",
                    "2. Stažené instalační balíčky zkopíruj na cílový interní share / složku.",
                    "3. Poté spusť jednotlivé <hostname>_mitigace.ps1 na Windows serverech (bez internetu).",
                    "",
                ]
            )
        readme_lines.append("Přehled serverů:")
        for srv in summaries:
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", srv.hostname).strip("_") or "server"
            script_filename = f"{safe_name}_mitigace.ps1"
            zf.writestr(script_filename, srv.combined_script.encode("utf-8-sig"))
            readme_lines.append(
                f"- {srv.hostname} -> {script_filename} | Akcí: {srv.unique_actions_count} | {srv.restart_label}"
            )
        zf.writestr("README_postup.txt", "\n".join(readme_lines).encode("utf-8-sig"))
    return buf.getvalue()

"""FastAPI backend for Mitigace v3.0 — Windows Server Vulnerability Remediation Campaign Platform."""
from __future__ import annotations

import asyncio
import io
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import openpyxl
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.customer_export import export_customer_excel
from app.engine import RemediationEngine
from app.excel_io import (
    export_excel,
    export_scripts_zip,
    inspect_spreadsheet,
    parse_vulnerabilities,
)
from app.models import ColumnMapping, RestartType
from app.offline_mode import build_downloader_script
from app.ollama_ai import (
    build_report_context_for_agent,
    chat_with_ollama_agent,
    check_ollama_status,
    generate_remediation_with_ollama,
)
from app.orchestrator import (
    build_campaign_orchestrator_script,
    parse_verification_payload,
)
from app.reporting import (
    build_cab_rfc_html,
    build_executive_report_html,
    build_window_ics,
)
from app.risk_engine import ThreatIntelEngine
from app.security import audit_powershell_script
from app.storage import CampaignStore

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Mitigace Vulnerabilit v3.0 – Windows Server", version="3.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

engine = RemediationEngine()
store = CampaignStore()
intel = ThreatIntelEngine()

# Hot in-memory session cache backed by persistent SQLite CampaignStore
JOBS: Dict[str, Dict[str, Any]] = {}


class SheetInspectRequest(BaseModel):
    sheet_name: str


class AnalyzeRequest(BaseModel):
    job_id: str
    sheet_name: Optional[str] = None
    hostname: str
    problem: str
    file_path: Optional[str] = None
    severity: Optional[str] = None
    cve: Optional[str] = None
    extra_notes: Optional[str] = None
    offline_mode: bool = False
    offline_share: Optional[str] = None
    auto_learn: bool = True
    windows_servers_only: bool = True
    customer: Optional[str] = None
    campaign_name: Optional[str] = None
    campaign_id: Optional[str] = None
    scanned_at: Optional[str] = None


class ProgressUpdateRequest(BaseModel):
    progress: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    excluded_rules: Optional[List[str]] = None


class CustomRuleRequest(BaseModel):
    id: str = Field(..., min_length=2, max_length=60)
    name: str = Field(..., min_length=2, max_length=160)
    category: str = "Aplikace"
    priority: int = 85
    match_keywords: List[str] = Field(default_factory=list)
    path_keywords: List[str] = Field(default_factory=list)
    restart_type: str = "APP_RESTART"
    restart_detail: str = ""
    description: str = ""
    steps: List[str] = Field(default_factory=list)
    script_template: str = ""
    oneliner: str = ""


class ScriptAuditRequest(BaseModel):
    script: str = ""


class AiGenerateRequest(BaseModel):
    problem: str = Field(..., min_length=2)
    file_path: str = ""
    cves: List[str] = Field(default_factory=list)
    solution: str = ""
    model: str = Field(..., min_length=1)
    ollama_url: Optional[str] = None
    lang: str = "cs"
    persona: Optional[str] = None


class AiChatRequest(BaseModel):
    job_id: Optional[str] = None
    exclude: Optional[str] = None
    messages: List[Dict[str, str]] = Field(default_factory=list)
    model: str = Field(..., min_length=1)
    ollama_url: Optional[str] = None
    lang: str = "cs"
    persona: Optional[str] = None


class CampaignCreateRequest(BaseModel):
    customer: str = Field(..., min_length=1)
    name: str = "Hlavní kampaň"
    sla_critical_days: int = 15
    sla_high_days: int = 30
    sla_medium_days: int = 60
    sla_low_days: int = 90


class ServerGroupRequest(BaseModel):
    campaign_id: str
    hostname: str
    cluster_group: str = ""
    environment: str = "PROD"
    owner: str = ""


class MaintenanceWindowRequest(BaseModel):
    id: Optional[str] = None
    campaign_id: str
    title: str = Field(..., min_length=2)
    environment: str = "PROD"
    start_at: str
    end_at: str
    wave: str = "OS_REBOOT_WAVE"
    servers: List[str] = Field(default_factory=list)
    owner: str = ""
    approver: str = ""
    notes: str = ""


def _safe_filename_stem(filename: str) -> str:
    stem = Path(filename or "vystup").stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("_")
    return cleaned or "vystup"


def _build_ai_grounded_intel(risk_data: Dict[str, Any], diff_data: Dict[str, Any]) -> str:
    """Format Pareto risk rankings, CISA KEV hits, scan diff, and SLA breaches for the local AI Agent."""
    parts: List[str] = []
    parts.append(
        f"RISK ENGINE & PARETO TOP FIXES (Total Risk Score: {risk_data.get('total_risk_score', 0)}, "
        f"CISA KEV hits: {risk_data.get('kev_findings_count', 0)}):"
    )
    parts.append(f"- Headline: {risk_data.get('headline_en', '')}")
    for a in (risk_data.get("pareto_top_fixes") or [])[:6]:
        kev_note = f" [KEV: {','.join(a['kev_cves'])}]" if a.get("is_kev") else ""
        parts.append(
            f"  #{a['rank']} {a['title']}{kev_note}: removes {a['risk_share_pct']}% risk "
            f"(cum. {a['cumulative_pct']}%) across {a['servers_count']} servers [{a['restart_type']}, max EPSS {round(a['max_epss']*100,1)}%]"
        )

    if diff_data.get("has_baseline"):
        c = diff_data["counts"]
        parts.append(
            f"\nSCAN DIFF vs PREVIOUS SCAN ({diff_data.get('baseline_filename')}): "
            f"Fixed={c['fixed']}, New={c['new']}, Persisting={c['persisting']}, Reopened={c['reopened']} (Net={c['net_change']})."
        )
    sla = diff_data.get("sla") or {}
    if sla:
        parts.append(
            f"SLA STATUS: Compliance={sla.get('compliance_pct', 100)}%, "
            f"Breached={sla.get('breached_count', 0)}, At-Risk={sla.get('at_risk_count', 0)}."
        )
    return "\n".join(parts)


def _ensure_job_loaded(job_id: str) -> Optional[Dict[str, Any]]:
    """Return hot job from RAM or transparently rehydrate it from SQLite after a server restart."""
    job = JOBS.get(job_id)
    if job and job.get("results") is not None:
        return job

    restored = store.get_scan_blob(job_id)
    if not restored:
        return job
    meta, raw_bytes = restored
    m = meta.get("mapping") or {}
    if not m.get("hostname") or not m.get("problem"):
        return job

    mapping = ColumnMapping(
        hostname=m["hostname"],
        problem=m["problem"],
        file_path=m.get("file_path") or None,
        severity=m.get("severity") or None,
        cve=m.get("cve") or None,
        extra_notes=m.get("extra_notes") or None,
    )
    cleanup_stats: Dict[str, int] = {}
    rows = parse_vulnerabilities(
        raw_bytes,
        meta["filename"],
        mapping,
        m.get("sheet_name"),
        cleanup_stats=cleanup_stats,
        windows_servers_only=bool(m.get("windows_servers_only", True)),
    )
    offline_share = m.get("offline_share") or None
    results, summaries = engine.analyze_all(rows, offline_share=offline_share)
    downloader_script = None
    offline_packages: List[Dict[str, str]] = []
    if offline_share:
        downloader_script, offline_packages = build_downloader_script(
            [r.rule_id for r in results], offline_share
        )
    risk_data = intel.evaluate_fleet(results, summaries)
    diff_data = store.compute_scan_diff_and_sla(job_id)
    JOBS[job_id] = {
        "filename": meta["filename"],
        "content": raw_bytes,
        "results": results,
        "summaries": summaries,
        "campaign_id": meta["campaign_id"],
        "offline_share": offline_share,
        "downloader_script": downloader_script,
        "offline_packages": offline_packages,
        "cleanup_stats": cleanup_stats,
        "progress": meta.get("progress") or {},
        "excluded_rules": meta.get("excluded_rules_list") or [],
        "risk_data": risk_data,
        "diff_data": diff_data,
        "ai_extra_intel": _build_ai_grounded_intel(risk_data, diff_data),
    }
    return JOBS[job_id]


def _serialize_analysis_response(
    job_id: str,
    job: Dict[str, Any],
    learned_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    results = job["results"]
    summaries = job["summaries"]
    risk_data = job.get("risk_data") or intel.evaluate_fleet(results, summaries)
    diff_data = job.get("diff_data") or store.compute_scan_diff_and_sla(job_id)
    campaign_id = job.get("campaign_id")
    campaign = store.get_campaign(campaign_id) if campaign_id else None
    trend_data = store.get_campaign_trend(campaign_id) if campaign_id else []
    server_groups = store.get_server_groups(campaign_id) if campaign_id else {}
    windows = store.list_maintenance_windows(campaign_id) if campaign_id else []

    stats = {
        "total_servers": len(summaries),
        "total_findings": len(results),
        "matched_findings": sum(1 for r in results if r.matched),
        "unmatched_findings": sum(1 for r in results if not r.matched),
        "os_reboot_servers": sum(
            1 for s in summaries if s.restart_type == RestartType.OS_REBOOT
        ),
        "os_reboot_possible_servers": sum(
            1 for s in summaries if s.restart_type == RestartType.OS_REBOOT_POSSIBLE
        ),
        "app_restart_servers": sum(
            1 for s in summaries if s.restart_type == RestartType.APP_RESTART
        ),
        "no_restart_servers": sum(
            1 for s in summaries if s.restart_type == RestartType.NONE
        ),
    }

    srv_risk_map = risk_data.get("server_risk") or {}
    finding_intel_map = risk_data.get("finding_intel") or {}
    finding_states_map = diff_data.get("finding_states") or {}

    servers_json = []
    for s in summaries:
        sr = srv_risk_map.get(s.hostname) or {}
        sg = server_groups.get(s.hostname.upper()) or {}
        servers_json.append(
            {
                "hostname": s.hostname,
                "total_findings": s.total_findings,
                "matched_findings": s.matched_findings,
                "unmatched_findings": s.unmatched_findings,
                "unique_actions_count": s.unique_actions_count,
                "restart_type": s.restart_type.value,
                "restart_label": s.restart_label,
                "restart_reasons": s.restart_reasons,
                "categories": s.categories,
                "action_summary": s.action_summary,
                "combined_script": s.combined_script,
                "risk_score": sr.get("risk_score", 0.0),
                "kev_count": sr.get("kev_count", 0),
                "max_epss": sr.get("max_epss", 0.0),
                "cluster_group": sg.get("cluster_group", ""),
                "environment": sg.get("environment", "PROD"),
                "owner": sg.get("owner", ""),
                "actions": [
                    {
                        "rule_id": a.rule_id,
                        "title": a.title,
                        "category": a.category,
                        "matched": a.matched,
                        "restart_type": a.restart_type.value,
                        "restart_label": a.restart_label,
                        "restart_detail": a.restart_detail,
                        "steps": a.steps,
                        "description": a.description,
                        "script": a.script,
                        "oneliner": a.oneliner,
                        "references": a.references,
                        "affected_count": a.affected_count,
                        "cves": a.cves,
                        "file_paths": a.file_paths,
                    }
                    for a in s.actions
                ],
                "findings": [
                    {
                        "row_number": f.row_number,
                        "problem": f.problem,
                        "file_path": f.file_path,
                        "severity": f.severity,
                        "detected_cves": f.detected_cves,
                        "detected_kbs": f.detected_kbs,
                        "rule_id": f.rule_id,
                        "rule_name": f.rule_name,
                        "category": f.category,
                        "matched": f.matched,
                        "confidence": f.confidence,
                        "restart_type": f.restart_type.value,
                        "restart_label": f.restart_label,
                        "restart_detail": f.restart_detail,
                        "description": f.description,
                        "script": f.script,
                        "diff_state": (finding_states_map.get(f"{f.hostname}::{f.row_number}") or {}).get("diff_state", "baseline"),
                        "age_days": (finding_states_map.get(f"{f.hostname}::{f.row_number}") or {}).get("age_days", 0),
                        "sla_breached": (finding_states_map.get(f"{f.hostname}::{f.row_number}") or {}).get("sla_breached", False),
                        "is_kev": (finding_intel_map.get(f.row_number) or {}).get("is_kev", False),
                        "max_epss": (finding_intel_map.get(f.row_number) or {}).get("max_epss", 0.0),
                    }
                    for f in s.findings
                ],
            }
        )

    findings_json = [
        {
            "row_number": r.row_number,
            "hostname": r.hostname,
            "problem": r.problem,
            "file_path": r.file_path,
            "severity": r.severity,
            "detected_cves": r.detected_cves,
            "detected_kbs": r.detected_kbs,
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "category": r.category,
            "matched": r.matched,
            "confidence": r.confidence,
            "restart_type": r.restart_type.value,
            "restart_label": r.restart_label,
            "restart_detail": r.restart_detail,
            "description": r.description,
            "steps": r.steps,
            "script": r.script,
            "oneliner": r.oneliner,
            "references": r.references,
            "diff_state": (finding_states_map.get(f"{r.hostname}::{r.row_number}") or {}).get("diff_state", "baseline"),
            "age_days": (finding_states_map.get(f"{r.hostname}::{r.row_number}") or {}).get("age_days", 0),
            "sla_breached": (finding_states_map.get(f"{r.hostname}::{r.row_number}") or {}).get("sla_breached", False),
            "is_kev": (finding_intel_map.get(r.row_number) or {}).get("is_kev", False),
            "max_epss": (finding_intel_map.get(r.row_number) or {}).get("max_epss", 0.0),
            "risk_points": (finding_intel_map.get(r.row_number) or {}).get("risk_points", 0.0),
        }
        for r in results
    ]

    # Omit bulky per-row finding_intel / finding_states maps from top-level payload since already embedded
    clean_risk = {k: v for k, v in risk_data.items() if k != "finding_intel"}
    clean_diff = {k: v for k, v in diff_data.items() if k != "finding_states"}

    return {
        "job_id": job_id,
        "filename": job["filename"],
        "campaign": campaign,
        "stats": stats,
        "risk": clean_risk,
        "diff": clean_diff,
        "trend": trend_data,
        "maintenance_windows": windows,
        "saved_progress": job.get("progress") or {},
        "saved_excluded_rules": job.get("excluded_rules") or [],
        "cleanup_stats": job.get("cleanup_stats") or {},
        "learned_rules": learned_rules or [],
        "offline_mode": bool(job.get("offline_share")),
        "offline_share": job.get("offline_share") or "",
        "offline_packages": job.get("offline_packages") or [],
        "downloader_script": job.get("downloader_script") or "",
        "servers": servers_json,
        "findings": findings_json,
    }


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.post("/api/inspect")
async def api_inspect(file: UploadFile = File(...)) -> Dict[str, Any]:
    filename = file.filename or "upload.xlsx"
    lower = filename.lower()
    if not (lower.endswith(".xlsx") or lower.endswith(".xlsm") or lower.endswith(".csv")):
        raise HTTPException(
            status_code=400,
            detail="Podporované formáty jsou .xlsx, .xlsm a .csv.",
        )

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Nahraný soubor je prázdný.")

    try:
        info = inspect_spreadsheet(content, filename)
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail=f"Chyba při čtení souboru: {exc}"
        ) from exc

    job_id = str(uuid.uuid4())
    JOBS[job_id] = {
        "filename": filename,
        "content": content,
        "results": None,
        "summaries": None,
    }
    if len(JOBS) > 25:
        oldest_key = next(iter(JOBS))
        JOBS.pop(oldest_key, None)

    return {"job_id": job_id, "filename": filename, **info}


@app.post("/api/inspect/{job_id}/sheet")
async def api_inspect_sheet(job_id: str, payload: SheetInspectRequest) -> Dict[str, Any]:
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Relace nenalezena. Nahraj soubor znovu.")
    try:
        info = inspect_spreadsheet(job["content"], job["filename"], payload.sheet_name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"job_id": job_id, "filename": job["filename"], **info}


@app.post("/api/analyze")
async def api_analyze(payload: AnalyzeRequest) -> Dict[str, Any]:
    job = JOBS.get(payload.job_id) or _ensure_job_loaded(payload.job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Relace nenalezena. Nahraj soubor znovu.")

    mapping = ColumnMapping(
        hostname=payload.hostname,
        problem=payload.problem,
        file_path=payload.file_path or None,
        severity=payload.severity or None,
        cve=payload.cve or None,
        extra_notes=payload.extra_notes or None,
    )
    cleanup_stats: Dict[str, int] = {}
    try:
        rows = parse_vulnerabilities(
            job["content"],
            job["filename"],
            mapping,
            payload.sheet_name,
            cleanup_stats=cleanup_stats,
            windows_servers_only=payload.windows_servers_only,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Chyba parsování: {exc}") from exc

    if not rows:
        if payload.windows_servers_only and cleanup_stats.get("skipped_non_windows_server", 0) > 0:
            raise HTTPException(
                status_code=400,
                detail=f"V souboru nebyly nalezeny žádné Windows Servery (přeskočeno {cleanup_stats['skipped_non_windows_server']} řádků s jiným OS).",
            )
        raise HTTPException(
            status_code=400, detail="V souboru nebyly nalezeny žádné datové řádky."
        )

    offline_share = (
        (payload.offline_share or r"\\fileserver\mitigace").strip()
        if payload.offline_mode
        else None
    )
    results, summaries = engine.analyze_all(rows, offline_share=offline_share)
    learned_rules: List[Dict[str, Any]] = []
    if payload.auto_learn:
        learned_rules = engine.learn_from_results(results)

    downloader_script = None
    offline_packages: List[Dict[str, str]] = []
    if offline_share:
        downloader_script, offline_packages = build_downloader_script(
            [r.rule_id for r in results], offline_share
        )

    risk_data = intel.evaluate_fleet(results, summaries)

    # Resolve or auto-create Campaign in SQLite
    campaign = None
    if payload.campaign_id:
        campaign = store.get_campaign(payload.campaign_id)
    if not campaign:
        cust_name = (payload.customer or "").strip() or store.infer_customer_from_results(
            results, job["filename"]
        )
        camp_name = (payload.campaign_name or "Hlavní kampaň").strip()
        campaign = store.create_or_get_campaign(cust_name, camp_name)

    mapping_dict = {
        "sheet_name": payload.sheet_name,
        "hostname": payload.hostname,
        "problem": payload.problem,
        "file_path": payload.file_path,
        "severity": payload.severity,
        "cve": payload.cve,
        "extra_notes": payload.extra_notes,
        "windows_servers_only": payload.windows_servers_only,
        "offline_share": offline_share,
    }
    saved_meta = store.save_scan(
        scan_id=payload.job_id,
        campaign_id=campaign["id"],
        filename=job["filename"],
        results=results,
        summaries=summaries,
        risk_score=risk_data["total_risk_score"],
        mapping=mapping_dict,
        raw_content=job["content"],
        scanned_at=payload.scanned_at,
    )
    diff_data = store.compute_scan_diff_and_sla(payload.job_id)

    job["results"] = results
    job["summaries"] = summaries
    job["campaign_id"] = campaign["id"]
    job["cleanup_stats"] = cleanup_stats
    job["offline_share"] = offline_share
    job["offline_packages"] = offline_packages
    job["downloader_script"] = downloader_script
    job["risk_data"] = risk_data
    job["diff_data"] = diff_data
    job["ai_extra_intel"] = _build_ai_grounded_intel(risk_data, diff_data)
    job.setdefault("progress", saved_meta.get("progress") or {})
    job.setdefault("excluded_rules", saved_meta.get("excluded_rules_list") or [])

    return _serialize_analysis_response(payload.job_id, job, learned_rules=learned_rules)


@app.post("/api/progress/{job_id}")
async def api_save_progress(job_id: str, payload: ProgressUpdateRequest) -> Dict[str, Any]:
    job = _ensure_job_loaded(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Relace nenalezena.")
    job["progress"] = payload.progress
    if payload.excluded_rules is not None:
        job["excluded_rules"] = payload.excluded_rules
    store.update_scan_state(
        job_id,
        progress=payload.progress,
        excluded_rules=payload.excluded_rules,
    )
    return {"status": "ok", "saved_servers": len(payload.progress)}


# ------------------------------------------------------------------
# Campaigns, Scan History, Diff & Closed-Loop Verification Endpoints
# ------------------------------------------------------------------
@app.get("/api/campaigns")
async def api_list_campaigns() -> Dict[str, Any]:
    return {
        "campaigns": store.list_campaigns(),
        "recent_scans": store.list_scans(limit=25),
    }


@app.post("/api/campaigns")
async def api_create_campaign(payload: CampaignCreateRequest) -> Dict[str, Any]:
    camp = store.create_or_get_campaign(
        customer=payload.customer,
        name=payload.name,
        sla_critical_days=payload.sla_critical_days,
        sla_high_days=payload.sla_high_days,
        sla_medium_days=payload.sla_medium_days,
        sla_low_days=payload.sla_low_days,
    )
    return {"status": "ok", "campaign": camp}


@app.get("/api/scans")
async def api_list_scans(campaign_id: Optional[str] = None) -> Dict[str, Any]:
    return {"scans": store.list_scans(campaign_id=campaign_id, limit=40)}


@app.post("/api/scans/{scan_id}/load")
async def api_load_saved_scan(scan_id: str) -> Dict[str, Any]:
    job = _ensure_job_loaded(scan_id)
    if not job or job.get("results") is None:
        raise HTTPException(status_code=404, detail="Uložený sken nelze načíst.")
    return _serialize_analysis_response(scan_id, job)


@app.get("/api/scans/{scan_id}/diff")
async def api_get_scan_diff(scan_id: str, baseline: Optional[str] = None) -> Dict[str, Any]:
    diff = store.compute_scan_diff_and_sla(scan_id, compare_to_scan_id=baseline)
    return {k: v for k, v in diff.items() if k != "finding_states"}


@app.post("/api/verify/{job_id}")
async def api_import_verification(job_id: str, file: UploadFile = File(...)) -> Dict[str, Any]:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("results"):
        raise HTTPException(status_code=404, detail="Relace/sken nenalezen.")
    raw = await file.read()
    try:
        records = parse_verification_payload(raw)
        outcome = store.record_verifications(job_id, records)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Chyba importu verifikace: {exc}") from exc

    job["progress"] = outcome["progress"]
    return {
        "status": "ok",
        "applied": outcome["applied"],
        "progress": outcome["progress"],
        "verifications": store.list_verifications(job_id)[:30],
    }


# ------------------------------------------------------------------
# Threat Intelligence (Offline CISA KEV / EPSS)
# ------------------------------------------------------------------
@app.get("/api/intel/status")
async def api_intel_status() -> Dict[str, Any]:
    return intel.get_status()


@app.post("/api/intel/import")
async def api_intel_import(file: UploadFile = File(...)) -> Dict[str, Any]:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Prázdný soubor.")
    try:
        res = intel.import_offline_feed(content, file.filename or "intel.json")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Chyba importu KEV/EPSS: {exc}") from exc
    return {"status": "ok", **res}


# ------------------------------------------------------------------
# Maintenance Window Planner, HA/Cluster Groups, CAB & ICS
# ------------------------------------------------------------------
@app.get("/api/windows/{campaign_id}")
async def api_list_windows(campaign_id: str) -> Dict[str, Any]:
    return {
        "windows": store.list_maintenance_windows(campaign_id),
        "server_groups": store.get_server_groups(campaign_id),
    }


@app.post("/api/windows")
async def api_create_window(payload: MaintenanceWindowRequest) -> Dict[str, Any]:
    if not store.get_campaign(payload.campaign_id):
        raise HTTPException(status_code=404, detail="Kampaň nenalezena.")
    win = store.create_maintenance_window(payload.model_dump())
    return {"status": "ok", "window": win}


@app.delete("/api/windows/{window_id}")
async def api_delete_window(window_id: str) -> Dict[str, Any]:
    if not store.delete_maintenance_window(window_id):
        raise HTTPException(status_code=404, detail="Servisní okno nenalezeno.")
    return {"status": "ok", "deleted_id": window_id}


@app.post("/api/server-groups")
async def api_set_server_group(payload: ServerGroupRequest) -> Dict[str, Any]:
    grp = store.set_server_group(
        campaign_id=payload.campaign_id,
        hostname=payload.hostname,
        cluster_group=payload.cluster_group,
        environment=payload.environment,
        owner=payload.owner,
    )
    return {"status": "ok", "server_group": grp}


@app.get("/api/windows/{window_id}/ics")
async def api_export_window_ics(window_id: str, campaign_id: str) -> Response:
    camp = store.get_campaign(campaign_id)
    if not camp:
        raise HTTPException(status_code=404, detail="Kampaň nenalezena.")
    windows = store.list_maintenance_windows(campaign_id)
    win = next((w for w in windows if w["id"] == window_id), None)
    if not win:
        raise HTTPException(status_code=404, detail="Servisní okno nenalezeno.")
    ics_text = build_window_ics(win, camp)
    return Response(
        content=ics_text.encode("utf-8"),
        media_type="text/calendar; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{window_id}.ics"'},
    )


@app.get("/api/windows/{window_id}/cab", response_class=HTMLResponse)
async def api_export_window_cab(
    window_id: str,
    campaign_id: str,
    job_id: Optional[str] = None,
    lang: str = "cs",
) -> HTMLResponse:
    camp = store.get_campaign(campaign_id)
    if not camp:
        raise HTTPException(status_code=404, detail="Kampaň nenalezena.")
    windows = store.list_maintenance_windows(campaign_id)
    win = next((w for w in windows if w["id"] == window_id), None)
    if not win:
        raise HTTPException(status_code=404, detail="Servisní okno nenalezeno.")

    summaries = []
    if job_id:
        job = _ensure_job_loaded(job_id)
        if job and job.get("summaries"):
            summaries = job["summaries"]
    html_doc = build_cab_rfc_html(win, camp, summaries, lang=lang)
    return HTMLResponse(content=html_doc)


# ------------------------------------------------------------------
# Exports (Internal Excel, Customer EN Excel, ZIP, Orchestrator, Executive Report)
# ------------------------------------------------------------------
def _filter_job_data(job: Dict[str, Any], exclude: Optional[str] = None):
    results = job["results"]
    summaries = job["summaries"]
    if not exclude:
        return results, summaries
    excluded_ids = {x.strip() for x in exclude.split(",") if x.strip()}
    if not excluded_ids:
        return results, summaries
    filtered_results = [r for r in results if r.rule_id not in excluded_ids]
    filtered_summaries = engine.summarize_servers(filtered_results)
    return filtered_results, filtered_summaries


@app.get("/api/export/excel/{job_id}")
async def api_export_excel(
    job_id: str, lang: str = "cs", exclude: Optional[str] = None
) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("results"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    results, summaries = _filter_job_data(job, exclude)
    xlsx_bytes = export_excel(
        results, summaries, progress=job.get("progress") or {}, lang=lang
    )
    prefix = "mitigation" if lang.lower().startswith("en") else "mitigace"
    out_name = f"{prefix}_{_safe_filename_stem(job['filename'])}.xlsx"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@app.get("/api/export/customer/{job_id}")
async def api_export_customer_excel(
    job_id: str, exclude: Optional[str] = None
) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("results"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    results, summaries = _filter_job_data(job, exclude)
    xlsx_bytes = export_customer_excel(
        results, summaries, progress=job.get("progress") or {}
    )
    out_name = f"customer_report_{_safe_filename_stem(job['filename'])}.xlsx"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@app.get("/api/export/executive/{job_id}", response_class=HTMLResponse)
async def api_export_executive_report(
    job_id: str, lang: str = "cs", exclude: Optional[str] = None
) -> HTMLResponse:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("results"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    results, summaries = _filter_job_data(job, exclude)
    risk_data = intel.evaluate_fleet(results, summaries)
    diff_data = store.compute_scan_diff_and_sla(job_id)
    scan_meta = store.get_scan_meta(job_id) or {"filename": job["filename"], "scanned_at": ""}
    camp_id = job.get("campaign_id") or scan_meta.get("campaign_id")
    camp = (store.get_campaign(camp_id) if camp_id else None) or {
        "customer": "Customer",
        "name": "Campaign",
    }
    trend_data = store.get_campaign_trend(camp_id) if camp_id else []
    html_doc = build_executive_report_html(
        campaign=camp,
        scan_meta=scan_meta,
        results=results,
        summaries=summaries,
        risk_data=risk_data,
        diff_data=diff_data,
        trend_data=trend_data,
        progress=job.get("progress") or {},
        lang=lang,
    )
    return HTMLResponse(content=html_doc)


@app.get("/api/export/scripts/{job_id}")
async def api_export_scripts(
    job_id: str, exclude: Optional[str] = None
) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("summaries"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    _, summaries = _filter_job_data(job, exclude)
    zip_bytes = export_scripts_zip(
        summaries, downloader_script=job.get("downloader_script")
    )
    out_name = f"mitigace_skripty_{_safe_filename_stem(job['filename'])}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@app.get("/api/export/orchestrator/{job_id}")
async def api_export_orchestrator(
    job_id: str, exclude: Optional[str] = None
) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("summaries"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    _, summaries = _filter_job_data(job, exclude)
    ps1 = build_campaign_orchestrator_script(summaries)
    return Response(
        content=ps1.encode("utf-8-sig"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="Invoke-Campaign.ps1"'},
    )


@app.get("/api/export/downloader/{job_id}")
async def api_export_downloader(job_id: str) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("downloader_script"):
        raise HTTPException(
            status_code=404,
            detail="Stahovací skript je dostupný jen v Offline / DMZ režimu.",
        )
    return Response(
        content=job["downloader_script"].encode("utf-8-sig"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="00_download_packages.ps1"'},
    )


@app.get("/api/export/script/{job_id}/{hostname}")
async def api_export_single_script(job_id: str, hostname: str) -> Response:
    job = _ensure_job_loaded(job_id)
    if not job or not job.get("summaries"):
        raise HTTPException(status_code=404, detail="Výsledky analýzy nenalezeny.")
    target = next((s for s in job["summaries"] if s.hostname == hostname), None)
    if not target:
        raise HTTPException(status_code=404, detail="Server nenalezen.")
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", hostname).strip("_") or "server"
    return Response(
        content=target.combined_script.encode("utf-8-sig"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}_mitigace.ps1"'},
    )


# ------------------------------------------------------------------
# Rules & Local Ollama AI
# ------------------------------------------------------------------
@app.get("/api/rules")
async def api_get_rules() -> Dict[str, Any]:
    return {"count": len(engine.rules), "rules": engine.rules}


@app.post("/api/rules")
async def api_add_rule(payload: CustomRuleRequest) -> Dict[str, Any]:
    try:
        RestartType(payload.restart_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Neplatný typ restartu.") from exc
    if not payload.match_keywords and not payload.path_keywords:
        raise HTTPException(
            status_code=400,
            detail="Zadej alespoň jedno klíčové slovo nebo cestu souboru.",
        )
    try:
        saved = engine.add_custom_rule(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "ok", "rule": saved, "total_rules": len(engine.rules)}


@app.post("/api/rules/audit")
async def api_audit_rule_script(payload: ScriptAuditRequest) -> Dict[str, Any]:
    return audit_powershell_script(payload.script)


@app.delete("/api/rules/auto/clear")
async def api_clear_auto_rules() -> Dict[str, Any]:
    removed = engine.delete_auto_learned_rules()
    return {"status": "ok", "removed": removed, "total_rules": len(engine.rules)}


@app.delete("/api/rules/{rule_id}")
async def api_delete_rule(rule_id: str) -> Dict[str, Any]:
    deleted = engine.delete_custom_rule(rule_id)
    if not deleted:
        raise HTTPException(
            status_code=404,
            detail="Vlastní pravidlo nenalezeno (vestavěná pravidla nelze smazat).",
        )
    return {"status": "ok", "deleted_id": rule_id, "total_rules": len(engine.rules)}


@app.get("/api/ai/status")
async def api_ai_status(url: Optional[str] = None) -> Dict[str, Any]:
    return await asyncio.to_thread(check_ollama_status, url)


@app.post("/api/ai/generate")
async def api_ai_generate(payload: AiGenerateRequest) -> Dict[str, Any]:
    try:
        proposal = await asyncio.to_thread(
            generate_remediation_with_ollama,
            payload.problem,
            payload.model,
            payload.file_path,
            payload.cves,
            payload.solution,
            payload.ollama_url,
            payload.lang,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"status": "ok", "proposal": proposal}


@app.post("/api/ai/chat")
async def api_ai_chat(payload: AiChatRequest) -> Dict[str, Any]:
    report_context = ""
    if payload.job_id:
        job = _ensure_job_loaded(payload.job_id)
        if job and job.get("results"):
            results, summaries = _filter_job_data(job, payload.exclude)
            extra_intel = job.get("ai_extra_intel", "")
            report_context = build_report_context_for_agent(
                results, summaries, extra_intel=extra_intel
            )
        else:
            report_context = build_report_context_for_agent([], [])
    else:
        report_context = build_report_context_for_agent([], [])

    try:
        reply = await asyncio.to_thread(
            chat_with_ollama_agent,
            payload.messages,
            payload.model,
            report_context,
            payload.ollama_url,
            payload.lang,
            payload.persona,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"status": "ok", "reply": reply}


@app.get("/api/sample")
async def api_download_sample() -> StreamingResponse:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Vulnerabilities"
    ws.append(["Hostname", "Problém", "Umístění souboru", "Závažnost", "CVE"])
    sample_rows = [
        ("WIN-APP-01", "Google Chrome < 131.0.6778.86 Multiple Vulnerabilities", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "High", "CVE-2024-11110"),
        ("WIN-APP-01", "Google Chrome V8 Type Confusion", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Critical", "CVE-2024-11111"),
        ("WIN-APP-01", "7-Zip < 24.08 Arbitrary Code Execution", r"C:\Program Files\7-Zip\7z.exe", "High", "CVE-2024-11477"),
        ("WIN-APP-01", "Notepad++ Buffer Overflow", r"C:\Program Files\Notepad++\notepad++.exe", "Medium", "CVE-2023-40031"),
        ("WIN-WEB-02", "Microsoft Edge (Chromium) Outdated Version", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "High", "CVE-2024-49038"),
        ("WIN-WEB-02", "TLS 1.0 and TLS 1.1 Protocol Deprecated", "", "Medium", ""),
        ("WIN-WEB-02", "WinVerifyTrust Signature Validation Vulnerability", r"C:\Windows\System32\wintrust.dll", "Medium", "CVE-2013-3900"),
        ("WIN-DB-03", "Windows Server 2019 Security Update Missing KB5046615", r"C:\Windows\System32\ntoskrnl.exe", "Critical", "CVE-2024-43451"),
        ("WIN-DB-03", "SMBv1 Enabled on Server", "", "High", "CVE-2017-0144"),
        ("WIN-DB-03", "Stale 7-Zip Installer Leftover", r"C:\Users\admin\Downloads\7z2201-x64.msi", "Medium", ""),
        ("WIN-JUMP-04", "Mozilla Firefox < 132.0.2 Security Update", r"C:\Program Files\Mozilla Firefox\firefox.exe", "High", "CVE-2024-10458"),
        ("WIN-JUMP-04", "PuTTY ECDSA Nonce Bias Vulnerability", r"C:\Program Files\PuTTY\putty.exe", "Critical", "CVE-2024-31497"),
        ("WIN-JUMP-04", "Microsoft Visual C++ Redistributable Outdated", r"C:\Windows\System32\vcruntime140.dll", "Medium", ""),
    ]
    for row in sample_rows:
        ws.append(list(row))

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="vzor_vulnerability.xlsx"'},
    )

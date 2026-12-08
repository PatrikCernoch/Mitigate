"""FastAPI backend for Windows Server vulnerability mitigation app."""
from __future__ import annotations

import io
import re
import uuid
from dataclasses import asdict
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

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Mitigace Vulnerabilit – Windows Server", version="1.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

engine = RemediationEngine()

# In-memory session store (100% local, cleared on restart)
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


class ProgressUpdateRequest(BaseModel):
    progress: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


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


def _safe_filename_stem(filename: str) -> str:
    stem = Path(filename or "vystup").stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("_")
    return cleaned or "vystup"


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
    # Keep memory bounded to last 20 uploads
    if len(JOBS) > 20:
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
    job = JOBS.get(payload.job_id)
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

    job["results"] = results
    job["summaries"] = summaries
    job["offline_share"] = offline_share
    job["downloader_script"] = downloader_script
    job.setdefault("progress", {})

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

    servers_json = []
    for s in summaries:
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
        }
        for r in results
    ]

    return {
        "job_id": payload.job_id,
        "filename": job["filename"],
        "stats": stats,
        "cleanup_stats": cleanup_stats,
        "learned_rules": learned_rules,
        "offline_mode": bool(offline_share),
        "offline_share": offline_share or "",
        "offline_packages": offline_packages,
        "downloader_script": downloader_script or "",
        "servers": servers_json,
        "findings": findings_json,
    }


@app.post("/api/progress/{job_id}")
async def api_save_progress(job_id: str, payload: ProgressUpdateRequest) -> Dict[str, Any]:
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Relace nenalezena.")
    job["progress"] = payload.progress
    return {"status": "ok", "saved_servers": len(payload.progress)}


def _filter_job_data(job: Dict[str, Any], exclude: Optional[str] = None):
    results = job["results"]
    summaries = job["summaries"]
    if not exclude:
        return results, summaries
    excluded_ids = {x.strip() for x in exclude.split(",") if x.strip()}
    if not excluded_ids:
        return results, summaries
    filtered_results = [r for r in results if r.rule_id not in excluded_ids]
    filtered_summaries = engine._build_server_summaries(filtered_results)
    return filtered_results, filtered_summaries


@app.get("/api/export/excel/{job_id}")
async def api_export_excel(
    job_id: str, lang: str = "cs", exclude: Optional[str] = None
) -> Response:
    job = JOBS.get(job_id)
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
    job = JOBS.get(job_id)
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


@app.get("/api/export/scripts/{job_id}")
async def api_export_scripts(
    job_id: str, exclude: Optional[str] = None
) -> Response:
    job = JOBS.get(job_id)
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


@app.get("/api/export/downloader/{job_id}")
async def api_export_downloader(job_id: str) -> Response:
    job = JOBS.get(job_id)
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
    job = JOBS.get(job_id)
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
    saved = engine.add_custom_rule(payload.model_dump())
    return {"status": "ok", "rule": saved, "total_rules": len(engine.rules)}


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
    return check_ollama_status(base_url=url)


@app.post("/api/ai/generate")
async def api_ai_generate(payload: AiGenerateRequest) -> Dict[str, Any]:
    try:
        proposal = generate_remediation_with_ollama(
            problem=payload.problem,
            model=payload.model,
            file_path=payload.file_path,
            cves=payload.cves,
            solution=payload.solution,
            base_url=payload.ollama_url,
            lang=payload.lang,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"status": "ok", "proposal": proposal}


@app.post("/api/ai/chat")
async def api_ai_chat(payload: AiChatRequest) -> Dict[str, Any]:
    report_context = ""
    if payload.job_id and payload.job_id in JOBS and JOBS[payload.job_id].get("results"):
        results, summaries = _filter_job_data(JOBS[payload.job_id], payload.exclude)
        report_context = build_report_context_for_agent(results, summaries)
    else:
        report_context = build_report_context_for_agent([], [])

    try:
        reply = chat_with_ollama_agent(
            messages=payload.messages,
            model=payload.model,
            report_context=report_context,
            base_url=payload.ollama_url,
            lang=payload.lang,
            persona=payload.persona,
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

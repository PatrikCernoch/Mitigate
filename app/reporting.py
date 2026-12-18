"""Reporting & Change Management generators for Mitigace v3 (100% offline, zero external libs):
- RFC 5545 .ics Calendar Invite for Maintenance Windows (Outlook / Teams / Google / Apple Calendar)
- CAB / RFC Change Request Document (print/Word-ready HTML)
- Executive Summary Report with pure-Python inline SVG charts (print-to-PDF ready)
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.models import RemediationResult, RestartType, ServerSummary


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _to_ics_utc(iso_str: str) -> str:
    clean = (iso_str or "").strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y%m%dT%H%M%SZ")
    except ValueError:
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _ics_escape(text: str) -> str:
    return (
        (text or "")
        .replace("\\", "\\\\")
        .replace(";", r"\;")
        .replace(",", r"\,")
        .replace("\r\n", r"\n")
        .replace("\n", r"\n")
    )


def build_window_ics(window: Dict[str, Any], campaign: Dict[str, Any]) -> str:
    """Generate RFC 5545 iCalendar (.ics) file for a scheduled maintenance window."""
    uid = f"{window['id']}@mitigace.local"
    now_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dt_start = _to_ics_utc(window["start_at"])
    dt_end = _to_ics_utc(window["end_at"])
    customer = campaign.get("customer", "Customer")
    summary = f"[{window.get('environment', 'PROD')}] {customer} – {window.get('title', 'Maintenance Window')}"
    servers = ", ".join(window.get("servers") or []) or "N/A"
    desc = (
        f"Customer: {customer} ({campaign.get('name', '')})\n"
        f"Environment: {window.get('environment', 'PROD')}\n"
        f"Wave: {window.get('wave', '')}\n"
        f"Owner: {window.get('owner') or 'N/A'}\n"
        f"Target Servers ({len(window.get('servers') or [])}): {servers}\n"
        f"Rollback: C:\\Temp\\Mitigace\\Rollback\\*_rollback.json\n"
        f"Notes: {window.get('notes') or 'None'}"
    )

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Mitigace v3.0//Patch Management//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "BEGIN:VEVENT",
        f"UID:{uid}",
        f"DTSTAMP:{now_stamp}",
        f"DTSTART:{dt_start}",
        f"DTEND:{dt_end}",
        f"SUMMARY:{_ics_escape(summary)}",
        f"DESCRIPTION:{_ics_escape(desc)}",
        "STATUS:CONFIRMED",
        "BEGIN:VALARM",
        "TRIGGER:-PT30M",
        "ACTION:DISPLAY",
        "DESCRIPTION:Maintenance Window starts in 30 minutes",
        "END:VALARM",
        "END:VEVENT",
        "END:VCALENDAR",
    ]
    return "\r\n".join(lines) + "\r\n"


def build_cab_rfc_html(
    window: Dict[str, Any],
    campaign: Dict[str, Any],
    summaries: List[ServerSummary],
    lang: str = "cs",
) -> str:
    """Generate a formal CAB / Change Request (RFC) HTML document ready for PDF print or Word import."""
    is_en = (lang or "cs").lower().startswith("en")
    target_set = {s.upper() for s in (window.get("servers") or [])}
    selected_srvs = [s for s in summaries if s.hostname.upper() in target_set] if target_set else summaries

    total_actions = sum(s.unique_actions_count for s in selected_srvs)
    reboot_srvs = [s.hostname for s in selected_srvs if s.restart_type in (RestartType.OS_REBOOT, RestartType.OS_REBOOT_POSSIBLE)]
    conflicts = window.get("conflicts") or []

    t = (
        {
            "doc_title": "Change Request (CAB / RFC) – Vulnerability Remediation",
            "print_btn": "Print / Save as PDF",
            "sec_meta": "1. Change Identification & Schedule",
            "sec_scope": "2. Target Servers & Remediation Scope",
            "sec_safety": "3. Pre-Flight Controls & Execution Procedure",
            "sec_rollback": "4. Backout / Rollback & Verification Plan",
            "customer": "Customer / Campaign",
            "env": "Environment",
            "window": "Scheduled Window",
            "owner": "Change Owner / Approver",
            "impact": "Reboot Impact",
            "ha_check": "HA / Cluster Check",
            "ha_ok": "PASS — No cluster anti-affinity conflicts detected",
        }
        if is_en
        else {
            "doc_title": "Žádost o změnu (CAB / RFC) – Mitigace zranitelností",
            "print_btn": "Vytisknout / Uložit jako PDF",
            "sec_meta": "1. Identifikace změny a harmonogram",
            "sec_scope": "2. Cílové servery a rozsah mitigací",
            "sec_safety": "3. Pre-Flight kontroly a postup provedení",
            "sec_rollback": "4. Rollback plán a verifikace po zásahu",
            "customer": "Zákazník / Kampaň",
            "env": "Prostředí",
            "window": "Servisní okno",
            "owner": "Vlastník / Schvalovatel",
            "impact": "Dopad na restart",
            "ha_check": "HA / Cluster kontrola",
            "ha_ok": "OK — Žádná kolize cluster nodů ve stejném okně",
        }
    )

    ha_html = (
        "<span style='color:#dc2626;font-weight:700;'>⚠ " + "; ".join(_esc(c) for c in conflicts) + "</span>"
        if conflicts
        else f"<span style='color:#15803d;font-weight:700;'>✓ {_esc(t['ha_ok'])}</span>"
    )

    rows_html = []
    for srv in selected_srvs:
        acts = "; ".join(a.title.split("–")[0].strip() for a in srv.actions[:8])
        cves = ", ".join(sorted({c for a in srv.actions for c in a.cves})[:6]) or "—"
        rows_html.append(
            f"<tr>"
            f"<td><code>{_esc(srv.hostname)}</code></td>"
            f"<td>{_esc(srv.restart_label)}</td>"
            f"<td>{srv.unique_actions_count} ({srv.total_findings})</td>"
            f"<td>{_esc(acts)}</td>"
            f"<td><code>{_esc(cves)}</code></td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="{'en' if is_en else 'cs'}">
<head>
<meta charset="UTF-8">
<title>RFC-{_esc(window['id'])} – {_esc(window.get('title'))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #09090b; max-width: 960px; margin: 28px auto; padding: 0 24px; line-height: 1.5; font-size: 13px; }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #09090b; padding-bottom: 12px; margin-bottom: 20px; }}
  h1 {{ font-size: 20px; margin: 0; }}
  h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; background: #f4f4f5; padding: 7px 10px; border-left: 3px solid #09090b; margin: 20px 0 10px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 14px; }}
  th, td {{ border: 1px solid #d4d4d8; padding: 7px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f4f4f5; font-size: 11.5px; text-transform: uppercase; }}
  code {{ font-family: Consolas, monospace; font-size: 12px; background: #f4f4f5; padding: 1px 4px; }}
  .print-btn {{ background: #09090b; color: #fff; border: none; padding: 8px 14px; font-weight: 600; cursor: pointer; }}
  @media print {{ .no-print {{ display: none !important; }} body {{ margin: 0; padding: 0; }} }}
</style>
</head>
<body>
  <div class="topbar">
    <div>
      <div style="font-size:11px;font-weight:700;color:#52525b;">RFC ID: {_esc(window['id'].upper())}</div>
      <h1>{_esc(t['doc_title'])}: {_esc(window.get('title'))}</h1>
    </div>
    <button class="print-btn no-print" onclick="window.print()">{_esc(t['print_btn'])}</button>
  </div>

  <h2>{_esc(t['sec_meta'])}</h2>
  <table>
    <tr><th style="width:24%;">{_esc(t['customer'])}</th><td><strong>{_esc(campaign.get('customer'))}</strong> — {_esc(campaign.get('name'))}</td></tr>
    <tr><th>{_esc(t['env'])}</th><td><strong>{_esc(window.get('environment', 'PROD'))}</strong> (Wave: {_esc(window.get('wave'))})</td></tr>
    <tr><th>{_esc(t['window'])}</th><td><code>{_esc(window.get('start_at'))}</code> → <code>{_esc(window.get('end_at'))}</code></td></tr>
    <tr><th>{_esc(t['owner'])}</th><td>{_esc(window.get('owner') or '—')} / {_esc(window.get('approver') or 'CAB')}</td></tr>
    <tr><th>{_esc(t['impact'])}</th><td>Servers: <strong>{len(selected_srvs)}</strong> | Actions: <strong>{total_actions}</strong> | OS Reboot expected on: <strong>{len(reboot_srvs)}</strong> ({_esc(', '.join(reboot_srvs[:12]) or 'None')})</td></tr>
    <tr><th>{_esc(t['ha_check'])}</th><td>{ha_html}</td></tr>
  </table>

  <h2>{_esc(t['sec_scope'])}</h2>
  <table>
    <thead><tr><th>Hostname</th><th>Restart</th><th>Actions (Findings)</th><th>Planned Remediations</th><th>CVEs</th></tr></thead>
    <tbody>{''.join(rows_html) or '<tr><td colspan="5">No servers assigned.</td></tr>'}</tbody>
  </table>

  <h2>{_esc(t['sec_safety'])}</h2>
  <ul>
    <li><strong>Dry-Run Validation:</strong> Run <code>Invoke-Campaign.ps1 -WhatIf</code> (or per-server <code>-WhatIf</code>) prior to window start to confirm disk space (&ge; 2 GB on C:), pending reboot state, and active critical services.</li>
    <li><strong>Cryptographic Integrity:</strong> All downloaded/offline installers enforce <code>Get-AuthenticodeSignature</code> publisher verification and SHA-256 hash logging into <code>C:\\Temp\\Mitigace\\Logs\\</code>.</li>
    <li><strong>Reboot Suppression:</strong> All MSI/EXE executions run with <code>/norestart</code>; OS reboots are performed strictly manually inside the approved window.</li>
  </ul>

  <h2>{_esc(t['sec_rollback'])}</h2>
  <ul>
    <li><strong>Automated Pre-Change Inventory Snapshot:</strong> Saved before execution to <code>C:\\Temp\\Mitigace\\Rollback\\&lt;HOST&gt;_&lt;TIMESTAMP&gt;_rollback.json</code> (contains exact prior versions and <code>UninstallString</code> commands).</li>
    <li><strong>Infrastructure Snapshot:</strong> Verify hypervisor VM snapshot / backup before executing OS_REBOOT wave on critical servers.</li>
    <li><strong>Closed-Loop Verification:</strong> Upload <code>C:\\Temp\\Mitigace\\Verify\\&lt;HOST&gt;_verify.json</code> (or <code>campaign_verify_results.json</code>) back into Mitigace v3 and run follow-up vulnerability scan to confirm closure.</li>
  </ul>
  {f"<p><strong>Notes:</strong> {_esc(window.get('notes'))}</p>" if window.get('notes') else ""}
</body>
</html>"""


def _svg_trend_chart(trend: List[Dict[str, Any]], is_en: bool) -> str:
    """Render pure inline SVG trend chart of unique open findings across campaign scans."""
    if not trend:
        return ""
    w, h = 520, 175
    pad_l, pad_r, pad_t, pad_b = 42, 18, 20, 34
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    vals = [int(pt.get("unique_findings") or pt.get("total_findings") or 0) for pt in trend]
    max_v = max(max(vals), 1)

    n = len(trend)
    coords = []
    for idx, v in enumerate(vals):
        x = pad_l + (plot_w * (idx / max(n - 1, 1)) if n > 1 else plot_w / 2)
        y = pad_t + plot_h - (v / max_v) * plot_h
        coords.append((round(x, 1), round(y, 1), v, (trend[idx].get("scanned_at") or "")[:10]))

    poly = " ".join(f"{x},{y}" for x, y, _, _ in coords)
    area = f"{coords[0][0]},{pad_t + plot_h} {poly} {coords[-1][0]},{pad_t + plot_h}"

    dots = []
    for x, y, v, dt_lbl in coords:
        dots.append(f'<circle cx="{x}" cy="{y}" r="4" fill="#1d4ed8" stroke="#fff" stroke-width="1.5"/>')
        dots.append(f'<text x="{x}" y="{max(12, y - 8)}" text-anchor="middle" font-size="10" font-weight="700" fill="#18181b">{v}</text>')
        dots.append(f'<text x="{x}" y="{h - 10}" text-anchor="middle" font-size="9.5" fill="#71717a">{_esc(dt_lbl)}</text>')

    title = "Open Findings Trend Across Scans" if is_en else "Trend otevřených nálezů napříč skeny"
    return f"""
    <svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" style="border:1px solid #e4e4e7;background:#fafafa;">
      <text x="{pad_l}" y="14" font-size="10.5" font-weight="700" fill="#52525b">{_esc(title)}</text>
      <line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{w - pad_r}" y2="{pad_t + plot_h}" stroke="#d4d4d8" stroke-width="1"/>
      <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#d4d4d8" stroke-width="1"/>
      {f'<polygon points="{area}" fill="rgba(29,78,216,0.10)"/>' if n > 1 else ''}
      {f'<polyline fill="none" stroke="#1d4ed8" stroke-width="2.2" points="{poly}"/>' if n > 1 else ''}
      {''.join(dots)}
    </svg>
    """


def _svg_pareto_bars(top_fixes: List[Dict[str, Any]], is_en: bool) -> str:
    """Render pure inline SVG horizontal Pareto risk reduction bars."""
    items = top_fixes[:5]
    if not items:
        return ""
    w = 520
    row_h = 28
    h = 30 + len(items) * row_h
    max_share = max((float(a.get("risk_share_pct") or 0.0) for a in items), default=1.0) or 1.0
    title = "Pareto Risk Share by Top Action (%)" if is_en else "Podíl odstraněného rizika – Top 5 akcí (%)"

    bars = []
    for i, a in enumerate(items):
        y = 26 + i * row_h
        lbl = (a.get("title") or "")[:24]
        pct = float(a.get("risk_share_pct") or 0.0)
        bw = max(4.0, round((pct / max_share) * 230.0, 1))
        color = "#15803d" if a.get("no_os_reboot") else "#1d4ed8"
        bars.append(
            f'<text x="10" y="{y + 13}" font-size="10.5" font-weight="600" fill="#18181b">{_esc(lbl)}</text>'
            f'<rect x="185" y="{y + 2}" width="{bw}" height="15" fill="{color}" rx="2"/>'
            f'<text x="{192 + bw}" y="{y + 13}" font-size="10" font-weight="700" fill="#18181b">{pct}% (cum. {a.get("cumulative_pct")}%)</text>'
        )

    return f"""
    <svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" style="border:1px solid #e4e4e7;background:#fafafa;">
      <text x="10" y="15" font-size="10.5" font-weight="700" fill="#52525b">{_esc(title)}</text>
      {''.join(bars)}
    </svg>
    """


def build_executive_report_html(
    campaign: Dict[str, Any],
    scan_meta: Dict[str, Any],
    results: List[RemediationResult],
    summaries: List[ServerSummary],
    risk_data: Dict[str, Any],
    diff_data: Dict[str, Any],
    trend_data: List[Dict[str, Any]],
    progress: Dict[str, Any],
    lang: str = "cs",
) -> str:
    """Build print-to-PDF ready Executive Summary Report with inline SVG visualizations."""
    is_en = (lang or "cs").lower().startswith("en")
    done_servers = sum(
        1 for s in summaries if (progress.get(s.hostname) or {}).get("status") == "Hotovo"
    )
    completion_pct = round((done_servers / len(summaries)) * 100, 1) if summaries else 0.0
    sla = diff_data.get("sla") or {}

    t = (
        {
            "title": "Executive Vulnerability Remediation Report",
            "print": "Print / Save as PDF",
            "servers": "Windows Servers",
            "findings": "Active Findings",
            "kev": "CISA KEV Active Exploits",
            "sla": "SLA Compliance",
            "progress": "Verified / Completed Servers",
            "pareto_sec": "Top Priority Actions (Pareto Risk Reduction)",
            "diff_sec": "Campaign Progress & Scan-to-Scan Comparison",
            "srv_sec": "Server Remediation Status Overview",
        }
        if is_en
        else {
            "title": "Manažerský přehled remediační kampaně (Executive Report)",
            "print": "Vytisknout / Uložit jako PDF",
            "servers": "Windows Serverů",
            "findings": "Aktivních nálezů",
            "kev": "CISA KEV (aktivně zneužívané)",
            "sla": "Plnění SLA",
            "progress": "Hotové / ověřené servery",
            "pareto_sec": "Prioritní akce s nejvyšším dopadem (Pareto analýza rizika)",
            "diff_sec": "Vývoj kampaně a porovnání s předchozím skenem",
            "srv_sec": "Přehled stavu mitigací po serverech",
        }
    )

    diff_banner = ""
    if diff_data.get("has_baseline"):
        cnt = diff_data["counts"]
        diff_banner = (
            f"<div class='diff-strip'>"
            f"<span><strong>{'Compared to' if is_en else 'Porovnání se skenem'}:</strong> {_esc(diff_data.get('baseline_filename'))} ({_esc((diff_data.get('baseline_scanned_at') or '')[:10])})</span>"
            f"<span style='color:#15803d;font-weight:700;'>✓ {'Fixed' if is_en else 'Opraveno'}: {cnt['fixed']}</span>"
            f"<span style='color:#dc2626;font-weight:700;'>+ {'New' if is_en else 'Nové'}: {cnt['new']}</span>"
            f"<span>{'Persisting' if is_en else 'Přetrvává'}: {cnt['persisting']}</span>"
            f"</div>"
        )

    pareto_rows = []
    for a in (risk_data.get("pareto_top_fixes") or [])[:8]:
        kev_tag = f" <strong style='color:#dc2626;'>[KEV: {', '.join(a['kev_cves'][:2])}]</strong>" if a.get("is_kev") else ""
        pareto_rows.append(
            f"<tr>"
            f"<td>#{a['rank']}</td>"
            f"<td><strong>{_esc(a['title'])}</strong>{kev_tag}</td>"
            f"<td>{a['servers_count']} ({a['findings_count']})</td>"
            f"<td>{_esc(a['restart_type'])}</td>"
            f"<td>{round(a['max_epss'] * 100, 1)}%</td>"
            f"<td><strong>{a['risk_share_pct']}%</strong> (cum. {a['cumulative_pct']}%)</td>"
            f"</tr>"
        )

    srv_rows = []
    srv_risk_map = risk_data.get("server_risk") or {}
    for s in summaries[:50]:
        p = progress.get(s.hostname) or {}
        st = p.get("status") or ("Pending" if is_en else "Čeká")
        note = p.get("note") or "—"
        sr = srv_risk_map.get(s.hostname) or {}
        srv_rows.append(
            f"<tr>"
            f"<td><code>{_esc(s.hostname)}</code></td>"
            f"<td><strong>{_esc(st)}</strong></td>"
            f"<td>{s.total_findings} ({s.unique_actions_count})</td>"
            f"<td>{sr.get('risk_score', 0)}</td>"
            f"<td>{_esc(s.restart_type.value if is_en else s.restart_label)}</td>"
            f"<td>{_esc(note)}</td>"
            f"</tr>"
        )

    headline = risk_data.get("headline_en" if is_en else "headline_cs", "")

    return f"""<!DOCTYPE html>
<html lang="{'en' if is_en else 'cs'}">
<head>
<meta charset="UTF-8">
<title>{_esc(t['title'])} – {_esc(campaign.get('customer'))}</title>
<style>
  @page {{ size: A4; margin: 13mm; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #09090b; max-width: 1060px; margin: 24px auto; padding: 0 20px; font-size: 12.5px; line-height: 1.45; }}
  .head {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #09090b; padding-bottom: 12px; margin-bottom: 16px; }}
  h1 {{ font-size: 20px; margin: 2px 0 4px; }}
  h2 {{ font-size: 13.5px; text-transform: uppercase; letter-spacing: 0.04em; border-bottom: 1px solid #d4d4d8; padding-bottom: 5px; margin: 20px 0 10px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 14px; }}
  .kpi {{ border: 1px solid #d4d4d8; padding: 10px 12px; background: #fafafa; }}
  .kpi-lbl {{ font-size: 10.5px; text-transform: uppercase; color: #52525b; font-weight: 700; }}
  .kpi-val {{ font-size: 21px; font-weight: 800; margin-top: 2px; }}
  .charts {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 14px; }}
  .callout {{ background: #eff6ff; border-left: 4px solid #1d4ed8; padding: 9px 12px; font-weight: 600; margin-bottom: 12px; }}
  .diff-strip {{ display: flex; gap: 18px; flex-wrap: wrap; background: #f4f4f5; border: 1px solid #d4d4d8; padding: 8px 12px; margin-bottom: 14px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 14px; }}
  th, td {{ border: 1px solid #e4e4e7; padding: 6px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #f4f4f5; font-size: 11px; text-transform: uppercase; }}
  code {{ font-family: Consolas, monospace; font-size: 11.5px; }}
  .print-btn {{ background: #09090b; color: #fff; border: none; padding: 8px 14px; font-weight: 600; cursor: pointer; }}
  @media print {{ .no-print {{ display: none !important; }} body {{ margin: 0; padding: 0; }} }}
</style>
</head>
<body>
  <div class="head">
    <div>
      <div style="font-size:11px;font-weight:700;color:#52525b;text-transform:uppercase;">{_esc(campaign.get('customer'))} • {_esc(campaign.get('name'))}</div>
      <h1>{_esc(t['title'])}</h1>
      <div style="color:#52525b;font-size:12px;">Source: {_esc(scan_meta.get('filename'))} • Scanned: {_esc((scan_meta.get('scanned_at') or '')[:19].replace('T', ' '))} UTC</div>
    </div>
    <button class="print-btn no-print" onclick="window.print()">{_esc(t['print'])}</button>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-lbl">{_esc(t['servers'])}</div><div class="kpi-val">{len(summaries)}</div></div>
    <div class="kpi"><div class="kpi-lbl">{_esc(t['findings'])}</div><div class="kpi-val">{len(results)}</div></div>
    <div class="kpi"><div class="kpi-lbl">{_esc(t['kev'])}</div><div class="kpi-val" style="color:{'#dc2626' if risk_data.get('kev_findings_count') else '#15803d'};">{risk_data.get('kev_findings_count', 0)}</div></div>
    <div class="kpi"><div class="kpi-lbl">{_esc(t['sla'])}</div><div class="kpi-val" style="color:{'#dc2626' if sla.get('breached_count') else '#15803d'};">{sla.get('compliance_pct', 100.0)}%</div></div>
    <div class="kpi"><div class="kpi-lbl">{_esc(t['progress'])}</div><div class="kpi-val">{done_servers}/{len(summaries)} ({completion_pct}%)</div></div>
  </div>

  {diff_banner}

  <div class="callout">🎯 {_esc(headline)}</div>

  <div class="charts">
    <div>{_svg_pareto_bars(risk_data.get('pareto_top_fixes') or [], is_en)}</div>
    <div>{_svg_trend_chart(trend_data, is_en)}</div>
  </div>

  <h2>{_esc(t['pareto_sec'])}</h2>
  <table>
    <thead><tr><th>Rank</th><th>Action</th><th>Servers (Findings)</th><th>Restart</th><th>Max EPSS</th><th>Risk Share</th></tr></thead>
    <tbody>{''.join(pareto_rows)}</tbody>
  </table>

  <h2>{_esc(t['srv_sec'])}</h2>
  <table>
    <thead><tr><th>Hostname</th><th>Status</th><th>Findings (Actions)</th><th>Risk Score</th><th>Restart</th><th>Notes / Verification</th></tr></thead>
    <tbody>{''.join(srv_rows)}</tbody>
  </table>
</body>
</html>"""

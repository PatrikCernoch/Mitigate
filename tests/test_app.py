"""End-to-end tests for the remediation engine, Excel I/O, and FastAPI backend."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import openpyxl
from fastapi.testclient import TestClient

from app.engine import RemediationEngine
from app.main import app
from app.models import RestartType, VulnerabilityRow


def test_engine_matching_and_deduplication(tmp_path: Path):
    engine = RemediationEngine(custom_path=tmp_path / "custom.json")
    rows = [
        VulnerabilityRow(2, "SRV-01", "Google Chrome < 131 Multiple CVEs", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "High", "CVE-2024-11110"),
        VulnerabilityRow(3, "SRV-01", "Google Chrome V8 Bug", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Critical", "CVE-2024-11111"),
        VulnerabilityRow(4, "SRV-01", "7-Zip Outdated", r"C:\Program Files\7-Zip\7z.exe", "High", ""),
        VulnerabilityRow(5, "SRV-02", "Windows Server Missing KB5046615", r"C:\Windows\System32\ntoskrnl.exe", "Critical", "CVE-2024-43451"),
        VulnerabilityRow(6, "SRV-02", "Stale Installer Leftover", r"C:\Users\admin\Downloads\7z2201-x64.msi", "Medium", ""),
        VulnerabilityRow(7, "SRV-03", "Some Unknown Proprietary App 1.0", r"C:\Custom\mystery.exe", "Low", ""),
    ]

    results, summaries = engine.analyze_all(rows)
    assert len(results) == 6
    assert len(summaries) == 3

    # SRV-01: 2 Chrome rows deduplicated to 1 + 7-Zip = 2 unique actions, APP_RESTART
    srv1 = next(s for s in summaries if s.hostname == "SRV-01")
    assert srv1.total_findings == 3
    assert srv1.unique_actions_count == 2
    assert srv1.restart_type == RestartType.APP_RESTART
    assert "GoogleChromeStandaloneEnterprise64.msi" in srv1.combined_script
    assert "7-zip.org" in srv1.combined_script
    assert srv1.actions[0].oneliner.startswith("[Net.ServicePointManager]::SecurityProtocol")
    assert "\n" not in srv1.actions[0].oneliner

    # SRV-02: KB patch (OS_REBOOT) + stale installer (NONE) -> server requires OS_REBOOT
    srv2 = next(s for s in summaries if s.hostname == "SRV-02")
    assert srv2.restart_type == RestartType.OS_REBOOT
    assert any(r.rule_id == "stale_installer" for r in srv2.findings)
    assert any(r.rule_id == "windows_kb" and "KB5046615" in r.detected_kbs for r in srv2.findings)
    kb_action = next(a for a in srv2.actions if a.rule_id == "windows_kb")
    ref_urls = [ref["url"] for ref in kb_action.references]
    assert any("catalog.update.microsoft.com/Search.aspx?q=KB5046615" in u for u in ref_urls)
    assert any("nvd.nist.gov/vuln/detail/CVE-2024-43451" in u for u in ref_urls)

    # SRV-03: Unknown -> fallback manual review
    srv3 = next(s for s in summaries if s.hostname == "SRV-03")
    assert srv3.unmatched_findings == 1
    assert srv3.findings[0].rule_id == "manual_review"


def test_full_api_workflow():
    client = TestClient(app)

    # 1. Download sample Excel
    sample_res = client.get("/api/sample")
    assert sample_res.status_code == 200
    assert len(sample_res.content) > 1000

    # 2. Inspect uploaded Excel
    inspect_res = client.post(
        "/api/inspect",
        files={
            "file": (
                "vzor_vulnerability.xlsx",
                sample_res.content,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert inspect_res.status_code == 200
    inspect_data = inspect_res.json()
    job_id = inspect_data["job_id"]
    mapping = inspect_data["suggested_mapping"]
    assert mapping["hostname"] == "Hostname"
    assert mapping["problem"] == "Problém"
    assert mapping["file_path"] == "Umístění souboru"

    # 3. Analyze
    analyze_res = client.post(
        "/api/analyze",
        json={
            "job_id": job_id,
            "sheet_name": inspect_data["selected_sheet"],
            "hostname": mapping["hostname"],
            "problem": mapping["problem"],
            "file_path": mapping["file_path"],
            "severity": mapping["severity"],
            "cve": mapping["cve"],
        },
    )
    assert analyze_res.status_code == 200
    data = analyze_res.json()
    assert data["stats"]["total_servers"] == 4
    assert data["stats"]["total_findings"] == 13
    assert data["stats"]["matched_findings"] == 13
    assert data["stats"]["os_reboot_servers"] == 2  # WIN-WEB-02 (TLS/WinVerifyTrust), WIN-DB-03 (KB/SMBv1)

    # 4. Export formatted Excel and verify sheets
    excel_res = client.get(f"/api/export/excel/{job_id}")
    assert excel_res.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(excel_res.content))
    assert wb.sheetnames == ["Přehled dle serverů", "Detailní mitigace", "Statistika"]
    assert wb["Přehled dle serverů"].max_row == 5  # header + 4 servers
    assert wb["Detailní mitigace"].max_row == 14  # header + 13 findings

    # 5. Export ZIP with .ps1 scripts and verify UTF-8 BOM
    zip_res = client.get(f"/api/export/scripts/{job_id}")
    assert zip_res.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_res.content), "r") as zf:
        names = zf.namelist()
        assert "WIN-APP-01_mitigace.ps1" in names
        assert "WIN-DB-03_mitigace.ps1" in names
        assert "README_postup.txt" in names
        raw_ps1 = zf.read("WIN-APP-01_mitigace.ps1")
        assert raw_ps1.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for PowerShell 5.1
        assert "Start-Transcript" in raw_ps1.decode("utf-8-sig")

    # 6. Verify rules endpoint
    rules_res = client.get("/api/rules")
    assert rules_res.status_code == 200
    assert rules_res.json()["count"] >= 20


def test_qol_dns_fallback_fqdn_merge_and_path_extraction():
    from app.excel_io import parse_vulnerabilities
    from app.models import ColumnMapping

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Hostname", "DNS Name", "IP Address", "Problém", "Umístění souboru", "Plugin Output"])
    # Missing Hostname -> should pull WIN-WEB-01 from DNS Name
    ws.append(["", "win-web-01.corp.local", "10.0.0.10", "Google Chrome Outdated", "", r"Path : C:\Program Files\Google\Chrome\Application\chrome.exe"])
    # FQDN in Hostname -> should normalize to WIN-WEB-01 and merge with row above
    ws.append(["WIN-WEB-01.corp.local", "", "10.0.0.10", "7-Zip Outdated", r"C:\Program Files\7-Zip\7z.exe", ""])
    # Missing Hostname & DNS -> should fall back to IP Address
    ws.append(["", "", "10.0.0.99", "SMBv1 Enabled", "", ""])

    buf = io.BytesIO()
    wb.save(buf)

    cleanup_stats = {}
    rows = parse_vulnerabilities(
        buf.getvalue(),
        "test.xlsx",
        ColumnMapping(
            hostname="Hostname",
            problem="Problém",
            file_path="Umístění souboru",
            extra_notes="Plugin Output",
        ),
        cleanup_stats=cleanup_stats,
    )

    assert len(rows) == 3
    assert rows[0].hostname == "WIN-WEB-01"
    assert rows[0].file_path == r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    assert rows[1].hostname == "WIN-WEB-01"
    assert rows[2].hostname == "10.0.0.99"
    assert cleanup_stats["hostname_from_dns"] == 1
    assert cleanup_stats["fqdn_normalized"] == 1
    assert cleanup_stats["hostname_from_ip"] == 1
    assert cleanup_stats["path_extracted"] == 1


def test_offline_dmz_mode_and_progress_export():
    client = TestClient(app)
    sample_res = client.get("/api/sample")
    inspect_res = client.post(
        "/api/inspect",
        files={
            "file": (
                "vzor_vulnerability.xlsx",
                sample_res.content,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    info = inspect_res.json()
    job_id = info["job_id"]
    m = info["suggested_mapping"]

    # Analyze in Offline / DMZ mode
    analyze_res = client.post(
        "/api/analyze",
        json={
            "job_id": job_id,
            "sheet_name": info["selected_sheet"],
            "hostname": m["hostname"],
            "problem": m["problem"],
            "file_path": m["file_path"],
            "severity": m["severity"],
            "cve": m["cve"],
            "offline_mode": True,
            "offline_share": r"\\fileserver\mitigace",
        },
    )
    assert analyze_res.status_code == 200
    data = analyze_res.json()
    assert data["offline_mode"] is True
    assert data["offline_share"] == r"\\fileserver\mitigace"
    assert len(data["offline_packages"]) >= 5

    # Verify Chrome script uses UNC share instead of internet download
    app01 = next(s for s in data["servers"] if s["hostname"] == "WIN-APP-01")
    assert r"\\fileserver\mitigace" in app01["combined_script"]
    assert "GoogleChromeStandaloneEnterprise64.msi" in app01["combined_script"]
    assert "dl.google.com" not in app01["combined_script"]

    # Verify downloader script endpoint and ZIP inclusion
    dl_res = client.get(f"/api/export/downloader/{job_id}")
    assert dl_res.status_code == 200
    assert "GoogleChromeStandaloneEnterprise64.msi" in dl_res.content.decode("utf-8-sig")

    zip_res = client.get(f"/api/export/scripts/{job_id}")
    with zipfile.ZipFile(io.BytesIO(zip_res.content), "r") as zf:
        assert "00_download_packages.ps1" in zf.namelist()

    # Save interactive checklist progress & notes, then export Excel
    prog_res = client.post(
        f"/api/progress/{job_id}",
        json={
            "progress": {
                "WIN-APP-01": {
                    "status": "Hotovo",
                    "note": "Patchováno v servisním okně",
                    "doneActions": {"0": True, "1": True, "2": True},
                }
            }
        },
    )
    assert prog_res.status_code == 200

    excel_res = client.get(f"/api/export/excel/{job_id}")
    wb = openpyxl.load_workbook(io.BytesIO(excel_res.content))
    ws_srv = wb["Přehled dle serverů"]
    headers = [cell.value for cell in ws_srv[1]]
    assert "Stav" in headers and "Poznámka" in headers
    assert ws_srv.cell(row=2, column=1).value == "WIN-APP-01"
    assert ws_srv.cell(row=2, column=2).value == "Hotovo"
    assert ws_srv.cell(row=2, column=3).value == "Patchováno v servisním okně"


def test_customer_excel_export_exact_format(tmp_path: Path, monkeypatch):
    from app import main as main_mod

    monkeypatch.setattr(main_mod.engine, "custom_path", tmp_path / "custom_rules.json")
    main_mod.engine.reload_rules()
    client = TestClient(app)

    # Build a Nessus-style input workbook covering all key customer buckets
    wb_in = openpyxl.Workbook()
    ws_in = wb_in.active
    ws_in.title = "Findings"
    ws_in.append([
        "Plugin ID", "Severity", "Status", "Hostname", "Plugin name",
        "Description", "Solution", "Plugin Output", "Operating system", "Company",
    ])
    ws_in.append([
        328773, "Critical", "NEW", "fkutv-nt1", "Mozilla Firefox < 153.0",
        "Firefox memory safety bugs (CVE-2026-16412).", "Upgrade to Firefox 153.0.",
        r"Path : C:\Program Files\Mozilla Firefox", "Windows Server 2019", "Fjordkraft AS",
    ])
    ws_in.append([
        270707, "Critical", "NEW", "fknt28", "Microsoft ASP.NET Core Security Feature Bypass",
        "ASP.NET Core bypass.", "Update .NET Core.",
        r"Path : C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App\8.0.14", "Windows Server 2019", "Fjordkraft AS",
    ])
    ws_in.append([
        124198, "Critical", "NEW", "fknt10", "Oracle Java SE 1.8.0_211 Multiple Vulnerabilities",
        "Java CPU.", "Upgrade Java.",
        "Path : C:\\oracle\\product\\19.0.0\\client_1\\jdk\\", "Windows Server 2019", "Fjordkraft AS",
    ])
    ws_in.append([
        349718, "Medium", "NEW", "noc70dr0001", "Citrix Workspace App for Windows Multiple Vulnerabilities",
        "Citrix bug (CVE-2026-78546).", "Upgrade Citrix Workspace.",
        r"Path : C:\Program Files (x86)\Citrix\ICA Client", "Windows Server 2022", "Fjordkraft AS",
    ])
    ws_in.append([
        200001, "High", "NEW", "fkdb01", "Microsoft SQL Server 2019 Security Update Missing",
        "SQL Server vulnerability.", "Apply SQL Server CU.",
        r"Path : C:\Program Files\Microsoft SQL Server\MSSQL15", "Windows Server 2019", "Fjordkraft AS",
    ])
    ws_in.append([
        999999, "Medium", "NEW", "fkdev01", "Unknown Custom Internal Utility < 2.0",
        "Custom app issue.", "Contact vendor.",
        "", "Windows Server 2019", "Fjordkraft AS",
    ])

    buf_in = io.BytesIO()
    wb_in.save(buf_in)

    inspect_res = client.post(
        "/api/inspect",
        files={
            "file": (
                "fjordkraft_nessus.xlsx",
                buf_in.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert inspect_res.status_code == 200
    info = inspect_res.json()
    job_id = info["job_id"]

    analyze_res = client.post(
        "/api/analyze",
        json={
            "job_id": job_id,
            "sheet_name": info["selected_sheet"],
            "hostname": "Hostname",
            "problem": "Plugin name",
            "file_path": "Plugin Output",
            "severity": "Severity",
            "extra_notes": "Description",
        },
    )
    assert analyze_res.status_code == 200

    # Save progress on one host to verify Mitigation status / notes flow into Report
    client.post(
        f"/api/progress/{job_id}",
        json={"progress": {"FKUTV-NT1": {"status": "Hotovo", "note": "Firefox updated"}}},
    )

    cust_res = client.get(f"/api/export/customer/{job_id}")
    assert cust_res.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(cust_res.content))

    # 1. Exact 3 sheet names & native Excel tables with row stripes + filters
    assert wb.sheetnames == ["Report", "Remediation Summary", "Product Breakdown"]
    assert "VulnerabilityReport" in wb["Report"].tables
    assert wb["Report"].tables["VulnerabilityReport"].tableStyleInfo.showRowStripes is True
    assert "RemediationBucketSummary" in wb["Remediation Summary"].tables
    assert "RemediationPluginDetails" in wb["Remediation Summary"].tables
    assert "ReportProductBreakdown" in wb["Product Breakdown"].tables

    # 2. Exact 17 headers on Report
    ws_rep = wb["Report"]
    assert [c.value for c in ws_rep[1]] == [
        "Bucket", "Plugin ID", "Severity", "Status", "Hostname", "Plugin name",
        "Mitigation action description", "Mitigation status", "Mitigation notes",
        "OS reboot", "Application/Service restart", "Description", "Solution",
        "Plugin Output", "Operating system", "Company", "Installer link",
    ]
    assert ws_rep.max_row == 7  # header + 6 findings
    # Check Firefox row has progress status + notes + installer link
    ff_row = next(
        [ws_rep.cell(r, c).value for c in range(1, 18)]
        for r in range(2, ws_rep.max_row + 1)
        if ws_rep.cell(r, 2).value == 328773
    )
    assert ff_row[0] == "Wave 1 - Lightweight application"
    assert ff_row[6] == "UPDATE"
    assert ff_row[7] == "Completed"
    assert ff_row[8] == "Firefox updated"
    assert ff_row[9] == "NO"
    assert ff_row[10] == "YES"
    assert ff_row[15] == "Fjordkraft AS"
    assert ff_row[16] and ff_row[16].startswith("https://")

    # Also verify internal Excel export in English (?lang=en)
    en_res = client.get(f"/api/export/excel/{job_id}?lang=en")
    assert en_res.status_code == 200
    wb_en = openpyxl.load_workbook(io.BytesIO(en_res.content))
    assert wb_en.sheetnames == ["Server Overview", "Detailed Mitigations", "Statistics"]
    ws_en_srv = wb_en["Server Overview"]
    assert [c.value for c in ws_en_srv[1][:3]] == ["Hostname", "Status", "Notes"]
    fkutv_en_row = next(
        [ws_en_srv.cell(r, c).value for c in range(1, 4)]
        for r in range(2, ws_en_srv.max_row + 1)
        if ws_en_srv.cell(r, 1).value == "FKUTV-NT1"
    )
    assert fkutv_en_row[1] == "Completed"

    # Verify exclude query param strips excluded rules from customer export
    excl_res = client.get(f"/api/export/customer/{job_id}?exclude=firefox,java")
    assert excl_res.status_code == 200
    wb_excl = openpyxl.load_workbook(io.BytesIO(excl_res.content))
    ws_excl_rep = wb_excl["Report"]
    assert ws_excl_rep.max_row == 5  # 6 original - 2 excluded (Firefox, Java) + 1 header

    # Verify UI serves CZ/EN switcher, Waves, and Vulnerability exclusion filter
    ui_res = client.get("/")
    assert ui_res.status_code == 200
    assert "langBtnEn" in ui_res.text
    assert "NO_OS_REBOOT" in ui_res.text
    assert "OS_REBOOT_WAVE" in ui_res.text
    assert "MANUAL_WAVE" in ui_res.text
    assert "toggleRuleFilter" in ui_res.text

    # Verify auto-learning saved the unknown vulnerability into local custom_rules.json
    learned = analyze_res.json().get("learned_rules") or []
    assert len(learned) == 1
    assert learned[0]["id"] == "auto_unknown_custom_internal_utility"
    assert (tmp_path / "custom_rules.json").exists()

    # Re-analyzing the same file now matches all 6 findings automatically (no duplicates)
    reanalyze_res = client.post(
        "/api/analyze",
        json={
            "job_id": job_id,
            "sheet_name": info["selected_sheet"],
            "hostname": "Hostname",
            "problem": "Plugin name",
            "file_path": "Plugin Output",
            "severity": "Severity",
            "extra_notes": "Description",
        },
    )
    assert reanalyze_res.status_code == 200
    assert reanalyze_res.json()["stats"]["matched_findings"] == 6
    assert reanalyze_res.json()["learned_rules"] == []

    # Delete auto-learned rule via API
    del_res = client.delete(f"/api/rules/{learned[0]['id']}")
    assert del_res.status_code == 200
    main_mod.engine.reload_rules()

    # 3. Exact Remediation Summary layout (overview + 7 fixed buckets + 18 detail headers)
    ws_sum = wb["Remediation Summary"]
    assert ws_sum.cell(1, 1).value == "Remediation bucket overview"
    assert [ws_sum.cell(2, c).value for c in range(1, 6)] == [
        "Bucket", "Recommended Wave", "Findings", "Unique Plugins", "Affected Hosts",
    ]
    assert [ws_sum.cell(r, 1).value for r in range(3, 10)] == [
        "Wave 1 - No restart",
        "Wave 1 - Lightweight application",
        "Wave 2 - Config / deferred restart",
        "Maintenance - OS reboot required",
        "Maintenance - App/service restart required",
        "Discovery first - owner confirmation",
        "Manual review",
    ]
    assert ws_sum.cell(12, 1).value == "Plugin remediation detail"
    assert [ws_sum.cell(13, c).value for c in range(1, 19)] == [
        "Bucket", "Recommended Wave", "Plugin ID", "Plugin Name", "CVE IDs",
        "Highest Severity", "Findings", "Affected Hosts", "Sample Hosts",
        "OS Reboot", "Application/Service restart", "Category", "Action Type",
        "Remediation Pattern", "Approved Script", "Playbook",
        "Mitigation action description", "Reason",
    ]

    # 4. Exact Product Breakdown layout & path owner inference
    ws_pb = wb["Product Breakdown"]
    assert ws_pb.cell(1, 1).value == "Product Breakdown"
    assert "Counts are unique servers per Plugin ID" in ws_pb.cell(2, 1).value
    assert [ws_pb.cell(4, c).value for c in range(1, 11)] == [
        "Plugin Rank", "Plugin ID", "Severity", "Plugin Name",
        "Detected Product / Owner", "Affected Server Count",
        "Component Instance Count", "Example Component Paths",
        "Customer", "Detection Basis",
    ]
    owners = {ws_pb.cell(r, 5).value for r in range(5, ws_pb.max_row + 1)}
    assert "oracle" in owners
    assert "dotnet" in owners
    assert "Not detected from Plugin Output" in owners


def test_windows_servers_only_filter():
    from app.excel_io import parse_vulnerabilities
    from app.models import ColumnMapping

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Hostname", "Plugin name", "Plugin Output", "Operating system"])
    ws.append(["WIN-SRV-01", "Mozilla Firefox < 153.0", r"C:\Program Files\Mozilla Firefox", "Microsoft Windows Server 2019 Standard Build 17763"])
    ws.append(["WIN-SRV-02", "7-Zip Outdated", r"C:\Program Files\7-Zip\7z.exe", "Microsoft Windows Server 2022 Datacenter"])
    ws.append(["WIN11-PC01", "Google Chrome Outdated", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Microsoft Windows 11 Pro"])
    ws.append(["LNX-APP-01", "OpenSSL Vulnerability", "/usr/lib/x86_64-linux-gnu/libssl.so", "Ubuntu 22.04.4 LTS"])
    ws.append(["RHEL-DB-01", "Red Hat Kernel Update", "", "Red Hat Enterprise Linux 8.9"])
    ws.append(["ESXI-HOST-01", "VMware ESXi Update", "", "VMware ESXi 8.0"])

    buf = io.BytesIO()
    wb.save(buf)

    stats = {}
    rows = parse_vulnerabilities(
        buf.getvalue(),
        "mixed_os.xlsx",
        ColumnMapping(hostname="Hostname", problem="Plugin name", file_path="Plugin Output"),
        cleanup_stats=stats,
        windows_servers_only=True,
    )
    assert [r.hostname for r in rows] == ["WIN-SRV-01", "WIN-SRV-02"]
    assert stats["skipped_non_windows_server"] == 4


def test_local_ollama_ai_sanitization_and_endpoints(monkeypatch):
    import json
    from app import ollama_ai

    # 1. Verify PII/path sanitization
    safe = ollama_ai.sanitize_for_ai(
        problem="JetBrains Rider < 2025.1 on 10.20.30.40",
        file_path=r"C:\Users\patrik.cernoch\AppData\Local\Programs\Rider\bin\rider64.exe",
        cves=["cve-2025-1234"],
        solution="Upgrade Rider from 192.168.1.5",
    )
    assert "<USER>" in safe["file_path"]
    assert "patrik.cernoch" not in safe["file_path"]
    assert "10.20.30.40" not in safe["problem"]
    assert "192.168.1.5" not in safe["solution"]
    assert safe["cves"] == ["CVE-2025-1234"]

    # 2. Mock local Ollama HTTP responses
    class _FakeResp:
        def __init__(self, payload):
            self._bytes = json.dumps(payload).encode("utf-8")
        def read(self):
            return self._bytes
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=10):
        if req.full_url.endswith("/api/tags"):
            return _FakeResp({"models": [{"name": "qwen2.5-coder:7b"}]})
        if req.full_url.endswith("/api/chat"):
            return _FakeResp({
                "message": {
                    "role": "assistant",
                    "content": "Vlna 1: začni prohlížeči bez restartu OS. Vlna 2: naplánuj servisní okno pro .NET a KB.",
                }
            })
        return _FakeResp({
            "response": json.dumps({
                "id": "jetbrains_rider",
                "name": "JetBrains Rider – aktualizace",
                "category": "Tool",
                "restart_type": "APP_RESTART",
                "restart_detail": "Stačí zavřít JetBrains Rider.",
                "description": "Aktualizuj JetBrains Rider na nejnovější verzi.",
                "steps": ["Zavři JetBrains Rider.", "Spusť tichý instalátor /S."],
                "script_template": "Write-Host 'Updating Rider'",
                "oneliner": "winget upgrade JetBrains.Rider --silent",
                "match_keywords": ["jetbrains\\s*rider"],
            })
        })

    monkeypatch.setattr(ollama_ai.urllib.request, "urlopen", _fake_urlopen)

    client = TestClient(app)
    st = client.get("/api/ai/status")
    assert st.status_code == 200
    assert st.json()["available"] is True
    assert "qwen2.5-coder:7b" in st.json()["models"]

    gen = client.post(
        "/api/ai/generate",
        json={
            "problem": "JetBrains Rider < 2025.1",
            "model": "qwen2.5-coder:7b",
            "lang": "cs",
        },
    )
    assert gen.status_code == 200
    prop = gen.json()["proposal"]
    assert prop["id"] == "jetbrains_rider"
    assert prop["restart_type"] == "APP_RESTART"
    assert "Updating Rider" in prop["script_template"]
    assert prop["oneliner"].startswith("winget")

    # 3. Verify local AI planning chat agent endpoint
    chat_res = client.post(
        "/api/ai/chat",
        json={
            "messages": [{"role": "user", "content": "Navrhni plán vln"}],
            "model": "qwen2.5-coder:7b",
            "lang": "cs",
        },
    )
    assert chat_res.status_code == 200
    assert "Vlna 1" in chat_res.json()["reply"]
    assert "openAgentBtn" in client.get("/").text






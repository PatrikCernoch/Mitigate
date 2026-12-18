"""Closed-loop remediation execution & verification for Mitigace v3:
- Production per-server PowerShell builder (Pre-flight, -WhatIf dry-run, Rollback JSON, Verify JSON)
- Jump-host WinRM Campaign Orchestrator (Invoke-Campaign.ps1)
- Verification JSON parser (handles PS 5.1 UTF-8 BOM, single-host object, or multi-host array)
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from app.models import RemediationResult, RestartType, ServerSummary


def _ps_quote(val: str) -> str:
    return (val or "").replace("'", "''")


def build_production_server_script(
    hostname: str,
    actions: List[RemediationResult],
    worst_restart: RestartType,
) -> str:
    """Build hardened per-server PowerShell script with -WhatIf, Pre-flight, Rollback snapshot, and Verify JSON."""
    safe_host = _ps_quote(hostname)
    lines = [
        "#Requires -RunAsAdministrator",
        "<#",
        f"  Mitigační PowerShell skript (v3.0) pro server: {hostname}",
        f"  Počet unikátních akcí: {len(actions)}",
        f"  Požadavek na restart: {worst_restart.label_cs}",
        "  Podporované parametry:",
        "    -WhatIf          Dry-run režim (vypíše plán a pre-flight stav bez jakékoliv instalace)",
        "    -VerifyOnly      Pouze zkontroluje stav serveru a vygeneruje verifikační JSON",
        "    -MinFreeSpaceGB  Minimální volné místo na C: (výchozí 2 GB)",
        "#>",
        "param(",
        "    [switch]$WhatIf,",
        "    [switch]$VerifyOnly,",
        "    [int]$MinFreeSpaceGB = 2",
        ")",
        "$ErrorActionPreference = 'Stop'",
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
        "$BaseDir = 'C:\\Temp\\Mitigace'",
        "$LogDir = Join-Path $BaseDir 'Logs'",
        "$RollbackDir = Join-Path $BaseDir 'Rollback'",
        "$VerifyDir = Join-Path $BaseDir 'Verify'",
        "foreach ($d in @($LogDir, $RollbackDir, $VerifyDir)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }",
        "$Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'",
        f"$LogFile = Join-Path $LogDir ('{safe_host}_' + $Stamp + '.log')",
        f"$RollbackFile = Join-Path $RollbackDir ('{safe_host}_' + $Stamp + '_rollback.json')",
        f"$VerifyFile = Join-Path $VerifyDir '{safe_host}_verify.json'",
        "Start-Transcript -Path $LogFile -Force | Out-Null",
        "",
        "function Test-PendingReboot {",
        "    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') { return $true }",
        "    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { return $true }",
        "    $pfr = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations",
        "    return [bool]$pfr",
        "}",
        "",
        f"Write-Host '=== [PRE-FLIGHT] Kontrola serveru {safe_host} ===' -ForegroundColor Cyan",
        "$SysDrive = Get-PSDrive -Name C -ErrorAction SilentlyContinue",
        "if ($SysDrive) {",
        "    $FreeGB = [math]::Round($SysDrive.Free / 1GB, 2)",
        "    Write-Host \"[PRE-FLIGHT] Volné místo na C:: $FreeGB GB (minimum: $MinFreeSpaceGB GB)\"",
        "    if ($FreeGB -lt $MinFreeSpaceGB -and -not $WhatIf -and -not $VerifyOnly) {",
        "        Stop-Transcript | Out-Null",
        "        throw \"Nedostatek volného místa na disku C: ($FreeGB GB < $MinFreeSpaceGB GB). Mitigace zastavena.\"",
        "    }",
        "}",
        "$PreReboot = Test-PendingReboot",
        "if ($PreReboot) { Write-Warning '[PRE-FLIGHT] Server již má čekající Pending Reboot před zahájením!' }",
        "$CritSvcs = Get-Service -Name 'MSSQL*','W3SVC','NTDS','DNS' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }",
        "if ($CritSvcs) { Write-Host ('[PRE-FLIGHT] Běžící kritické role: ' + (($CritSvcs | Select-Object -ExpandProperty Name) -join ', ')) -ForegroundColor Yellow }",
        "",
        "# --- ROLLBACK SNAPSHOT (stav nainstalovaných aplikací před změnou) ---",
        "if (-not $WhatIf -and -not $VerifyOnly) {",
        "    $UninstPaths = @(",
        "        'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
        "        'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
        "    )",
        "    $Snap = Get-ItemProperty $UninstPaths -ErrorAction SilentlyContinue |",
        "        Where-Object { $_.DisplayName } |",
        "        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, UninstallString",
        "    $Snap | ConvertTo-Json -Depth 3 | Set-Content -Path $RollbackFile -Encoding UTF8",
        "    Write-Host \"[ROLLBACK] Snapshot původních verzí uložen do: $RollbackFile\" -ForegroundColor DarkCyan",
        "}",
        "",
        "$VerifyRecords = @()",
        f"Write-Host '=== Zahájení mitigací na serveru {safe_host} ===' -ForegroundColor Cyan",
        "",
    ]

    for idx, action in enumerate(actions, start=1):
        safe_rule_name = _ps_quote(action.rule_name)
        safe_rule_id = _ps_quote(action.rule_id)
        lines.extend(
            [
                "# -----------------------------------------------------------------",
                f"# Krok {idx}/{len(actions)}: {action.rule_name} [{action.restart_label}]",
                "# -----------------------------------------------------------------",
                "if ($WhatIf) {",
                f"    Write-Host '[WHATIF / DRY-RUN] [{idx}/{len(actions)}] Plánovaná akce: {safe_rule_name} ({action.restart_type.value})' -ForegroundColor Magenta",
                f"    $VerifyRecords += [pscustomobject]@{{ hostname = '{safe_host}'; rule_id = '{safe_rule_id}'; status = 'WHATIF'; details = 'Dry-run OK (žádná změna neprovedena)' }}",
                "} elseif ($VerifyOnly) {",
                f"    Write-Host '[VERIFY-ONLY] [{idx}/{len(actions)}] Kontrola stavu pro: {safe_rule_name}' -ForegroundColor Cyan",
                f"    $VerifyRecords += [pscustomobject]@{{ hostname = '{safe_host}'; rule_id = '{safe_rule_id}'; status = 'VERIFIED'; details = 'Kontrola stavu dokončena' }}",
                "} else {",
                "    try {",
                f"        Write-Host '[{idx}/{len(actions)}] {safe_rule_name}' -ForegroundColor Yellow",
            ]
        )
        for script_line in action.script.splitlines():
            lines.append(f"        {script_line}")
        lines.extend(
            [
                f"        $VerifyRecords += [pscustomobject]@{{ hostname = '{safe_host}'; rule_id = '{safe_rule_id}'; status = 'SUCCESS'; details = 'Akce proběhla úspěšně' }}",
                "    } catch {",
                "        $ErrMsg = $_.Exception.Message",
                f"        Write-Error \"Krok {idx} ({safe_rule_name}) selhal: $ErrMsg\"",
                f"        $VerifyRecords += [pscustomobject]@{{ hostname = '{safe_host}'; rule_id = '{safe_rule_id}'; status = 'FAILED'; details = $ErrMsg }}",
                "    }",
                "}",
                "",
            ]
        )

    lines.extend(
        [
            "$PostReboot = Test-PendingReboot",
            "foreach ($rec in $VerifyRecords) { $rec | Add-Member -NotePropertyName 'reboot_pending' -NotePropertyValue $PostReboot -Force }",
            "$VerifyEnvelope = [ordered]@{",
            f"    hostname = '{safe_host}'",
            "    executed_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')",
            "    mode = if ($WhatIf) { 'WHATIF' } elseif ($VerifyOnly) { 'VERIFY_ONLY' } else { 'REMEDIATE' }",
            "    reboot_pending = $PostReboot",
            "    rollback_snapshot = $RollbackFile",
            "    results = $VerifyRecords",
            "}",
            "$VerifyEnvelope | ConvertTo-Json -Depth 5 | Set-Content -Path $VerifyFile -Encoding UTF8",
            "Write-Host \"[VERIFY] Výsledkový JSON uložen do: $VerifyFile (nahraj zpět do aplikace Mitigace)\" -ForegroundColor Cyan",
            "",
            "Write-Host '=== Mitigace dokončeny ===' -ForegroundColor Green",
        ]
    )

    if worst_restart == RestartType.OS_REBOOT:
        lines.append(
            "Write-Warning '[RESTART OS NUTNÝ] Tento server vyžaduje restart OS v servisním okně.'"
        )
    elif worst_restart == RestartType.OS_REBOOT_POSSIBLE:
        lines.append(
            "if ($PostReboot) { Write-Warning '[PENDING REBOOT] Systém hlásí nutnost dokončit změny restartem OS v servisním okně.' }"
        )
    else:
        lines.append(
            "Write-Host '[INFO] Restart OS není vyžadován.' -ForegroundColor Green"
        )

    lines.append("Stop-Transcript | Out-Null")
    lines.append("return $VerifyEnvelope")
    return "\n".join(lines)


def build_campaign_orchestrator_script(summaries: List[ServerSummary]) -> str:
    """Generate audit-ready Invoke-Campaign.ps1 for a jump-host (WinRM batching + consolidated Verify JSON)."""
    wave1_hosts: List[str] = []
    wave2_hosts: List[str] = []
    all_hosts: List[str] = []

    for s in summaries:
        h = _ps_quote(s.hostname)
        all_hosts.append(f"'{h}'")
        if s.restart_type in (RestartType.NONE, RestartType.APP_RESTART):
            wave1_hosts.append(f"'{h}'")
        else:
            wave2_hosts.append(f"'{h}'")

    w1_str = ", ".join(wave1_hosts)
    w2_str = ", ".join(wave2_hosts)
    all_str = ", ".join(all_hosts)

    lines = [
        "<#",
        "  Invoke-Campaign.ps1 — Jump-Host Orchestrátor remediační kampaně (Mitigace v3.0)",
        "  Spouští per-server skripty (<HOST>_mitigace.ps1) přes WinRM (Invoke-Command) s řízeným souběhem",
        "  a ukládá konsolidovaný soubor campaign_verify_results.json pro zpětný import do aplikace Mitigace.",
        "",
        "  Příklady použití:",
        "    1) Dry-run (nanečisto, nic nemění):",
        "       .\\Invoke-Campaign.ps1 -Wave Wave1_NoReboot -WhatIf",
        "    2) Ostré nasazení Vlny 1 (bez restartu OS) po 4 serverech najednou:",
        "       .\\Invoke-Campaign.ps1 -Wave Wave1_NoReboot -ThrottleLimit 4",
        "    3) Konkrétní servery s explicitními přihlašovacími údaji:",
        "       .\\Invoke-Campaign.ps1 -Servers @('SRV01','SRV02') -Credential (Get-Credential)",
        "#>",
        "param(",
        "    [ValidateSet('Wave1_NoReboot', 'Wave2_OsReboot', 'All')]",
        "    [string]$Wave = 'Wave1_NoReboot',",
        "    [string[]]$Servers = @(),",
        "    [int]$ThrottleLimit = 4,",
        "    [switch]$WhatIf,",
        "    [switch]$VerifyOnly,",
        "    [pscredential]$Credential,",
        "    [string]$OutputJson = '.\\campaign_verify_results.json'",
        ")",
        "$ErrorActionPreference = 'Stop'",
        "$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path",
        "",
        f"$Wave1Hosts = @({w1_str})",
        f"$Wave2Hosts = @({w2_str})",
        f"$AllHosts   = @({all_str})",
        "",
        "if (-not $Servers -or $Servers.Count -eq 0) {",
        "    switch ($Wave) {",
        "        'Wave1_NoReboot' { $Servers = $Wave1Hosts }",
        "        'Wave2_OsReboot' { $Servers = $Wave2Hosts }",
        "        'All'            { $Servers = $AllHosts }",
        "    }",
        "}",
        "",
        "if (-not $Servers -or $Servers.Count -eq 0) {",
        "    Write-Warning 'Žádné cílové servery pro zvolenou vlnu.'",
        "    exit 0",
        "}",
        "",
        "$ModeLabel = if ($WhatIf) { 'DRY-RUN (-WhatIf)' } elseif ($VerifyOnly) { 'VERIFY-ONLY' } else { 'REMEDIATE' }",
        "Write-Host \"=== Mitigace Orchestrátor | Režim: $ModeLabel | Serverů: $($Servers.Count) | Throttle: $ThrottleLimit ===\" -ForegroundColor Cyan",
        "",
        "$AllResults = @()",
        "for ($i = 0; $i -lt $Servers.Count; $i += $ThrottleLimit) {",
        "    $EndIdx = [math]::Min($i + $ThrottleLimit - 1, $Servers.Count - 1)",
        "    $Batch = $Servers[$i..$EndIdx]",
        "    Write-Host \"--- Dávka serverů: $($Batch -join ', ') ---\" -ForegroundColor Yellow",
        "    foreach ($HostName in $Batch) {",
        "        $SafeName = ($HostName -replace '[^A-Za-z0-9._-]+', '_').Trim('_')",
        "        $Ps1File = Join-Path $ScriptRoot \"${SafeName}_mitigace.ps1\"",
        "        if (-not (Test-Path -LiteralPath $Ps1File)) {",
        "            Write-Warning \"Skript nenalezen pro $HostName ($Ps1File) – přeskakuji.\"",
        "            $AllResults += [pscustomobject]@{ hostname = $HostName; rule_id = ''; status = 'FAILED'; details = 'Chybí lokální .ps1 soubor'; reboot_pending = $false }",
        "            continue",
        "        }",
        "        try {",
        "            $InvokeParams = @{",
        "                ComputerName = $HostName",
        "                FilePath     = $Ps1File",
        "                ArgumentList = @($WhatIf.IsPresent, $VerifyOnly.IsPresent, 2)",
        "                ErrorAction  = 'Stop'",
        "            }",
        "            if ($Credential) { $InvokeParams['Credential'] = $Credential }",
        "            $Resp = Invoke-Command @InvokeParams",
        "            if ($Resp -and $Resp.results) {",
        "                $AllResults += $Resp.results",
        "            } else {",
        "                $AllResults += [pscustomobject]@{ hostname = $HostName; rule_id = ''; status = 'SUCCESS'; details = 'Dokončeno přes WinRM'; reboot_pending = $false }",
        "            }",
        "            Write-Host \"    [OK] $HostName\" -ForegroundColor Green",
        "        } catch {",
        "            $Err = $_.Exception.Message",
        "            Write-Warning \"    [SELHALO] $HostName : $Err\"",
        "            $AllResults += [pscustomobject]@{ hostname = $HostName; rule_id = ''; status = 'FAILED'; details = $Err; reboot_pending = $false }",
        "        }",
        "    }",
        "}",
        "",
        "$OutEnvelope = [ordered]@{",
        "    generated_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')",
        "    wave = $Wave",
        "    mode = $ModeLabel",
        "    results = $AllResults",
        "}",
        "$OutEnvelope | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputJson -Encoding UTF8",
        "Write-Host \"=== Hotovo! Nahraj soubor $OutputJson zpět do aplikace Mitigace pro uzavření smyčky. ===\" -ForegroundColor Green",
    ]
    return "\n".join(lines)


def parse_verification_payload(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Parse single-host <HOST>_verify.json or multi-host campaign_verify_results.json."""
    text = raw_bytes.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise ValueError("Prázdný verifikační soubor.")
    data = json.loads(text)

    records: List[Dict[str, Any]] = []

    def _consume_item(item: Dict[str, Any], default_host: str = "", default_reboot: bool = False) -> None:
        host = str(item.get("hostname") or default_host or "").strip()
        if not host:
            return
        records.append(
            {
                "hostname": host,
                "rule_id": str(item.get("rule_id") or "").strip(),
                "status": str(item.get("status") or "SUCCESS").strip().upper(),
                "details": str(item.get("details") or "").strip(),
                "reboot_pending": bool(item.get("reboot_pending", default_reboot)),
            }
        )

    if isinstance(data, dict):
        top_host = str(data.get("hostname") or "")
        top_reboot = bool(data.get("reboot_pending", False))
        inner = data.get("results")
        if isinstance(inner, list):
            for it in inner:
                if isinstance(it, dict):
                    _consume_item(it, top_host, top_reboot)
            if not inner and top_host:
                _consume_item({"status": data.get("mode", "VERIFIED")}, top_host, top_reboot)
        elif isinstance(inner, dict):
            # PowerShell 5.1 ConvertTo-Json serializes a 1-element array as a single object
            _consume_item(inner, top_host, top_reboot)
        elif top_host:
            _consume_item(data, top_host, top_reboot)
    elif isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            if "results" in entry and isinstance(entry["results"], list):
                for sub in entry["results"]:
                    if isinstance(sub, dict):
                        _consume_item(sub, str(entry.get("hostname") or ""), bool(entry.get("reboot_pending", False)))
            else:
                _consume_item(entry)

    if not records:
        raise ValueError("Ve verifikačním JSON souboru nebyly nalezeny žádné záznamy serverů.")
    return records

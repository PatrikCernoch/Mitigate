"""Security hardening for Mitigace v3:
- Authenticode digital signature & SHA-256 verification for downloaded/offline installers
- PowerShell script guardrails (blocks forced reboots, destructive commands, RCE cradles)
- Regex compilation validation & safe matching (prevents ReDoS / broken custom rules crashing analysis)
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# Expected Authenticode SignerCertificate.Subject substrings per built-in rule.
# Rules not in this map (e.g. 7-Zip upstream MSI which Igor Pavlov does not Authenticode-sign)
# still get SHA-256 hash logging and non-empty binary header validation, plus optional hash pinning.
EXPECTED_PUBLISHERS: Dict[str, List[str]] = {
    "chrome": ["Google LLC", "Google Inc"],
    "edge": ["Microsoft Corporation"],
    "firefox": ["Mozilla Corporation"],
    "notepadpp": ["Notepad++"],
    "adobe_reader": ["Adobe"],
    "winrar": ["win.rar GmbH"],
    "putty": ["Simon Tatham"],
    "winscp": ["Martin Prikryl"],
    "git": ["Johannes Schindelin", "Git"],
    "vlc": ["VideoLAN"],
    "vcredist": ["Microsoft Corporation"],
    "dotnet": ["Microsoft Corporation"],
    "java": ["Eclipse Foundation", "Oracle", "Microsoft Corporation", "Amazon"],
    "python": ["Python Software Foundation"],
    "nodejs": ["OpenJS Foundation", "Node.js"],
    "openssh": ["Microsoft Corporation"],
    "vscode": ["Microsoft Corporation"],
    "visual_studio": ["Microsoft Corporation"],
    "ssms": ["Microsoft Corporation"],
    "sql_driver": ["Microsoft Corporation"],
    "sql_server": ["Microsoft Corporation"],
    "wireshark": ["Wireshark Foundation"],
    "citrix_workspace": ["Citrix Systems", "Cloud Software Group"],
    "vmware_tools": ["VMware", "Broadcom"],
}

# Dangerous PowerShell constructs blocked in custom / AI-generated rules
BLOCKED_PS_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(r"\b(?:Restart-Computer|Stop-Computer)\b", re.IGNORECASE),
        "Zakázaný příkaz Restart-Computer / Stop-Computer (skripty nesmí samovolně restartovat server).",
    ),
    (
        re.compile(r"\bshutdown(?:\.exe)?\s+[-/][rs]\b", re.IGNORECASE),
        "Zakázaný příkaz shutdown /r nebo /s (automatický restart/vypnutí OS není povoleno).",
    ),
    (
        re.compile(r"\b(?:Format-Volume|Clear-Disk|Initialize-Disk)\b", re.IGNORECASE),
        "Zakázaný destruktivní diskový příkaz (Format-Volume / Clear-Disk).",
    ),
    (
        re.compile(
            r"\b(?:Invoke-Expression|iex)\b",
            re.IGNORECASE,
        ),
        "Zakázané dynamické spouštění kódu (Invoke-Expression / iex).",
    ),
    (
        re.compile(r"\.DownloadString\s*\(|\.DownloadData\s*\(", re.IGNORECASE),
        "Zakázané stahování kódu přímo do paměti (Net.WebClient DownloadString).",
    ),
    (
        re.compile(r"\s-(?:EncodedCommand|enc)\s+[A-Za-z0-9+/=]{12,}", re.IGNORECASE),
        "Zakázaný obfuskovaný PowerShell (-EncodedCommand).",
    ),
    (
        re.compile(r"Set-MpPreference\b[^\n]*-DisableRealtimeMonitoring\s+\$?true", re.IGNORECASE),
        "Zakázané vypínání Windows Defender ochrany.",
    ),
    (
        re.compile(
            r"\b(?:Remove-Item|ri|del|rmdir|rd)\b(?=[^\n]*-Recurse)(?=[^\n]*(?:['\"]?[A-Za-z]:\\['\"\s]|\\Windows\b|\\System32\b|\$env:SystemRoot))",
            re.IGNORECASE,
        ),
        "Zakázané rekurzivní mazání systémových nebo kořenových adresářů.",
    ),
]

WARN_PS_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(r"http://(?!127\.0\.0\.1|localhost)", re.IGNORECASE),
        "Skript obsahuje nešifrovanou HTTP URL (doporučeno HTTPS).",
    ),
]


def _strip_ps_comments(script: str) -> str:
    """Remove single-line (#...) and block (<#...#>) comments before security scanning."""
    no_block = re.sub(r"<#[\s\S]*?#>", "", script or "")
    lines = []
    for line in no_block.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def audit_powershell_script(script: str) -> Dict[str, Any]:
    """Audit a PowerShell script against production safety guardrails."""
    code = _strip_ps_comments(script or "")
    errors: List[str] = []
    warnings: List[str] = []

    for pat, msg in BLOCKED_PS_PATTERNS:
        if pat.search(code):
            errors.append(msg)

    for pat, msg in WARN_PS_PATTERNS:
        if pat.search(code):
            warnings.append(msg)

    # Check msiexec calls without /norestart
    for line in code.splitlines():
        if re.search(r"\bmsiexec(?:\.exe)?\b", line, re.IGNORECASE):
            if not re.search(r"/norestart\b|REBOOT=ReallySuppress", line, re.IGNORECASE):
                warnings.append("Volání msiexec neobsahuje parametr /norestart.")
                break

    if re.search(r"\bInvoke-WebRequest\b.*-OutFile\b", code, re.IGNORECASE):
        if "Get-AuthenticodeSignature" not in code and "Assert-MitigaceInstaller" not in code:
            warnings.append(
                "Skript stahuje soubor bez ověření digitálního podpisu (Get-AuthenticodeSignature)."
            )

    return {
        "safe": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }


def validate_regex_patterns(patterns: List[str]) -> Tuple[bool, List[str]]:
    """Validate a list of user/AI regex patterns before saving a rule."""
    errors: List[str] = []
    for pat in patterns or []:
        p = (pat or "").strip()
        if not p:
            continue
        if len(p) > 300:
            errors.append(f"Regex vzor je příliš dlouhý ({len(p)} znaků, max 300).")
            continue
        try:
            re.compile(p, re.IGNORECASE)
        except re.error as exc:
            errors.append(f"Neplatný regulární výraz '{p}': {exc}")
    return len(errors) == 0, errors


def safe_regex_search(pattern: str, text: str) -> bool:
    """Match regex safely without ever letting a malformed custom rule crash analysis."""
    if not pattern or not text:
        return False
    try:
        return bool(re.search(pattern, text, re.IGNORECASE))
    except re.error:
        # Fallback to literal case-insensitive substring match if stored JSON had broken syntax
        return pattern.lower() in text.lower()


def build_authenticode_check_snippet(var_name: str, rule_id: str) -> str:
    """Build a self-contained PowerShell verification block for a downloaded/offline installer."""
    publishers = EXPECTED_PUBLISHERS.get(rule_id, [])
    lines = [
        f"if (-not (Test-Path -LiteralPath {var_name}) -or (Get-Item -LiteralPath {var_name}).Length -lt 10240) {{",
        f"    throw \"Stažený instalátor ({var_name}) neexistuje nebo je poškozený (< 10 KB).\"",
        "}",
        f"$Sha256 = (Get-FileHash -LiteralPath {var_name} -Algorithm SHA256).Hash",
        f"Write-Host \"[SECURITY] SHA-256 ({rule_id}): $Sha256\"",
    ]
    if publishers:
        quoted = ", ".join("'" + p.replace("'", "''") + "'" for p in publishers)
        lines.extend(
            [
                f"$Sig = Get-AuthenticodeSignature -FilePath {var_name}",
                "if ($Sig.Status -ne 'Valid') {",
                f"    throw \"[SECURITY BLOCK] Digitální podpis instalátoru ({rule_id}) není platný! Stav: $($Sig.Status) – instalace zastavena.\"",
                "}",
                f"$AllowedPublishers = @({quoted})",
                "$Subj = $Sig.SignerCertificate.Subject",
                "$PubMatch = $false",
                "foreach ($Pub in $AllowedPublishers) { if ($Subj -like \"*$Pub*\") { $PubMatch = $true; break } }",
                "if (-not $PubMatch) {",
                "    throw \"[SECURITY BLOCK] Neočekávaný vydavatel certifikátu: '$Subj' (očekáváno: $($AllowedPublishers -join ' / ')).\"",
                "}",
                "Write-Host \"[SECURITY] Ověřen digitální podpis: $Subj\" -ForegroundColor Green",
            ]
        )
    else:
        # Upstream binary without Authenticode (e.g. 7-Zip MSI): check MSI/MZ magic bytes & optional pinned hash
        lines.extend(
            [
                f"$Magic = Get-Content -LiteralPath {var_name} -Encoding Byte -TotalCount 4 -ErrorAction SilentlyContinue",
                "$IsPeOrMsi = ($Magic.Count -ge 2 -and (($Magic[0] -eq 0x4D -and $Magic[1] -eq 0x5A) -or ($Magic[0] -eq 0xD0 -and $Magic[1] -eq 0xCF)))",
                "if (-not $IsPeOrMsi) {",
                f"    throw \"[SECURITY BLOCK] Stažený soubor ({rule_id}) není platný Windows EXE/MSI binární balíček (pravděpodobně HTML chybová stránka).\"",
                "}",
                "if ($env:MITIGACE_PINNED_SHA256 -and ($Sha256 -ne $env:MITIGACE_PINNED_SHA256)) {",
                "    throw \"[SECURITY BLOCK] SHA-256 nesouhlasí s připnutým hashem ($env:MITIGACE_PINNED_SHA256)!\"",
                "}",
            ]
        )
    return "\n".join(lines)


def harden_installer_script(script: str, rule_id: str) -> str:
    """Automatically inject Authenticode + SHA-256 verification after installer download or offline share lookup."""
    if not script or "Get-AuthenticodeSignature" in script:
        return script

    out_lines: List[str] = []
    injected = False
    for line in script.splitlines():
        out_lines.append(line)
        if injected:
            continue
        # Match online download: Invoke-WebRequest ... -OutFile $Installer ...
        m_online = re.search(r"\bInvoke-WebRequest\b[^\n]*-OutFile\s+(\$[A-Za-z0-9_]+)", line)
        if m_online:
            var_name = m_online.group(1)
            indent = re.match(r"^(\s*)", line).group(1)
            snippet = build_authenticode_check_snippet(var_name, rule_id)
            for s_line in snippet.splitlines():
                out_lines.append(f"{indent}{s_line}")
            injected = True
            continue
        # Match offline package existence check: if (-not (Test-Path -LiteralPath $Pkg)) { throw ... }
        m_offline = re.search(r"Test-Path\s+-LiteralPath\s+(\$Pkg)\b.*throw", line)
        if m_offline:
            var_name = m_offline.group(1)
            indent = re.match(r"^(\s*)", line).group(1)
            snippet = build_authenticode_check_snippet(var_name, rule_id)
            for s_line in snippet.splitlines():
                out_lines.append(f"{indent}{s_line}")
            injected = True

    return "\n".join(out_lines)

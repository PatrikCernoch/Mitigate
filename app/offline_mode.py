"""Offline / DMZ remediation support: UNC/local share installers + central download_packages.ps1."""
from __future__ import annotations

from collections import OrderedDict
from typing import Dict, List, Optional, Tuple

from app.security import build_authenticode_check_snippet


# Metadata for rules that download installers from the internet.
# In Offline/DMZ mode, server scripts install from <share>\<filename> with zero internet access,
# while download_packages.ps1 downloads all required packages on an internet-connected admin PC.
OFFLINE_PACKAGES: Dict[str, Dict[str, str]] = {
    "chrome": {
        "label": "Google Chrome Enterprise (64-bit MSI)",
        "filename": "GoogleChromeStandaloneEnterprise64.msi",
        "download_ps": (
            "Invoke-WebRequest -Uri 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi' "
            "-OutFile (Join-Path $OutDir 'GoogleChromeStandaloneEnterprise64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'GoogleChromeStandaloneEnterprise64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "Start-Sleep -Seconds 2\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace Chrome selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Google Chrome aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\GoogleChromeStandaloneEnterprise64.msi'; gps chrome -ea 0|spps -Force; "
            "Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "edge": {
        "label": "Microsoft Edge Enterprise (64-bit MSI)",
        "filename": "MicrosoftEdgeEnterpriseX64.msi",
        "download_ps": (
            "$Rel = Invoke-RestMethod -Uri 'https://edgeupdates.microsoft.com/api/products?view=enterprise'\n"
            "$Stable = ($Rel | Where-Object { $_.Product -eq 'Stable' }).Releases | Where-Object { $_.Platform -eq 'Windows' -and $_.Architecture -eq 'x64' } | Sort-Object { [version]$_.ProductVersion } -Descending | Select-Object -First 1\n"
            "$Url = ($Stable.Artifacts | Where-Object { $_.ArtifactName -eq 'msi' } | Select-Object -First 1).Location\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'MicrosoftEdgeEnterpriseX64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'MicrosoftEdgeEnterpriseX64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "Start-Sleep -Seconds 2\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace Edge selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Microsoft Edge aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\MicrosoftEdgeEnterpriseX64.msi'; gps msedge -ea 0|spps -Force; "
            "Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "firefox": {
        "label": "Mozilla Firefox (64-bit MSI)",
        "filename": "Firefox-Latest-x64.msi",
        "download_ps": (
            "Invoke-WebRequest -Uri 'https://download.mozilla.org/?product=firefox-msi-latest-ssl&os=win64&lang=en-US' "
            "-OutFile (Join-Path $OutDir 'Firefox-Latest-x64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'Firefox-Latest-x64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "Start-Sleep -Seconds 2\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace Firefox selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Mozilla Firefox aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\Firefox-Latest-x64.msi'; gps firefox -ea 0|spps -Force; "
            "Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "7zip": {
        "label": "7-Zip (64-bit MSI)",
        "filename": "7z-Latest-x64.msi",
        "download_ps": (
            "$Page = Invoke-WebRequest -Uri 'https://www.7-zip.org/download.html' -UseBasicParsing\n"
            "$M = [regex]::Match($Page.Content, 'a/(7z\\d+-x64\\.msi)').Value\n"
            "Invoke-WebRequest -Uri \"https://www.7-zip.org/$M\" -OutFile (Join-Path $OutDir '7z-Latest-x64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' '7z-Latest-x64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process 7zFM, 7zG, 7z -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace 7-Zip selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] 7-Zip aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\7z-Latest-x64.msi'; gps 7z* -ea 0|spps -Force; "
            "Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "notepadpp": {
        "label": "Notepad++ (x64 EXE)",
        "filename": "NotepadPP-Latest-x64.exe",
        "download_ps": (
            "$Rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest' -Headers @{'User-Agent'='Mitigace'}\n"
            "$Url = ($Rel.assets | Where-Object { $_.name -match 'Installer\\.x64\\.exe$' } | Select-Object -First 1).browser_download_url\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'NotepadPP-Latest-x64.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'NotepadPP-Latest-x64.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process notepad++ -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/S' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace Notepad++ selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Notepad++ aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\NotepadPP-Latest-x64.exe'; gps notepad++ -ea 0|spps -Force; "
            "Start-Process $p '/S' -Wait"
        ),
    },
    "winrar": {
        "label": "WinRAR (64-bit EXE)",
        "filename": "WinRAR-Latest-x64.exe",
        "download_ps": (
            "$Page = Invoke-WebRequest -Uri 'https://www.rarlab.com/download.htm' -UseBasicParsing\n"
            "$Url = [regex]::Match($Page.Content, 'https://www\\.rarlab\\.com/rar/winrar-x64-\\d+\\.exe').Value\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'WinRAR-Latest-x64.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'WinRAR-Latest-x64.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process WinRAR -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/S' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace WinRAR selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] WinRAR aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\WinRAR-Latest-x64.exe'; gps WinRAR -ea 0|spps -Force; Start-Process $p '/S' -Wait"
        ),
    },
    "putty": {
        "label": "PuTTY (64-bit MSI)",
        "filename": "PuTTY-Latest-x64.msi",
        "download_ps": (
            "$Page = Invoke-WebRequest -Uri 'https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html' -UseBasicParsing\n"
            "$Url = [regex]::Match($Page.Content, 'https://the\\.earth\\.li/~sgtatham/putty/latest/w64/putty-64bit-[\\d\\.]+-installer\\.msi').Value\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'PuTTY-Latest-x64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'PuTTY-Latest-x64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process putty, pageant, plink -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace PuTTY selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] PuTTY aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\PuTTY-Latest-x64.msi'; gps putty,pageant,plink -ea 0|spps -Force; "
            "Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "winscp": {
        "label": "WinSCP (Setup EXE)",
        "filename": "WinSCP-Latest-Setup.exe",
        "download_ps": (
            "$Rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/winscp/winscp/releases/latest' -Headers @{'User-Agent'='Mitigace'}\n"
            "$V = $Rel.tag_name -replace '^v',''\n"
            "Invoke-WebRequest -Uri \"https://sourceforge.net/projects/winscp/files/WinSCP/$V/WinSCP-$V-Setup.exe/download\" -OutFile (Join-Path $OutDir 'WinSCP-Latest-Setup.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'WinSCP-Latest-Setup.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process WinSCP -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/VERYSILENT /NORESTART /ALLUSERS' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace WinSCP selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] WinSCP aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\WinSCP-Latest-Setup.exe'; gps WinSCP -ea 0|spps -Force; "
            "Start-Process $p '/VERYSILENT /NORESTART /ALLUSERS' -Wait"
        ),
    },
    "git": {
        "label": "Git for Windows (64-bit EXE)",
        "filename": "Git-Latest-64-bit.exe",
        "download_ps": (
            "$Rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/git-for-windows/git/releases/latest' -Headers @{'User-Agent'='Mitigace'}\n"
            "$Url = ($Rel.assets | Where-Object { $_.name -match '^Git-.*-64-bit\\.exe$' } | Select-Object -First 1).browser_download_url\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'Git-Latest-64-bit.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'Git-Latest-64-bit.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process git, bash -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/VERYSILENT /NORESTART /NOCANCEL /SP-' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace Git selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Git for Windows aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\Git-Latest-64-bit.exe'; gps git,bash -ea 0|spps -Force; "
            "Start-Process $p '/VERYSILENT /NORESTART /NOCANCEL /SP-' -Wait"
        ),
    },
    "vlc": {
        "label": "VLC Media Player (64-bit EXE)",
        "filename": "VLC-Latest-win64.exe",
        "download_ps": (
            "$Page = Invoke-WebRequest -Uri 'https://get.videolan.org/vlc/last/win64/' -UseBasicParsing\n"
            "$M = [regex]::Match($Page.Content, 'vlc-[\\d\\.]+-win64\\.exe').Value\n"
            "Invoke-WebRequest -Uri \"https://get.videolan.org/vlc/last/win64/$M\" -OutFile (Join-Path $OutDir 'VLC-Latest-win64.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'VLC-Latest-win64.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Get-Process vlc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/L=1033 /S' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace VLC selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] VLC aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\VLC-Latest-win64.exe'; gps vlc -ea 0|spps -Force; Start-Process $p '/L=1033 /S' -Wait"
        ),
    },
    "vcredist": {
        "label": "Visual C++ 2015–2022 Redistributable (x64 + x86)",
        "filename": "vc_redist.x64.exe + vc_redist.x86.exe",
        "download_ps": (
            "Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile (Join-Path $OutDir 'vc_redist.x64.exe') -UseBasicParsing\n"
            "Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x86.exe' -OutFile (Join-Path $OutDir 'vc_redist.x86.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$RebootNeeded = $false\n"
            "foreach ($Arch in @('x64', 'x86')) {\n"
            "    $Pkg = Join-Path '{share}' \"vc_redist.$Arch.exe\"\n"
            "    if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "    $Proc = Start-Process -FilePath $Pkg -ArgumentList '/install /quiet /norestart' -Wait -PassThru\n"
            "    if ($Proc.ExitCode -eq 3010) { $RebootNeeded = $true }\n"
            "    elseif ($Proc.ExitCode -notin 0, 1638) { throw \"Instalace VC++ ($Arch) selhala s kódem $($Proc.ExitCode)\" }\n"
            "}\n"
            "if ($RebootNeeded) { Write-Warning '[REBOOT] Vyžaduje restart serveru.' } else { Write-Host '[OK] Visual C++ aktualizován z offline úložiště.' }"
        ),
        "oneliner": (
            "@('x64','x86')|%{ Start-Process \"{share}\\vc_redist.$_.exe\" '/install /quiet /norestart' -Wait }"
        ),
    },
    "python": {
        "label": "Python 3 (64-bit EXE)",
        "filename": "Python-Latest-amd64.exe",
        "download_ps": (
            "$Page = Invoke-WebRequest -Uri 'https://www.python.org/downloads/windows/' -UseBasicParsing\n"
            "$Url = [regex]::Match($Page.Content, 'https://www\\.python\\.org/ftp/python/3\\.\\d+\\.\\d+/python-3\\.\\d+\\.\\d+-amd64\\.exe').Value\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'Python-Latest-amd64.exe') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'Python-Latest-amd64.exe'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "$Proc = Start-Process -FilePath $Pkg -ArgumentList '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0' -Wait -PassThru\n"
            "if ($Proc.ExitCode -ne 0) { throw \"Instalace Pythonu selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Python aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "Start-Process '{share}\\Python-Latest-amd64.exe' '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0' -Wait"
        ),
    },
    "nodejs": {
        "label": "Node.js LTS (64-bit MSI)",
        "filename": "NodeJS-LTS-x64.msi",
        "download_ps": (
            "$V = ((Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json') | Where-Object { $_.lts -ne $false } | Select-Object -First 1).version\n"
            "Invoke-WebRequest -Uri \"https://nodejs.org/dist/$V/node-$V-x64.msi\" -OutFile (Join-Path $OutDir 'NodeJS-LTS-x64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'NodeJS-LTS-x64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace Node.js selhala s kódem $($Proc.ExitCode)\" }\n"
            "Write-Host '[OK] Node.js aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\NodeJS-LTS-x64.msi'; Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait"
        ),
    },
    "openssh": {
        "label": "Win32-OpenSSH (64-bit MSI)",
        "filename": "OpenSSH-Win64.msi",
        "download_ps": (
            "$Rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases/latest' -Headers @{'User-Agent'='Mitigace'}\n"
            "$Url = ($Rel.assets | Where-Object { $_.name -match 'OpenSSH-Win64.*\\.msi$' } | Select-Object -First 1).browser_download_url\n"
            "Invoke-WebRequest -Uri $Url -OutFile (Join-Path $OutDir 'OpenSSH-Win64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'OpenSSH-Win64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "$Proc = Start-Process msiexec.exe -ArgumentList \"/i `\"$Pkg`\" /qn /norestart\" -Wait -PassThru\n"
            "if ($Proc.ExitCode -notin 0, 3010) { throw \"Instalace OpenSSH selhala s kódem $($Proc.ExitCode)\" }\n"
            "if (Get-Service sshd -ErrorAction SilentlyContinue) { Restart-Service sshd -Force }\n"
            "Write-Host '[OK] OpenSSH aktualizován z offline úložiště.'"
        ),
        "oneliner": (
            "$p='{share}\\OpenSSH-Win64.msi'; Start-Process msiexec \"/i `\"$p`\" /qn /norestart\" -Wait; Restart-Service sshd -Force -ea 0"
        ),
    },
    "java": {
        "label": "Eclipse Temurin 21 LTS (64-bit MSI)",
        "filename": "Temurin21-x64.msi",
        "download_ps": (
            "Invoke-WebRequest -Uri 'https://api.adoptium.net/v3/installer/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse' "
            "-OutFile (Join-Path $OutDir 'Temurin21-x64.msi') -UseBasicParsing"
        ),
        "install_ps": (
            "$Pkg = Join-Path '{share}' 'Temurin21-x64.msi'\n"
            "if (-not (Test-Path -LiteralPath $Pkg)) { throw \"Chybí offline balíček: $Pkg\" }\n"
            "Write-Host \"[INFO] Offline balíček připraven: $Pkg\"\n"
            "Write-Host \"[ACTION] Po ověření kompatibility spusť: msiexec /i `\"$Pkg`\" ADDLOCAL=FeatureMain,FeatureEnvironment,FeatureJarFileRunWith,FeatureJavaHome /qn /norestart\""
        ),
        "oneliner": "",
    },
}


def get_offline_override(rule_id: str, offline_share: str) -> Optional[Tuple[str, str]]:
    """Return (install_script, oneliner) for Offline/DMZ mode if the rule uses a downloadable package."""
    pkg = OFFLINE_PACKAGES.get(rule_id)
    if not pkg or not offline_share:
        return None
    clean_share = offline_share.strip().rstrip("\\/")
    safe_share = clean_share.replace("'", "''")
    return (
        pkg["install_ps"].replace("{share}", safe_share),
        pkg["oneliner"].replace("{share}", safe_share),
    )


def build_downloader_script(rule_ids: List[str], offline_share: str) -> Tuple[str, List[Dict[str, str]]]:
    """Generate a single download_packages.ps1 script for an internet-connected admin PC."""
    clean_share = (offline_share or r"C:\Temp\Mitigace_Packages").strip().rstrip("\\/")
    unique_pkgs: Dict[str, Dict[str, str]] = OrderedDict()
    for rid in rule_ids:
        if rid in OFFLINE_PACKAGES and rid not in unique_pkgs:
            unique_pkgs[rid] = OFFLINE_PACKAGES[rid]

    pkg_list = [
        {"rule_id": rid, "label": info["label"], "filename": info["filename"]}
        for rid, info in unique_pkgs.items()
    ]

    if not unique_pkgs:
        script = (
            "# Pro aktuální sadu vulnerabilit nejsou potřeba žádné externí instalační balíčky.\n"
            "Write-Host '[INFO] Všechny akce v tomto reportu jsou lokální konfigurace / úklid nebo Windows KB.'\n"
        )
        return script, pkg_list

    lines = [
        "<#",
        "  Offline / DMZ stahovací skript (download_packages.ps1)",
        "  Spusť tento skript na počítači S PŘÍSTUPEM NA INTERNET.",
        f"  Stažené balíčky pak zkopíruj do cílového úložiště: {clean_share}",
        f"  Počet balíčků ke stažení: {len(unique_pkgs)}",
        "#>",
        "param(",
        "    [string]$OutDir = '.\\Mitigace_Packages'",
        ")",
        "$ErrorActionPreference = 'Stop'",
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
        "New-Item -ItemType Directory -Path $OutDir -Force | Out-Null",
        "$OutDir = (Resolve-Path $OutDir).Path",
        "$Manifest = [ordered]@{}",
        "Write-Host \"=== Stahuji a ověřuji offline balíčky do: $OutDir ===\" -ForegroundColor Cyan",
        "",
    ]

    for idx, (rid, info) in enumerate(unique_pkgs.items(), start=1):
        lines.append(f"# [{idx}/{len(unique_pkgs)}] {info['label']} -> {info['filename']}")
        lines.append("try {")
        lines.append(f"    Write-Host '[{idx}/{len(unique_pkgs)}] Stahuji {info['label']}...' -ForegroundColor Yellow")
        for subline in info["download_ps"].splitlines():
            lines.append(f"    {subline}")
        lines.append(f"    $DownloadedFile = Join-Path $OutDir '{info['filename']}'")
        for check_line in build_authenticode_check_snippet("$DownloadedFile", rid).splitlines():
            lines.append(f"    {check_line}")
        lines.append(f"    $Manifest['{info['filename']}'] = $Sha256")
        lines.append(f"    Write-Host '    [OK] {info['filename']} (SHA-256 uložen)' -ForegroundColor Green")
        lines.append("} catch {")
        lines.append(f"    Write-Error \"Stažení/ověření {info['label']} selhalo: $_\"")
        lines.append("}")
        lines.append("")

    lines.append("$Manifest | ConvertTo-Json | Set-Content -Path (Join-Path $OutDir 'SHA256SUMS.json') -Encoding UTF8")
    lines.append("Write-Host '=== Hotovo! Manifest hashů uložen do SHA256SUMS.json ===' -ForegroundColor Green")
    lines.append(f"Write-Host \"Zkopíruj obsah složky $OutDir do: {clean_share}\" -ForegroundColor Cyan")
    return "\n".join(lines), pkg_list

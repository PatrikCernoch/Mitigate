# Mitigace Vulnerabilit – Windows Server

Lokální (100 % offline) webová aplikace pro rychlé zpracování Excel reportů se zranitelnostmi na Windows serverech.

## Co aplikace umí
- **Načte libovolný Excel (`.xlsx`, `.xlsm`) nebo `.csv`** a automaticky namapuje sloupce (*Hostname*, *Problém/Vulnerabilita*, *Umístění souboru*, *Závažnost*, *CVE/KB*, *Poznámka*) s možností ruční úpravy před zpracováním.
- **Rozpozná běžné vulnerability lokálními pravidly** (žádná firemní data neodcházejí ven):
  - Prohlížeče: Google Chrome, Microsoft Edge, Mozilla Firefox
  - Aplikace: 7-Zip, Notepad++, Adobe Acrobat Reader, WinRAR, PuTTY, WinSCP, Git, VLC, FileZilla, VMware Tools, SQL Server, Apache/Tomcat
  - Runtimes: Visual C++ Redistributable, .NET / ASP.NET Core, Java / OpenJDK, Python, Node.js, OpenSSH, OpenSSL, cURL
  - Windows OS & Hardening: Windows KB aktualizace, SMBv1, slabé TLS/SSL (TLS 1.0/1.1, SWEET32), WinVerifyTrust (`CVE-2013-3900`), RDP NLA, Print Spooler
  - Zastaralé instalačky v `Downloads` / `Temp` / `Desktop` (bezpečná karanténa místo zbytečné instalace)
- **Určí nutnost restartu** pro každou položku i agregovaně pro celý server (`Restart OS nutný`, `Možný restart OS`, `Restart aplikace / služby`, `Bez restartu`).
- **One-linery i plné `.ps1` skripty**: pro 21 běžných pravidel nabízí okamžitý PowerShell one-liner i kompletní deduplikovaný serverový `.ps1` skript s logováním do `C:\Temp\Mitigace\Logs\`.
- **Výstupy**: naformátovaný výstupní Excel (`.xlsx`) se 3 listy (`Přehled dle serverů`, `Detailní mitigace`, `Statistika`) + `.zip` se všemi `.ps1` skripty.

---

## Spuštění na Windows (Visual Studio Code)

### 0. Požadavky (stačí jednou)
1. **Python 3.9+** – stáhni z [python.org/downloads](https://www.python.org/downloads/) (při instalaci **zaškrtni „Add python.exe to PATH“**).
2. **Git for Windows** – stáhni z [git-scm.com](https://git-scm.com/download/win).
3. **Visual Studio Code** – stáhni z [code.visualstudio.com](https://code.visualstudio.com/).

### 1. Stažení projektu do VS Code
1. Otevři **Visual Studio Code**.
2. Otevři terminál v menu **Terminal → New Terminal** (nebo klávesová zkratka `` Ctrl+` ``).
3. Naklonuj repozitář a otevři složku:
   ```powershell
   cd C:\
   mkdir Projects -Force
   cd C:\Projects
   git clone https://github.com/PatrikCernoch/Mitigate.git
   ```
4. Ve VS Code klikni na **File → Open Folder...** a vyber složku `C:\Projects\Mitigate`.

### 2. Nejrychlejší spuštění (1 příkaz)
V terminálu ve VS Code (`` Ctrl+` ``) spusť připravený skript:
```powershell
.\start.bat
```
- Při prvním spuštění automaticky vytvoří `.venv`, nainstaluje knihovny z `requirements.txt`, spustí server a otevře prohlížeč na **http://127.0.0.1:8000**.
- Příště už spouští aplikaci okamžitě (můžeš na `start.bat` i jen dvakrát kliknout v Průzkumníku).
- Aplikaci ukončíš v terminálu stiskem **`Ctrl+C`**.

### 3. Ruční spuštění v terminálu VS Code (alternativa)
Pokud nechceš používat `start.bat`, můžeš spustit ručně:
```powershell
# 1. Vytvoření virtuálního prostředí (jen poprvé)
python -m venv .venv

# 2. Instalace knihoven (jen poprvé)
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. Spuštění aplikace
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
Pak otevři v prohlížeči **http://127.0.0.1:8000**.

> **Poznámka k firemní síti / ExecutionPolicy:**
> - Příkazy výše volají přímo `.exe` uvnitř `.venv\Scripts\`, takže **nevyžadují** `Activate.ps1` a neobchází se žádná PowerShell ExecutionPolicy.
> - Instalace knihoven (`pip install`) potřebuje připojení k internetu jen napoprvé. Samotná aplikace pak běží **100 % offline**.

### 4. Stažení aktualizací z GitHubu
Když v repozitáři přibudou změny, v terminálu VS Code stačí:
```powershell
git pull
```

---

## Spuštění na macOS / Linux
```bash
chmod +x start.sh
./start.sh
```
Poté otevři v prohlížeči **http://127.0.0.1:8000**.

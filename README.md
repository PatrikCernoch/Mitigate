# Mitigace Vulnerabilit – Windows Server

Lokální (**100 % offline**) webová aplikace pro rychlé zpracování Excel/CSV reportů ze skenerů zranitelností (Nessus, Tenable, Qualys aj.) pro Windows Server. Převádí surová data na jasný plán mitigací po vlnách, PowerShell skripty, one-linery a hotové Excel výstupy pro zákazníka i interní tým.

> Kompletní uživatelský postup krok za krokem najdeš v souboru **[MANUAL.md](MANUAL.md)**.

---

## Hlavní funkce
- **100 % lokální zpracování + CZ / EN rozhraní**: Žádná firemní data neodcházejí do cloudu. Celý web má v hlavičce přepínač jazyka **CZ | EN** (ukládá se v prohlížeči).
- **Chytrý import & automatické čištění dat (QoL)**:
  - Podporuje `.xlsx`, `.xlsm` a `.csv` s automatickým mapováním sloupců (i s ruční úpravou a výběrem listu).
  - Pokud v reportu chybí `Hostname`, automaticky ho vytáhne z `DNS Name` / `FQDN` / `IP` / UNC cesty.
  - Sjednocuje FQDN na krátký hostname (`srv01.corp.local` → `SRV01`), aby nevznikaly duplicity serverů.
  - Automaticky extrahuje Windows cesty (`C:\Program Files\...`) z textu `Plugin Output`.
- **36 lokálních pravidel + vlastní pravidla**:
  - Prohlížeče: Google Chrome, Microsoft Edge, Mozilla Firefox
  - Aplikace & nástroje: 7-Zip, Notepad++, Adobe Acrobat Reader, WinRAR, PuTTY, WinSCP, Git, VLC, FileZilla, VMware Tools, Visual Studio, VS Code, Wireshark, Citrix Workspace, SQL Server, SSMS, Apache/Tomcat
  - Runtimes & knihovny: .NET / ASP.NET Core, Java / OpenJDK, Visual C++ Redistributable, Python, Node.js, SQL Server ODBC/OLE DB Driver, OpenSSH, OpenSSL, cURL
  - Windows OS & Hardening: Windows KB aktualizace, SMBv1, slabé TLS/SSL (TLS 1.0/1.1, SWEET32), WinVerifyTrust (`CVE-2013-3900`), RDP NLA, Print Spooler, Windows Defender
  - Úklid: Zastaralé instalačky v `Downloads` / `Temp` / `Desktop` (bezpečná karanténa místo instalace)
  - Vlastní pravidla lze přidávat přímo v UI (ukládají se lokálně do `app/custom_rules.json`).
- **Rozložení na vlny mitigací (Remediation Waves)**:
  - Filtruje přímo na úrovni jednotlivých vulnerabilit / akcí:
    - **Vlna 1: Bez restartu OS** (`NONE` / `APP_RESTART`)
    - **Vlna 2: Restart OS** (`OS_REBOOT` / `OS_REBOOT_POSSIBLE`)
    - **Vlna 3: Manuální inspekce** (nerozpoznané nálezy)
- **Filtr vulnerabilit (vyškrtávání mimo rozsah)**:
  - Jedním kliknutím vyškrtneš produkty, které se u zákazníka nedělají (např. `Python`, `Java`, `Visual Studio`). Vyškrtnuté položky okamžitě zmizí z vln, serverů, skriptů i ze všech Excel/ZIP exportů.
- **Offline / DMZ režim (servery bez internetu)**:
  - Přepne skripty na interní UNC share (např. `\\fileserver\mitigace`) a vygeneruje `00_download_packages.ps1` pro hromadné stažení instalaček na PC s internetem.
- **Interaktivní checklist + reference**:
  - Odškrtávání splněných akcí, stav serveru a poznámky (ukládají se v `localStorage` a propisují se do Excel exportů).
  - Přímé odkazy na oficiální zdroje (výrobce, Microsoft Update Catalog pro KB, NVD pro CVE).
- **Exporty**:
  1. **Výstup pro zákazníka (`EN .xlsx`)** – přesně 3 listy: `Report` (17 sloupců), `Remediation Summary` (7 fixních bucketů + 18 sloupců detailu), `Product Breakdown` (automatická detekce produktu/vlastníka z cest v `Plugin Output`). Vždy 100 % v angličtině.
  2. **Interní Excel (`.xlsx`)** – 3 listy (`Přehled dle serverů` / `Server Overview`, `Detailní mitigace` / `Detailed Mitigations`, `Statistika` / `Statistics`) v jazyce podle zvoleného přepínače CZ/EN.
  3. **PowerShell skripty (`.zip`)** – deduplikovaný `.ps1` pro každý server (UTF-8 s BOM pro PowerShell 5.1, logování přes `Start-Transcript` do `C:\Temp\Mitigace\Logs\`) + případně `00_download_packages.ps1`.

---

## Spuštění na Windows (Visual Studio Code)

### 0. Požadavky (stačí jednou)
1. **Python 3.9+** – stáhni z [python.org/downloads](https://www.python.org/downloads/) (při instalaci **zaškrtni „Add python.exe to PATH“**).
2. **Git for Windows** – stáhni z [git-scm.com](https://git-scm.com/download/win).
3. **Visual Studio Code** – stáhni z [code.visualstudio.com](https://code.visualstudio.com/).

### 1. Stažení projektu do VS Code
1. Otevři **Visual Studio Code**.
2. Otevři terminál (**Terminal → New Terminal** nebo `` Ctrl+` ``).
3. Naklonuj repozitář:
   ```powershell
   cd C:\
   mkdir Projects -Force
   cd C:\Projects
   git clone https://github.com/PatrikCernoch/Mitigate.git
   ```
4. Ve VS Code otevři složku **File → Open Folder...** → `C:\Projects\Mitigate`.

### 2. Nejrychlejší spuštění (1 příkaz)
```powershell
.\start.bat
```
- Při prvním spuštění vytvoří `.venv`, nainstaluje závislosti, spustí server a otevře **http://127.0.0.1:8000**.
- Aplikaci ukončíš v terminálu stiskem **`Ctrl+C`**.

### 3. Ruční spuštění (alternativa)
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

> **Poznámka k firemní síti / ExecutionPolicy:** Příkazy volají přímo `.exe` v `.venv\Scripts\`, takže nevyžadují `Activate.ps1`. Internet je potřeba jen při prvním `pip install`.

### 4. Stažení aktualizací z GitHubu
```powershell
git pull
```

---

## Spuštění na macOS / Linux
```bash
chmod +x start.sh
./start.sh
```
Otevři v prohlížeči **http://127.0.0.1:8000**.

---

## Struktura projektu
```text
Mitigace/
├── app/
│   ├── main.py              # FastAPI backend & API endpointy
│   ├── engine.py            # Pravidlový engine, deduplikace, CVE/KB/reference
│   ├── excel_io.py          # Parser Excel/CSV, QoL čištění, interní Excel & ZIP export
│   ├── customer_export.py   # Zákaznický 3listový EN Excel (Report / Summary / Breakdown)
│   ├── offline_mode.py      # Offline/DMZ balíčky a generátor 00_download_packages.ps1
│   ├── models.py            # Datové modely
│   ├── rules_data.json      # Katalog 36 lokálních pravidel
│   └── static/index.html    # Webové rozhraní (CZ/EN, vlny, filtr, checklist)
├── tests/test_app.py        # Automatické testy (pytest)
├── examples/                # Vzorový Excel report
├── start.bat / start.sh     # Spouštěcí skripty (Windows / macOS & Linux)
├── MANUAL.md                # Uživatelský manuál krok za krokem
└── requirements.txt         # Python závislosti
```

## Spuštění testů
```bash
# macOS / Linux
./.venv/bin/python -m pytest -v tests/test_app.py

# Windows
.\.venv\Scripts\python.exe -m pytest -v tests\test_app.py
```

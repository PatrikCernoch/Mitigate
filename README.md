# Mitigace Vulnerabilit – Windows Server (`v3.0`)

Lokální (**100 % offline**) platforma pro kompletní řízení remediačních kampaní na Windows Serverech: od importu skenu přes matematickou prioritizaci rizika (**CISA KEV + EPSS Pareto**), plánování servisních oken (**CAB / RFC + `.ics`**), kryptograficky ověřené PowerShell skripty a WinRM orchestrátor až po zpětnou verifikaci (**Verify JSON**), porovnání skenů v čase (**SQLite Diff & SLA**) a manažerský **Executive PDF/HTML report**.

> Kompletní uživatelský postup krok za krokem najdeš v souboru **[MANUAL.md](MANUAL.md)**.
> *(Zálohy předchozích verzí: `v1-backup` / tag `v1.0` a lokální `backups/mitigace_v2_backup.zip`.)*

---

## Hlavní pilíře `v3.0`
- **1. Paměť kampaní, Diff skenů a SLA (SQLite)**:
  - Model **Zákazník → Kampaň → Sken** v lokální databázi `app/data/mitigace.db` (stdlib `sqlite3`, žádné nové závislosti). Všechny skeny, stavy, poznámky i vyškrtnuté produkty přežijí restart.
  - **Automatický Diff mezi skeny**: *Opraveno / Nové / Přetrvává / Znovu otevřeno* + výpočet stáří nálezů a hlídání **SLA** (15 / 30 / 60 / 90 dní).
- **2. Rizikový engine & Pareto „Top Fixes“ (Offline CISA KEV + FIRST EPSS)**:
  - Vestavěný offline katalog [kev_epss_seed.json](app/data/kev_epss_seed.json) + možnost kdykoliv offline dohrát čerstvý CISA KEV `.json` nebo EPSS `.csv`.
  - Spočítá skóre každé akce a ukáže **Pareto pohled**: *„Top 5 akcí odstraní X % celkového rizika (Y z nich bez restartu OS).“*
- **3. Produkční bezpečnost & Guardrails**:
  - Každý stahovaný i offline instalátor před spuštěním ověřuje digitální podpis (`Get-AuthenticodeSignature` + očekávaný vydavatel) a loguje `SHA-256` (`00_download_packages.ps1` ukládá `SHA256SUMS.json`).
  - Každý serverový skript podporuje **`-WhatIf` (dry-run)**, **`-VerifyOnly`**, **pre-flight kontroly** (volné místo na `C:`, pending reboot, běžící kritické služby) a ukládá **rollback snapshot** původních verzí (`*_rollback.json`).
  - Bezpečnostní guardrails blokují nebezpečné příkazy (`Restart-Computer`, `iex`, `DownloadString`, mazání systémových složek) i neplatné regexy; volání Ollamy běží neblokujícím způsobem.
- **4. Uzavřená smyčka: `Invoke-Campaign.ps1` + Verify JSON**:
  - Součástí `.zip` exportu je jump-host WinRM orchestrátor **`Invoke-Campaign.ps1`** (podporuje `-Wave`, `-ThrottleLimit`, `-WhatIf`, `-VerifyOnly`).
  - Výsledný `*_verify.json` nahraješ zpět do aplikace → servery se samy přepnou na ověřené *Hotovo / Čeká na servisní okno / Chyba*.
- **5. Plánovač servisních oken, HA/Cluster kolize, CAB & `.ics`**:
  - Přiřazení serverů do HA/Cluster skupin a prostředí (`DEV` / `TEST` / `PROD`) s okamžitým varováním, pokud dáš dva nody stejného clusteru do jednoho okna.
  - Jednoklikový export **CAB / RFC žádosti o změnu** (HTML připravené pro tisk do PDF) a kalendářové pozvánky **`.ics`**.
- **6. Executive Report & 3listový EN Zákaznický Excel**:
  - Tlačítko **Executive Report (PDF)** generuje manažerský report s inline SVG grafy (Pareto + trend nálezů v čase), plněním SLA a diffem.
  - Původní 3listový anglický zákaznický Excel (`Report`, `Remediation Summary`, `Product Breakdown`) zůstává 100 % zachován.
- **7. Lokální AI Agent (Ollama) s oporou v datech**:
  - Agent dostává přímo výstupy rizikového enginu, KEV nálezy, Pareto žebříček, diff oproti minulému skenu i stav SLA (včetně person `/holly` a `/bofh`).

---

## Spuštění na Windows (Visual Studio Code)

### 0. Požadavky (stačí jednou)
1. **Python 3.9+** – [python.org/downloads](https://www.python.org/downloads/) (zaškrtni **„Add python.exe to PATH“**).
2. **Git for Windows** – [git-scm.com](https://git-scm.com/download/win).
3. **Visual Studio Code** – [code.visualstudio.com](https://code.visualstudio.com/).
4. *(Volitelné pro lokální AI)* **Ollama** – [ollama.com/download](https://ollama.com/download) + v terminálu `ollama pull qwen2.5-coder:7b` *(na slabší notebook s 8 GB RAM `qwen2.5-coder:3b` nebo `1.5b`; kompletní srovnání modelů viz [MANUAL.md](MANUAL.md#5-lokální-ai-agent--generování-skriptů-ollama--100--offline))*.

### 1. Stažení projektu do VS Code
```powershell
cd C:\
mkdir Projects -Force
cd C:\Projects
git clone https://github.com/PatrikCernoch/Mitigate.git
```
Ve VS Code otevři složku **File → Open Folder...** → `C:\Projects\Mitigate`.

### 2. Spuštění (1 příkaz v terminálu VS Code)
```powershell
.\start.bat
```
Otevře **http://127.0.0.1:8000**. Ukončíš přes **`Ctrl+C`**.

### 3. Aktualizace z GitHubu
```powershell
git pull
.\start.bat
```

---

## Spuštění na macOS / Linux
```bash
chmod +x start.sh
./start.sh
```
Otevři **http://127.0.0.1:8000**.

---

## Struktura projektu
```text
Mitigace/
├── app/
│   ├── main.py              # FastAPI backend & API endpointy (včetně AI / exportů)
│   ├── engine.py            # Pravidlový engine, deduplikace, auto-učení, reference
│   ├── excel_io.py          # Parser Excel/CSV, Windows Server filtr, QoL, interní export
│   ├── customer_export.py   # Zákaznický 3listový EN Excel (nativní tabulky, pruhy, filtry)
│   ├── offline_mode.py      # Offline/DMZ balíčky a generátor 00_download_packages.ps1
│   ├── ollama_ai.py         # 100 % lokální Ollama integrace (AI Agent + generátor skriptů)
│   ├── models.py            # Datové modely
│   ├── rules_data.json      # Katalog 36 lokálních pravidel
│   └── static/
│       ├── index.html       # Webové rozhraní v2.1
│       └── styles.css       # Ostrý enterprise design systém (Dark / Light)
├── tests/test_app.py        # Automatické testy (pytest)
├── examples/                # Vzorový Excel report
├── start.bat / start.sh     # Spouštěcí skripty (Windows / macOS & Linux)
├── MANUAL.md                # Uživatelský manuál krok za krokem
└── requirements.txt         # Python závislosti
```

## Spuštění testů
```bash
# macOS / Linux
./.venv/bin/python -m pytest -v tests/

# Windows
.\.venv\Scripts\python.exe -m pytest -v tests\
```

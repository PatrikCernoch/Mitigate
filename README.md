# Mitigace Vulnerabilit – Windows Server (`v2.1`)

Lokální (**100 % offline**) webová aplikace pro rychlé zpracování Excel/CSV reportů ze skenerů zranitelností (Nessus, Tenable, Qualys aj.) pro Windows Server. Převádí surová data na jasný plán mitigací po vlnách, PowerShell skripty, one-linery, hotové Excel výstupy pro zákazníka i lokálního AI asistenta přes **Ollama**.

> Kompletní uživatelský postup krok za krokem najdeš v souboru **[MANUAL.md](MANUAL.md)**.
> *(Stabilní původní verze 1.0 je zálohovaná v git větvi `v1-backup` a tagu `v1.0`.)*

---

## Hlavní funkce (`v2.1`)
- **Čisté technické UI (Dark / Light režim + CZ / EN)**: Ostrý enterprise design bez vizuálního šumu, přepínač jazyka **CZ | EN** a přepínač světlého/tmavého motivu v hlavičce. Žádná firemní data neodcházejí do cloudu.
- **Chytrý import, Windows Server filtr & automatické čištění dat**:
  - Podporuje `.xlsx`, `.xlsm` a `.csv` s automatickým mapováním sloupců a výběrem listu.
  - **Pouze Windows Servery** (zapnuto ve výchozím stavu): automaticky odfiltruje Linux, macOS, ESXi, síťové prvky a klientské stanice Windows 10/11.
  - Automaticky doplní chybějící `Hostname` z `DNS Name` / `FQDN` / `IP` / UNC cesty, sjednotí FQDN na krátký název a vytáhne Windows cesty z `Plugin Output`.
- **36 lokálních pravidel + automatické učení**:
  - Prohlížeče, běžné utility, vývojářské nástroje, runtimes (.NET, Java, VC++, Python, Node.js), SQL Server/SSMS/Driver, Windows KB aktualizace, hardening (SMBv1, TLS 1.0/1.1, WinVerifyTrust, RDP NLA, Print Spooler) i úklid starých instalaček.
  - **Auto-učení**: neznámé vulnerability z nahraného Excelu se automaticky ukládají bez duplicit do `app/custom_rules.json` (v záložce *Pravidla* je lze upravovat i mazat).
- **100 % lokální AI přes Ollama (volitelné)**:
  - **AI Agent (boční panel)**: pomáhá s plánováním vln, servisních oken, vyhodnocením rizik a PowerShell postupy nad aktuálně nahraným reportem.
  - **Doplnění skriptu u neznámé vulnerability**: tlačítko *Zeptat se AI* navrhne typ restartu, postup a PowerShell skript (s automatickou anonymizací IP a `C:\Users\<USER>\...`, nikdy neposílá hostname ani zákazníka) a uloží ho do lokálních pravidel.
- **Vlny mitigací & vyškrtávání mimo rozsah**:
  - Filtrování na úrovni jednotlivých vulnerabilit: **Vlna 1 (Bez restartu OS)**, **Vlna 2 (Restart OS)**, **Vlna 3 (Manuální inspekce)**.
  - **Filtr vulnerabilit**: jedním klikem vyškrtneš položky, které se nedělají (např. `Python`, `Java`) — zmizí z vln, serverů, skriptů i ze všech Excel/ZIP exportů.
- **Offline / DMZ režim**:
  - Přepne skripty na interní UNC share (např. `\\fileserver\mitigace`) a vygeneruje `00_download_packages.ps1`.
- **Exporty**:
  1. **Výstup pro zákazníka (`EN .xlsx`)** – 3 listy (`Report`, `Remediation Summary`, `Product Breakdown`) s nativními Excel tabulkami, pruhováním, filtry a automatickou detekcí produktu/vlastníka z cest. Vždy 100 % anglicky.
  2. **Interní Excel (`.xlsx`)** – 3 listy v jazyce podle přepínače `CZ | EN` včetně stavů a poznámek z checklistu.
  3. **PowerShell skripty (`.zip`)** – deduplikovaný `.ps1` pro každý server (UTF-8 s BOM, logování do `C:\Temp\Mitigace\Logs\`).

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
./.venv/bin/python -m pytest -v tests/test_app.py

# Windows
.\.venv\Scripts\python.exe -m pytest -v tests\test_app.py
```

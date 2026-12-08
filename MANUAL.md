# Uživatelský manuál – Mitigace Vulnerabilit (`v2.1`)

Tento návod tě provede kompletním postupem od nahrání reportu ze skeneru přes plánování po vlnách a práci s lokálním AI agentem až po předání Excelu zákazníkovi a spuštění `.ps1` skriptů na Windows serverech.

---

## 1. Spuštění, jazyk a vzhled
1. Spusť aplikaci přes `.\start.bat` (Windows) nebo `./start.sh` (macOS/Linux).
2. Otevři v prohlížeči **http://127.0.0.1:8000**.
3. V horní liště můžeš kdykoliv přepnout:
   - **CZ | EN** – přepne celé webové rozhraní i jazyk **Interního Excelu** (zákaznický Excel je vždy 100 % v angličtině).
   - **Ikona slunce / měsíce** – přepne **Tmavý / Světlý režim** (světlý režim se skvěle hodí pro sdílení obrazovky nebo prezentaci před zákazníkem).
   - **AI Agent** – otevře pravý boční panel lokálního AI asistenta (přes Ollama).

---

## 2. Krok 1 – Nahrání reportu
1. Přetáhni Excel (`.xlsx`, `.xlsm`) nebo `.csv` do upload pole, nebo klikni pro výběr.
2. Pro rychlé vyzkoušení můžeš kliknout na **Vyzkoušet rovnou na vzorovém Excelu**.

---

## 3. Krok 2 – Kontrola sloupců a Windows Server filtr
1. Aplikace automaticky namapuje sloupce (`Hostname`, `Problém / Plugin name`, `Umístění souboru / Plugin Output`, `Závažnost`, `CVE`, `Poznámka`).
2. Pokud má Excel více listů, vyber správný list v poli **List v Excelu**.
3. **Pouze Windows Servery** (zaškrtnuto ve výchozím stavu): automaticky odfiltruje Linux, Ubuntu, RHEL, ESXi, síťové prvky a klientské stanice Windows 10/11. Pokud chceš zpracovat vše bez filtru, volbu odškrtni.
4. Klikni na **Vygenerovat řešení a skripty**.

### Automatické čištění dat & auto-učení na pozadí
- **Chybějící Hostname**: doplní se z `DNS Name`, `FQDN`, `IP` nebo UNC cesty.
- **FQDN sjednocení**: `srv01.firma.local` a `SRV01` se sloučí pod jeden server.
- **Cesty z textu**: Windows cesty z `Plugin Output` se vytáhnou automaticky.
- **Auto-učení pravidel**: neznámé vulnerability z reportu se automaticky uloží do lokálního `app/custom_rules.json` (bez duplicit), takže příště už se rozpoznají samy.

---

## 4. Krok 3 – Plán mitigací

Při vstupu na Krok 3 jsou všechny servery sbalené pro maximální přehlednost (v horní liště máš tlačítka **Rozbalit vše / Sbalit vše** a živý **Celkový postup**).

### A) Rozložení na vlny (4-sloupcový pás)
Filtrování funguje **na úrovni jednotlivých vulnerabilit**, ne jen celých serverů:
- **Všechny servery** – vše z reportu.
- **Vlna 1: Bez restartu OS** – u serverů zobrazí **jen** vulnerability, které opravíš hned bez restartu Windows (`NONE` / `APP_RESTART`), včetně odpovídajícího vyfiltrovaného PowerShell skriptu.
- **Vlna 2: Restart OS** – zobrazí **jen** vulnerability vyžadující nebo potenciálně vyžadující restart OS do servisního okna (`OS_REBOOT` / `OS_REBOOT_POSSIBLE`).
- **Vlna 3: Manuální inspekce** – zobrazí **jen** nerozpoznané položky k ruční kontrole.

### B) Filtr vulnerabilit (sbalitelná lišta pod vlnami)
Rozklikni lištu **Filtr vulnerabilit**:
- Kliknutím na libovolný produkt (např. `Python`, `Oracle Java`, `Visual Studio`) ho vyškrtneš.
- Vyškrtnuté položky okamžitě zmizí z vln, seznamu serverů, skriptů **i ze všech exportů** (Zákaznický Excel, Interní Excel i `.zip`).

### C) Offline / DMZ režim (sbalitelná lišta)
Pro servery bez přístupu na internet rozklikni **Offline / DMZ režim**:
1. Zaškrtni přepínač, zadej cestu k internímu share (např. `\\fileserver\mitigace`) a klikni na **Přegenerovat skripty**.
2. Stáhni **00_download_packages.ps1** a spusť ho na stanici s internetem – stáhne potřebné instalačky.
3. Zkopíruj je na cílový share; serverové `.ps1` skripty už instalují lokálně bez internetu.

### D) Interaktivní checklist a poznámky
Po rozkliknutí serveru můžeš nastavovat **Stav** (`Čeká`, `Rozpracováno`, `Hotovo`, `Čeká na servisní okno`, `False Positive / Výjimka`), dopisovat **Poznámku** a odškrtávat jednotlivé akce. Vše se ukládá v prohlížeči a automaticky propisuje do Excel exportů.

---

## 5. Lokální AI Agent & generování skriptů (Ollama – 100 % offline)

### Nastavení Ollamy (stačí jednou)
1. Nainstaluj **Ollama** z [ollama.com/download](https://ollama.com/download).
2. V terminálu stáhni jeden (nebo více) lokálních modelů podle výkonu tvého počítače. V aplikaci si pak mezi staženými modely můžeš kdykoliv přepínat v roletce.

### Srovnání lokálních modelů (od nejslabších PC po nejvýkonnější)

| Model (příkaz ke stažení) | Velikost / RAM | Rychlost na CPU (bez GPU) | Síla na PowerShell skripty | Plánování & čeština | Pro koho je nejlepší |
|---|---|---|---|---|---|
| **`qwen2.5-coder:1.5b`** (`ollama pull qwen2.5-coder:1.5b`) | ~1 GB / stačí **8 GB RAM** | Velmi rychlý | Základní (jednoduché příkazy, nutné vždy zkontrolovat) | Základní (lepší v EN) | Starší firemní notebook bez GPU, jen na rychlé nástřely. |
| **`qwen2.5-coder:3b`** (`ollama pull qwen2.5-coder:3b`) | ~2 GB / **8–16 GB RAM** | Rychlý | Dobrá (zvládá MSI/EXE silent switche i základní PS) | Slušná (CZ i EN) | **Nejlepší volba pro běžný pracovní notebook bez GPU.** |
| **`llama3.2:3b`** (`ollama pull llama3.2:3b`) | ~2 GB / **8–16 GB RAM** | Rychlý | Střední (slabší na složitější PowerShell než Qwen Coder) | Dobrá na plánování a shrnutí | Lehký model hlavně do bočního panelu **AI Agent** na plánování vln a checklisty. |
| **`qwen2.5-coder:7b`** *(doporučeno)* (`ollama pull qwen2.5-coder:7b`) | ~4,7 GB / **16 GB RAM** | Střední na CPU, bleskový na Mac M1–M4 / GPU | **Výborná** (spolehlivý PowerShell, JSON i registr příkazy) | Velmi dobrá (CZ i EN) | **Zlatý střed** – ideální pro MacBook (Apple Silicon) nebo PC s 16 GB RAM. |
| **`llama3.1:8b`** (`ollama pull llama3.1:8b`) | ~4,9 GB / **16 GB RAM** | Střední na CPU, rychlý na Apple Silicon / GPU | Dobrá | **Výborná** na plánování, komunikaci a shrnutí | Skvělý jako **AI Agent** pro plánování servisních oken a vysvětlování rizik. |
| **`qwen2.5-coder:14b`** (`ollama pull qwen2.5-coder:14b`) | ~9 GB / **24–32 GB RAM** | Pomalý na CPU, velmi dobrý na 24+ GB Mac / RTX GPU | **Špičková** (komplexní skripty, edge-casy, přesné parametry) | Výborná | Výkonná pracovní stanice / Mac s 24+ GB RAM nebo dedikovanou GPU (12+ GB VRAM). |

### Praktické tipy pro výběr a kombinaci
- **Máš jen 8 GB RAM / běžný firemní Windows notebook?** Stáhni `qwen2.5-coder:3b` (pro generování skriptů) a případně `llama3.2:3b` (pro chat plánování).
- **Máš MacBook M1/M2/M3/M4 nebo PC s 16 GB RAM?** Použij **`qwen2.5-coder:7b`** — zvládne skvěle obojí (skripty i plánování v češtině).
- **Můžeš mít stažených víc modelů najednou** – v aplikaci stačí v roletce přepnout např. na `llama3.1:8b` pro plánování a na `qwen2.5-coder:7b` pro generování PowerShell skriptu.
- **Jak smazat nepotřebný model a uvolnit místo:**
  ```bash
  ollama list                  # zobrazí stažené modely
  ollama rm qwen2.5-coder:14b  # smaže konkrétní model
  ```
- **Pozor u menších modelů (`1.5b` / `3b`):** Vždy si vygenerovaný PowerShell skript před uložením a spuštěním zkontroluj (zejména URL ke stažení a silent parametry). Menší modely umí občas vymyslet neexistující parametr nebo starší odkaz.

### Zapnutí GPU akcelerace pro Intel Arc 140V (16GB) na Windows
Na firemních noteboocích s integrovanou grafikou **Intel Arc 140V (16GB)** Ollama ve výchozím nastavení iGPU přeskočí a běží na `100% CPU`. Pro trvalé zapnutí přes **Vulkan** udělej jednou toto:

1. **V PowerShellu** nastav natrvalo obě proměnné prostředí:
   ```powershell
   [Environment]::SetEnvironmentVariable("OLLAMA_VULKAN", "1", "User")
   [Environment]::SetEnvironmentVariable("OLLAMA_IGPU_ENABLE", "1", "User")
   ```
   *(Alternativně v klasickém `cmd.exe`: `setx OLLAMA_VULKAN 1` a `setx OLLAMA_IGPU_ENABLE 1`.)*
2. **Úplně restartuj Ollamu** (u hodin klikni pravým na ikonu Ollamy → **Quit**, případně `taskkill /F /IM ollama.exe /T`) a znovu ji spusť.
3. **Ověř, že běží přes GPU** — po odeslání dotazu spusť v terminálu:
   ```powershell
   ollama ps
   ```
   Ve sloupci **`PROCESSOR`** by mělo být **`100% GPU`** (v logu `ollama serve` pak `library=Vulkan ... Intel(R) Arc(TM) 140V GPU (16GB)`).
4. **Doporučené modely pro Arc 140V 16GB:** `qwen2.5-coder:7b` (skripty + plánování) a `llama3.1:8b` (AI Agent pro plánování vln).

### Jak lokální AI používat v aplikaci
1. **Boční panel `AI Agent`** (tlačítko v horní liště):
   - Zná souhrn aktuálně nahraného reportu (včetně respektování vyškrtaných položek).
   - Má 4 jednoklikové akce (*Navrhni plán vln a oken*, *Co opravit hned bez restartu*, *Nejrizikovější servery*, *Checklist před patchováním*) nebo mu můžeš psát vlastní dotazy.
2. **Doplnění skriptu u neznámé vulnerability (`Zeptat se AI`)**:
   - U každé nerozpoznané nebo auto-uložené akce (i v záložce **Pravidla**) klikni na **Zeptat se AI**.
   - Aplikace před dotazem automaticky odstraní IP adresy a uživatelská jména z cest (`C:\Users\<USER>\...`) a nikdy neposílá hostname ani název zákazníka.
   - Vygenerovaný postup a PowerShell skript si v okně zkontroluješ/upravíš a jedním klikem uložíš do `app/custom_rules.json`.

---

## 6. Exporty a předání zákazníkovi

| Tlačítko | Formát | Obsah |
|---|---|---|
| **Výstup pro zákazníka (EN .xlsx)** | Excel (vždy EN) | 3 listy s nativními Excel tabulkami, pruhováním a filtry: `Report` (17 sloupců), `Remediation Summary` (7 bucketů + detail po pluginech), `Product Breakdown` (vlastník/produkt odvozený z cest v `Plugin Output`). |
| **Interní Excel (.xlsx)** | Excel (CZ / EN) | 3 listy pro admin tým (`Přehled dle serverů` / `Server Overview`, `Detailní mitigace` / `Detailed Mitigations`, `Statistika` / `Statistics`) včetně one-linerů, referencí a stavů z checklistu. |
| **Stáhnout skripty (.zip)** | ZIP | Deduplikovaný `<hostname>_mitigace.ps1` pro každý server (UTF-8 s BOM), `README_postup.txt` a v Offline režimu `00_download_packages.ps1`. |

---

## 7. Spuštění PowerShell skriptu na Windows Serveru
1. Zkopíruj `<hostname>_mitigace.ps1` na server (např. `C:\Temp\`).
2. Otevři **PowerShell jako Administrátor** a spusť:
   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File C:\Temp\SRV01_mitigace.ps1
   ```
3. Log se automaticky uloží do `C:\Temp\Mitigace\Logs\`. Instalátory běží s `/norestart`, takže server se nikdy nerestartuje samovolně.

---

## 8. Správa vlastních pravidel
V záložce **Pravidla** vidíš všech 36 vestavěných pravidel i vlastní / automaticky naučená pravidla (která můžeš kdykoliv jedním kliknutím smazat tlačítkem **Smazat** nebo doplnit přes lokální AI).

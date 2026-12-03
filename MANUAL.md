# Uživatelský manuál – Mitigace Vulnerabilit

Tento návod tě provede kompletním pracovním postupem od nahrání reportu ze skeneru až po předání výsledků zákazníkovi a spuštění opravných skriptů na Windows serverech.

---

## 1. Spuštění a volba jazyka
1. Spusť aplikaci přes `.\start.bat` (Windows) nebo `./start.sh` (macOS/Linux).
2. Otevři v prohlížeči **http://127.0.0.1:8000**.
3. V pravém horním rohu můžeš kdykoliv přepnout jazyk celého rozhraní mezi **CZ** a **EN**.
   - **Zákaznický Excel export** je vždy 100 % v angličtině.
   - **Interní Excel export** se automaticky generuje v jazyce, který máš právě zvolený (`CZ` / `EN`).

---

## 2. Krok 1 – Nahrání reportu
1. Přetáhni Excel (`.xlsx`, `.xlsm`) nebo `.csv` ze skeneru (Nessus, Tenable, Qualys apod.) do upload zóny, nebo klikni pro výběr souboru.
2. Pokud si chceš aplikaci jen vyzkoušet, klikni na **Vyzkoušet rovnou na vzorovém Excelu**.

---

## 3. Krok 2 – Kontrola mapování sloupců
1. Aplikace automaticky rozpozná sloupce (`Hostname`, `Problém / Plugin name`, `Umístění souboru / Plugin Output`, `Závažnost`, `CVE`, `Poznámka`).
2. Pokud má Excel více listů, vyber správný list v poli **List v Excelu**.
3. Zkontroluj náhled prvních 5 řádků a klikni na **Vygenerovat řešení a skripty**.

### Co aplikace automaticky opraví na pozadí
- **Chybějící Hostname**: doplní se z `DNS Name`, `FQDN`, `IP` nebo z UNC cesty.
- **FQDN vs. krátký název**: `server01.firma.local` a `SERVER01` se sloučí pod jeden server.
- **Chybějící cesta souboru**: pokud je cesta ukrytá uvnitř textu `Plugin Output`, aplikace ji automaticky vytáhne.

---

## 4. Krok 3 – Práce s Plánem mitigací

### A) Rozložení na vlny mitigací (Remediation Waves)
Nad statistikami najdeš 4 klikatelné karty vln. Filtrování funguje **na úrovni jednotlivých vulnerabilit**, ne celých serverů:
- **Všechny servery** – kompletní seznam všech nálezů.
- **Vlna 1: Bez restartu OS** – zobrazí u serverů **jen** ty vulnerability, které lze opravit ihned bez restartu Windows (prohlížeče, 7-Zip, Notepad++, Citrix Workspace, úklid starých instalaček atd.).
- **Vlna 2: Restart OS** – zobrazí **jen** vulnerability vyžadující nebo potenciálně vyžadující restart OS (Windows KB, SMBv1, TLS hardening, .NET, SQL Server atd.) vhodné do servisního okna.
- **Vlna 3: Manuální inspekce** – zobrazí **jen** nerozpoznané položky, které vyžadují ruční ověření.

> **Tip:** Když máš vybranou např. Vlnu 1, i záložka **PowerShell skript (.ps1)** a tlačítko **Kopírovat celý skript** uvnitř serveru obsahují jen akce z této vlny!

### B) Filtr vulnerabilit (vyškrtávání mimo rozsah)
Pod vlnami je panel **Filtr vulnerabilit** s čipy všech produktů nalezených v reportu (např. `✓ Python (14)`, `✓ Oracle Java (35)`, `✓ Mozilla Firefox (22)`):
- **Kliknutím na čip** ho vyškrtneš (`✕ Python`) – položka okamžitě zmizí ze všech vln, ze seznamu serverů, ze skriptů **i ze všech exportů** (Zákaznický Excel, Interní Excel i `.zip`).
- Tlačítky **Vybrat vše / Zrušit vše** filtr kdykoliv resetuješ.

### C) Offline / DMZ režim (servery bez internetu)
Pokud servery nemají přístup na internet:
1. Zaškrtni **Offline / DMZ režim (servery bez internetu)**.
2. Zadej cestu k internímu sdílenému úložišti (např. `\\fileserver\mitigace`) a klikni na **Přegenerovat skripty**.
3. Stáhni **00_download_packages.ps1** a spusť ho na stanici s internetem – stáhne jen potřebné instalační balíčky.
4. Zkopíruj stažené balíčky na cílový UNC share.
5. Vygenerované serverové `.ps1` skripty už instalují vše lokálně ze share bez připojení k internetu.

### D) Interaktivní checklist a poznámky
Po rozkliknutí karty serveru můžeš:
- Přepnout **Stav** (`Čeká`, `Rozpracováno`, `Hotovo`, `Čeká na servisní okno`, `False Positive / Výjimka`).
- Dopsat **Poznámku** (např. datum servisního okna nebo důvod výjimky).
- Odškrtávat jednotlivé akce – když odškrtneš všechny, server se automaticky přepne do stavu **Hotovo**.
- Všechny stavy a poznámky se průběžně ukládají v prohlížeči a automaticky se propisují do Excel exportů (v zákaznickém exportu přeložené do angličtiny).

---

## 5. Exporty a předání zákazníkovi

| Tlačítko | Formát | Obsah |
|---|---|---|
| **Výstup pro zákazníka (EN .xlsx)** | Excel (vždy EN) | 3 listy přesně pro předání zákazníkovi: `Report` (17 sloupců včetně `Bucket`, `Mitigation status/notes`, `Installer link`), `Remediation Summary` (7 fixních bucketů + detail po pluginech), `Product Breakdown` (vlastník/produkt odvozený z cest v `Plugin Output`). |
| **Interní Excel (.xlsx)** | Excel (CZ / EN) | 3 listy pro admin tým: `Přehled dle serverů` / `Server Overview`, `Detailní mitigace` / `Detailed Mitigations` (včetně one-linerů a referencí), `Statistika` / `Statistics`. |
| **Stáhnout skripty (.zip)** | ZIP | Jeden deduplikovaný `<hostname>_mitigace.ps1` pro každý server (UTF-8 s BOM), `README_postup.txt` a v Offline režimu i `00_download_packages.ps1`. |

---

## 6. Spuštění PowerShell skriptu na Windows Serveru
1. Zkopíruj `<hostname>_mitigace.ps1` na cílový server (např. do `C:\Temp\`).
2. Otevři **PowerShell jako Administrátor**.
3. Spusť skript:
   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File C:\Temp\SRV01_mitigace.ps1
   ```
4. Průběh se automaticky ukládá do logu v `C:\Temp\Mitigace\Logs\`.
5. Instalátory běží s parametrem `/norestart` – server se **nikdy sám nerestartuje** bez tvého vědomí.

---

## 7. Přidání vlastního pravidla
Pokud máš ve firmě interní aplikaci, která padá do **Manuální inspekce**:
1. Přepni se v horním menu na záložku **Pravidla**.
2. Vyplň ID, název, klíčová slova (nebo část cesty souboru), typ restartu, stručný postup a PowerShell skript.
3. Klikni na **Uložit pravidlo** – uloží se lokálně do `app/custom_rules.json` a od příští analýzy se aplikuje automaticky.

# Mitigace Vulnerabilit – Windows Server

Lokální (100 % offline) webová aplikace pro rychlé zpracování Excel reportů se zranitelnostmi na Windows serverech.

## Co aplikace umí
- **Načte libovolný Excel (`.xlsx`, `.xlsm`) nebo `.csv`** a automaticky namapuje sloupce (*Hostname*, *Problém/Vulnerabilita*, *Umístění souboru*, *Závažnost*, *CVE/KB*, *Poznámka*) s možností ruční úpravy před zpracováním.
- **Rozpozná běžné vulnerability lokálními pravidly** (žádná firemní data neodcházejí ven):
  - Prohlížeče: Google Chrome, Microsoft Edge, Mozilla Firefox
  - Aplikace: 7-Zip, Notepad++, Adobe Acrobat Reader, WinRAR, PuTTY, WinSCP, Git, VLC, FileZilla, VMware Tools, SQL Server, Apache/Tomcat
  - Runtimes: Visual C++ Redistributable, .NET / ASP.NET Core, Java / OpenJDK, Python, Node.js, OpenSSH, OpenSSL, cURL
  - Windows OS & Hardening: Windows KB aktualizace, SMBv1, slabé TLS/SSL (TLS 1.0/1.1, SWEET32), WinVerifyTrust (CVE-2013-3900), RDP NLA, Print Spooler
  - Zastaralé instalačky v `Downloads` / `Temp` / `Desktop` (bezpečná karanténa místo zbytečné instalace)
- **Určí nutnost restartu** pro každou položku i agregovaně pro celý server:
  - `Restart OS nutný`
  - `Možný restart OS`
  - `Restart aplikace / služby`
  - `Bez restartu`
- **Deduplikuje akce za server**: pokud má jeden server např. 10 CVE na Google Chrome, do výsledného serverového `.ps1` skriptu se aktualizace Chrome vygeneruje pouze jednou, zatímco v detailním listu Excelu zůstane plná dohledatelnost všech řádků.
- **Výstup**:
  - Naformátovaný **výstupní Excel (`.xlsx`)** se 3 listy (`Přehled dle serverů`, `Detailní mitigace`, `Statistika`)
  - **ZIP se všemi `.ps1` skripty** (jeden skript pro každý server, s UTF-8 BOM pro Windows PowerShell 5.1 a automatickým logováním do `C:\Temp\Mitigace\Logs\`)
- **Rozšiřitelnost**: vlastní pravidla lze přidávat přímo v záložce **Katalog pravidel** (ukládají se do `app/custom_rules.json`).

## Spuštění
```bash
chmod +x start.sh
./start.sh
```
Poté otevři v prohlížeči: `http://127.0.0.1:8000`

"""Local rule-based vulnerability remediation engine."""
from __future__ import annotations

import json
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    RemediationResult,
    RestartType,
    ServerAction,
    ServerSummary,
    VulnerabilityRow,
)
from app.offline_mode import get_offline_override

BASE_DIR = Path(__file__).resolve().parent
BUILTIN_RULES_PATH = BASE_DIR / "rules_data.json"
CUSTOM_RULES_PATH = BASE_DIR / "custom_rules.json"

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
KB_PATTERN = re.compile(r"\bKB\d{6,7}\b", re.IGNORECASE)


def _extract_unique(pattern: re.Pattern, text: str) -> List[str]:
    seen = OrderedDict()
    for match in pattern.findall(text or ""):
        norm = match.upper()
        seen[norm] = True
    return list(seen.keys())


def _safe_ps_single_quoted(value: str) -> str:
    return (value or "").replace("'", "''")


def _build_references(
    static_refs: List[Dict[str, str]],
    kbs: List[str],
    cves: List[str],
    max_cves: int = 5,
) -> List[Dict[str, str]]:
    """Combine official vendor references with dynamic KB and NVD CVE links (deduplicated by URL)."""
    combined: List[Dict[str, str]] = []
    seen_urls = set()

    def _add(label: str, url: str, kind: str) -> None:
        if url and url not in seen_urls:
            seen_urls.add(url)
            combined.append({"label": label, "url": url, "kind": kind})

    for ref in static_refs or []:
        _add(ref.get("label", "Dokumentace"), ref.get("url", ""), ref.get("kind", "vendor"))

    for kb in kbs:
        kb_num = kb[2:] if kb.upper().startswith("KB") else kb
        _add(
            f"Microsoft Update Catalog ({kb})",
            f"https://www.catalog.update.microsoft.com/Search.aspx?q={kb}",
            "kb",
        )
        _add(
            f"Microsoft Support ({kb})",
            f"https://support.microsoft.com/help/{kb_num}",
            "kb",
        )

    for cve in cves[:max_cves]:
        _add(f"NVD – {cve}", f"https://nvd.nist.gov/vuln/detail/{cve}", "cve")

    return combined


class RemediationEngine:
    def __init__(
        self,
        builtin_path: Path = BUILTIN_RULES_PATH,
        custom_path: Path = CUSTOM_RULES_PATH,
    ) -> None:
        self.builtin_path = builtin_path
        self.custom_path = custom_path
        self.rules: List[Dict[str, Any]] = []
        self.reload_rules()

    def reload_rules(self) -> None:
        rules: List[Dict[str, Any]] = []
        if self.builtin_path.exists():
            with self.builtin_path.open("r", encoding="utf-8") as fh:
                for item in json.load(fh):
                    item["_source"] = "builtin"
                    rules.append(item)
        if self.custom_path.exists():
            with self.custom_path.open("r", encoding="utf-8") as fh:
                for item in json.load(fh):
                    item["_source"] = "custom"
                    rules.append(item)
        rules.sort(key=lambda r: int(r.get("priority", 50)), reverse=True)
        self.rules = rules

    def add_custom_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        custom_rules: List[Dict[str, Any]] = []
        if self.custom_path.exists():
            with self.custom_path.open("r", encoding="utf-8") as fh:
                custom_rules = json.load(fh)

        clean_rule = {
            "id": rule["id"].strip(),
            "name": rule["name"].strip(),
            "category": rule.get("category", "Aplikace").strip(),
            "priority": int(rule.get("priority", 85)),
            "match_keywords": [k.strip() for k in rule.get("match_keywords", []) if k.strip()],
            "path_keywords": [k.strip() for k in rule.get("path_keywords", []) if k.strip()],
            "restart_type": rule.get("restart_type", "APP_RESTART"),
            "restart_detail": rule.get("restart_detail", "").strip(),
            "description": rule.get("description", "").strip(),
            "steps": [s.strip() for s in rule.get("steps", []) if isinstance(s, str) and s.strip()],
            "script_template": rule.get("script_template", "").strip(),
            "oneliner": rule.get("oneliner", "").strip(),
        }
        custom_rules = [r for r in custom_rules if r.get("id") != clean_rule["id"]]
        custom_rules.append(clean_rule)

        with self.custom_path.open("w", encoding="utf-8") as fh:
            json.dump(custom_rules, fh, ensure_ascii=False, indent=2)

        self.reload_rules()
        return clean_rule

    def delete_custom_rule(self, rule_id: str) -> bool:
        if not self.custom_path.exists():
            return False
        with self.custom_path.open("r", encoding="utf-8") as fh:
            custom_rules = json.load(fh)
        new_rules = [r for r in custom_rules if r.get("id") != rule_id]
        if len(new_rules) == len(custom_rules):
            return False
        with self.custom_path.open("w", encoding="utf-8") as fh:
            json.dump(new_rules, fh, ensure_ascii=False, indent=2)
        self.reload_rules()
        return True

    @staticmethod
    def _clean_problem_for_rule(problem: str) -> str:
        """Strip version comparisons, CVEs, and generic suffixes to form a stable rule name/keyword."""
        text = (problem or "").strip()
        # Cut at version comparison operators like "< 153.0", "<= 2.1", "prior to ..."
        text = re.split(r"\s*(?:<=?|>=?|\bprior\s+to\b|\bmultiple\s+vulnerabilities\b)", text, maxsplit=1, flags=re.IGNORECASE)[0]
        # Remove parenthesized CVEs, dates, or advisory IDs at the end
        text = re.sub(r"\s*\([^)]*(?:CVE-\d{4}|20\d{2}|CTX\d+|CPU|Windows)[^)]*\)", "", text, flags=re.IGNORECASE)
        # Remove trailing standalone version numbers (e.g. "1.2.3.4", "2.x")
        text = re.sub(r"\s+\d+(?:\.\d+|(?:\.x))+[\w\-]*\s*$", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s+", " ", text).strip(" -–—:;,")
        if len(text) < 4:
            text = (problem or "").strip()[:70]
        return text[:90]

    @staticmethod
    def _raw_lookup_ci(raw_data: Dict[str, str], keys: List[str]) -> str:
        if not raw_data:
            return ""
        lowered = {k.strip().lower(): str(v).strip() for k, v in raw_data.items() if k and v is not None}
        for key in keys:
            val = lowered.get(key.lower(), "")
            if val:
                return val
        return ""

    def learn_from_results(self, results: List[RemediationResult]) -> List[Dict[str, Any]]:
        """Auto-save unmatched vulnerabilities from an analyzed Excel into local custom_rules.json."""
        unmatched = [r for r in results if not r.matched and (r.problem or "").strip() and r.problem != "(bez popisu)"]
        if not unmatched:
            return []

        existing_ids = {r.get("id") for r in self.rules}
        custom_rules: List[Dict[str, Any]] = []
        if self.custom_path.exists():
            try:
                with self.custom_path.open("r", encoding="utf-8") as fh:
                    custom_rules = json.load(fh)
            except Exception:
                custom_rules = []

        learned: List[Dict[str, Any]] = []
        seen_in_batch: set = set()

        for res in unmatched:
            base_name = self._clean_problem_for_rule(res.problem)
            slug = re.sub(r"[^a-z0-9]+", "_", base_name.lower()).strip("_")[:42]
            if not slug:
                continue
            rule_id = f"auto_{slug}"
            if rule_id in existing_ids or rule_id in seen_in_batch:
                continue
            seen_in_batch.add(rule_id)

            # Infer restart type from raw Excel columns if present
            raw_os_reboot = self._raw_lookup_ci(res.raw_data, ["os reboot", "reboot"]).upper()
            raw_app_restart = self._raw_lookup_ci(
                res.raw_data, ["application/service restart", "app restart", "service restart"]
            ).upper()
            if raw_os_reboot == "YES":
                restart_type = RestartType.OS_REBOOT.value
                restart_detail = "Vyžaduje restart OS (převzato z Excel reportu)."
            elif raw_os_reboot == "NO" and raw_app_restart == "YES":
                restart_type = RestartType.APP_RESTART.value
                restart_detail = "Vyžaduje restart dotčené aplikace/služby (převzato z Excel reportu)."
            elif raw_os_reboot == "NO" and raw_app_restart == "NO":
                restart_type = RestartType.NONE.value
                restart_detail = "Bez nutnosti restartu OS i aplikace (převzato z Excel reportu)."
            else:
                restart_type = RestartType.OS_REBOOT_POSSIBLE.value
                restart_detail = "Automaticky uložené pravidlo – ověř požadavek na restart dle výrobce."

            raw_solution = self._raw_lookup_ci(res.raw_data, ["solution", "remediation", "řešení"])
            raw_link = self._raw_lookup_ci(res.raw_data, ["installer link", "download link", "url"])
            desc = raw_solution or f"Aktualizuj nebo ověř '{base_name}' dle doporučení výrobce."
            steps = [desc]
            if res.file_path:
                steps.append(f"Zkontroluj umístění souboru: {res.file_path}")
            steps.append("Po úpravě ověř verzi a případně doplň konkrétní instalační skript v záložce Pravidla.")

            refs: List[Dict[str, str]] = []
            if raw_link and raw_link.startswith(("http://", "https://")):
                refs.append({"label": f"{base_name} – Installer / Advisory", "url": raw_link, "kind": "vendor"})

            new_rule: Dict[str, Any] = {
                "id": rule_id,
                "name": f"{base_name} – automaticky uložené pravidlo",
                "category": "Auto-learned",
                "priority": 60,
                "auto_learned": True,
                "match_keywords": [re.escape(base_name)],
                "path_keywords": [],
                "restart_type": restart_type,
                "restart_detail": restart_detail,
                "description": desc,
                "steps": steps,
                "references": refs,
                "script_template": (
                    f"# Automaticky uložené pravidlo pro: {base_name}\n"
                    "$Path = '{file_path}'\n"
                    "if ($Path -and (Test-Path -LiteralPath $Path)) {\n"
                    "    $Item = Get-Item -LiteralPath $Path\n"
                    "    Write-Host \"[INFO] $($Item.FullName) | Verze: $($Item.VersionInfo.FileVersion)\"\n"
                    "} else {\n"
                    f"    Write-Host '[INFO] Ověř nainstalovanou verzi {base_name} v registru / Program Files.'\n"
                    "}\n"
                    f"Write-Warning '[ACTION] {desc[:140]}'"
                ),
            }
            custom_rules.append(new_rule)
            existing_ids.add(rule_id)
            learned.append({"id": rule_id, "name": base_name, "restart_type": restart_type})

        if learned:
            with self.custom_path.open("w", encoding="utf-8") as fh:
                json.dump(custom_rules, fh, ensure_ascii=False, indent=2)
            self.reload_rules()

        return learned

    def _match_rule(
        self, row: VulnerabilityRow
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        combined_text = " ".join(
            part for part in [row.problem, row.cve, row.extra_notes] if part
        )
        file_path = row.file_path or ""
        full_text = f"{combined_text} {file_path}"

        for rule in self.rules:
            path_patterns = rule.get("path_keywords") or []
            text_patterns = rule.get("match_keywords") or []
            require_path = bool(rule.get("require_path_match", False))

            path_hit = any(
                re.search(pat, file_path, re.IGNORECASE) for pat in path_patterns
            )
            text_hit = any(
                re.search(pat, full_text, re.IGNORECASE) for pat in text_patterns
            )

            if require_path:
                if path_hit:
                    return rule, "Vysoká"
                continue

            if path_hit and text_hit:
                return rule, "Vysoká"
            if path_hit or text_hit:
                confidence = "Vysoká" if int(rule.get("priority", 50)) >= 80 else "Střední"
                return rule, confidence

        return None, "Nízká (manuální kontrola)"

    def _render_template(
        self,
        template: str,
        row: VulnerabilityRow,
        cves: List[str],
        kbs: List[str],
        for_powershell: bool = False,
    ) -> str:
        raw_path = row.file_path.strip()
        file_path_val = _safe_ps_single_quoted(raw_path) if for_powershell else raw_path
        file_path_or_default = (
            file_path_val if file_path_val else "standardní instalační složce"
        )
        kb_first = kbs[0] if kbs else ""
        kb_or_latest = ", ".join(kbs) if kbs else "nejnovější kumulativní aktualizace"
        kb_or_empty = f"({', '.join(kbs)})" if kbs else ""
        cve_str = ", ".join(cves) if cves else "neuvedeno"

        replacements = {
            "{file_path}": file_path_val,
            "{file_path_or_default}": file_path_or_default,
            "{hostname}": _safe_ps_single_quoted(row.hostname) if for_powershell else row.hostname,
            "{kb_first}": kb_first,
            "{kb_or_latest}": kb_or_latest,
            "{kb_or_empty}": kb_or_empty,
            "{cves}": cve_str,
        }
        rendered = template
        for key, val in replacements.items():
            rendered = rendered.replace(key, val)
        return rendered

    def analyze_row(
        self, row: VulnerabilityRow, offline_share: Optional[str] = None
    ) -> RemediationResult:
        all_text = " ".join([row.problem, row.file_path, row.cve, row.extra_notes])
        cves = _extract_unique(CVE_PATTERN, all_text)
        kbs = _extract_unique(KB_PATTERN, all_text)

        rule, confidence = self._match_rule(row)
        if rule:
            restart_type = RestartType(rule.get("restart_type", "APP_RESTART"))
            rule_name = self._render_template(
                rule["name"], row, cves, kbs, for_powershell=False
            )
            description = self._render_template(
                rule["description"], row, cves, kbs, for_powershell=False
            )
            raw_steps = rule.get("steps") or [rule["description"]]
            steps = [
                self._render_template(s, row, cves, kbs, for_powershell=False)
                for s in raw_steps
            ]
            offline_override = (
                get_offline_override(rule["id"], offline_share)
                if offline_share
                else None
            )
            if offline_override:
                script, oneliner = offline_override
            else:
                script = self._render_template(
                    rule["script_template"], row, cves, kbs, for_powershell=True
                )
                raw_oneliner = (rule.get("oneliner") or "").strip()
                oneliner = (
                    self._render_template(
                        raw_oneliner, row, cves, kbs, for_powershell=True
                    )
                    if raw_oneliner
                    else ""
                )
            references = _build_references(rule.get("references") or [], kbs, cves)
            return RemediationResult(
                row_number=row.row_number,
                hostname=row.hostname,
                problem=row.problem,
                file_path=row.file_path,
                severity=row.severity,
                detected_cves=cves,
                detected_kbs=kbs,
                rule_id=rule["id"],
                rule_name=rule_name,
                category=rule.get("category", "Ostatní"),
                matched=True,
                confidence=confidence,
                restart_type=restart_type,
                restart_label=restart_type.label_cs,
                restart_detail=rule.get("restart_detail", restart_type.label_cs),
                description=description,
                steps=steps,
                script=script,
                oneliner=oneliner,
                references=references,
                raw_data=row.raw_data,
            )

        # Fallback for unknown vulnerabilities
        safe_path = _safe_ps_single_quoted(row.file_path.strip())
        fallback_steps = [
            f"Ověř verzi aplikace / souboru: {row.file_path or 'cesta neuvedena'}.",
            "Aktualizuj dle doporučení výrobce" + (f" ({', '.join(cves)})." if cves else "."),
            "Pokud se tato položka opakuje, přidej ji v záložce Katalog pravidel.",
        ]
        fallback_desc = f"Manuální kontrola: ověř a aktualizuj '{row.problem}'."
        fallback_script = (
            f"# Manuální kontrola – nerozpoznaná vulnerabilita: {row.problem}\n"
            f"$Path = '{safe_path}'\n"
            "if ($Path -and (Test-Path -LiteralPath $Path)) {\n"
            "    $Item = Get-Item -LiteralPath $Path\n"
            "    Write-Host \"[INFO] Soubor: $($Item.FullName)\"\n"
            "    Write-Host \"[INFO] Produkt: $($Item.VersionInfo.ProductName) | Verze: $($Item.VersionInfo.FileVersion) | Výrobce: $($Item.VersionInfo.CompanyName)\"\n"
            "} else {\n"
            "    Write-Host '[INFO] Cesta neexistuje nebo nebyla uvedena. Zkontroluj nainstalované aplikace v registru.'\n"
            "}\n"
            "Write-Warning '[MANUAL] Vyžaduje ruční ověření a aktualizaci dle výrobce.'"
        )
        restart_type = RestartType.OS_REBOOT_POSSIBLE
        return RemediationResult(
            row_number=row.row_number,
            hostname=row.hostname,
            problem=row.problem,
            file_path=row.file_path,
            severity=row.severity,
            detected_cves=cves,
            detected_kbs=kbs,
            rule_id="manual_review",
            rule_name=f"Manuální kontrola – {row.problem[:60]}",
            category="Manuální kontrola",
            matched=False,
            confidence=confidence,
            restart_type=restart_type,
            restart_label=restart_type.label_cs,
            restart_detail="Ověřit dle konkrétní opravy (restart aplikace nebo OS).",
            description=fallback_desc,
            steps=fallback_steps,
            script=fallback_script,
            references=_build_references([], kbs, cves),
            raw_data=row.raw_data,
        )

    def analyze_all(
        self,
        rows: List[VulnerabilityRow],
        offline_share: Optional[str] = None,
    ) -> Tuple[List[RemediationResult], List[ServerSummary]]:
        results = [self.analyze_row(row, offline_share=offline_share) for row in rows]
        summaries = self._build_server_summaries(results)
        return results, summaries

    def _dedup_key(self, result: RemediationResult) -> str:
        # Keep distinct scripts for path-dependent rules, distinct KBs, or manual checks
        if result.rule_id in ("stale_installer", "openssl", "curl", "manual_review"):
            return f"{result.rule_id}::{result.file_path.lower() or result.problem.lower()}"
        if result.rule_id == "windows_kb":
            kb_key = ",".join(result.detected_kbs) if result.detected_kbs else "generic"
            return f"windows_kb::{kb_key}"
        return result.rule_id

    def _build_server_summaries(
        self, results: List[RemediationResult]
    ) -> List[ServerSummary]:
        grouped: Dict[str, List[RemediationResult]] = OrderedDict()
        for res in results:
            host = res.hostname.strip() or "NEZNÁMÝ_SERVER"
            grouped.setdefault(host, []).append(res)

        summaries: List[ServerSummary] = []
        for hostname, findings in grouped.items():
            unique_actions_map: Dict[str, RemediationResult] = OrderedDict()
            grouped_by_key: Dict[str, List[RemediationResult]] = OrderedDict()
            for item in findings:
                key = self._dedup_key(item)
                if key not in unique_actions_map:
                    unique_actions_map[key] = item
                grouped_by_key.setdefault(key, []).append(item)

            # Determine worst-case restart requirement for the server
            worst_restart = RestartType.NONE
            restart_reasons: List[str] = []
            categories_seen: Dict[str, bool] = OrderedDict()
            server_actions: List[ServerAction] = []

            for key, item in unique_actions_map.items():
                related = grouped_by_key[key]
                merged_cves = list(
                    OrderedDict.fromkeys(c for r in related for c in r.detected_cves)
                )
                merged_paths = list(
                    OrderedDict.fromkeys(r.file_path for r in related if r.file_path)
                )
                merged_kbs = list(
                    OrderedDict.fromkeys(k for r in related for k in r.detected_kbs)
                )
                merged_refs = _build_references(
                    [ref for ref in item.references if ref.get("kind") == "vendor"],
                    merged_kbs,
                    merged_cves,
                )
                server_actions.append(
                    ServerAction(
                        rule_id=item.rule_id,
                        title=item.rule_name,
                        category=item.category,
                        matched=item.matched,
                        restart_type=item.restart_type,
                        restart_label=item.restart_label,
                        restart_detail=item.restart_detail,
                        steps=item.steps,
                        description=item.description,
                        script=item.script,
                        oneliner=item.oneliner,
                        references=merged_refs,
                        affected_count=len(related),
                        cves=merged_cves,
                        file_paths=merged_paths,
                    )
                )
                categories_seen[item.category] = True
                if item.restart_type.severity_rank > worst_restart.severity_rank:
                    worst_restart = item.restart_type
                if item.restart_type in (
                    RestartType.OS_REBOOT,
                    RestartType.OS_REBOOT_POSSIBLE,
                    RestartType.APP_RESTART,
                ):
                    restart_reasons.append(
                        f"{item.rule_name} ({item.restart_label})"
                    )

            action_blocks = []
            for idx, act in enumerate(server_actions, start=1):
                count_note = f" ({act.affected_count} nálezů)" if act.affected_count > 1 else ""
                header = f"{idx}) {act.title}{count_note}  [{act.restart_label}]"
                bullets = "\n".join(f"   • {step}" for step in act.steps)
                action_blocks.append(f"{header}\n{bullets}")

            combined_script = self._build_server_script(
                hostname, list(unique_actions_map.values()), worst_restart
            )

            matched_count = sum(1 for f in findings if f.matched)
            summaries.append(
                ServerSummary(
                    hostname=hostname,
                    total_findings=len(findings),
                    matched_findings=matched_count,
                    unmatched_findings=len(findings) - matched_count,
                    unique_actions_count=len(server_actions),
                    restart_type=worst_restart,
                    restart_label=worst_restart.label_cs,
                    restart_reasons=restart_reasons,
                    categories=list(categories_seen.keys()),
                    action_summary="\n\n".join(action_blocks),
                    combined_script=combined_script,
                    actions=server_actions,
                    findings=findings,
                )
            )

        return summaries

    def _build_server_script(
        self,
        hostname: str,
        actions: List[RemediationResult],
        worst_restart: RestartType,
    ) -> str:
        safe_host = _safe_ps_single_quoted(hostname)
        lines = [
            "#Requires -RunAsAdministrator",
            "<#",
            f"  Mitigační PowerShell skript pro server: {hostname}",
            f"  Počet unikátních akcí: {len(actions)}",
            f"  Požadavek na restart: {worst_restart.label_cs}",
            "  Generováno lokálně aplikací Mitigace.",
            "#>",
            "$ErrorActionPreference = 'Stop'",
            "$LogDir = 'C:\\Temp\\Mitigace\\Logs'",
            "New-Item -ItemType Directory -Path $LogDir -Force | Out-Null",
            f"$LogFile = Join-Path $LogDir ('{safe_host}_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log')",
            "Start-Transcript -Path $LogFile -Force | Out-Null",
            f"Write-Host '=== Zahájení mitigací na serveru {safe_host} ===' -ForegroundColor Cyan",
            "",
        ]

        for idx, action in enumerate(actions, start=1):
            lines.append(
                f"# -----------------------------------------------------------------"
            )
            lines.append(
                f"# Krok {idx}/{len(actions)}: {action.rule_name} [{action.restart_label}]"
            )
            lines.append(
                f"# -----------------------------------------------------------------"
            )
            lines.append("try {")
            lines.append(
                f"    Write-Host '[{idx}/{len(actions)}] {_safe_ps_single_quoted(action.rule_name)}' -ForegroundColor Yellow"
            )
            for script_line in action.script.splitlines():
                lines.append(f"    {script_line}")
            lines.append("} catch {")
            lines.append(
                f"    Write-Error \"Krok {idx} ({_safe_ps_single_quoted(action.rule_name)}) selhal: $_\""
            )
            lines.append("}")
            lines.append("")

        lines.append("Write-Host '=== Mitigace dokončeny ===' -ForegroundColor Green")
        if worst_restart == RestartType.OS_REBOOT:
            lines.append(
                "Write-Warning '[RESTART OS NUTNÝ] Tento server vyžaduje restart OS. Naplánuj restart: Restart-Computer -Force'"
            )
        elif worst_restart == RestartType.OS_REBOOT_POSSIBLE:
            lines.append(
                "Write-Warning '[MOŽNÝ RESTART OS] Zkontroluj pending reboot a případně restartuj server v servisním okně.'"
            )
        elif worst_restart == RestartType.APP_RESTART:
            lines.append(
                "Write-Host '[INFO] Restart OS není nutný (stačil restart dotčených aplikací/služeb).' -ForegroundColor Green"
            )
        else:
            lines.append(
                "Write-Host '[INFO] Bez nutnosti restartu OS i aplikací.' -ForegroundColor Green"
            )
        lines.append("Stop-Transcript | Out-Null")
        return "\n".join(lines)

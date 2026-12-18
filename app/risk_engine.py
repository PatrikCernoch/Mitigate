"""Offline Threat Intelligence (CISA KEV + FIRST EPSS) & Pareto Risk Prioritization Engine."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models import RemediationResult, RestartType, ServerSummary

BASE_DIR = Path(__file__).resolve().parent
SEED_INTEL_PATH = BASE_DIR / "data" / "kev_epss_seed.json"
CUSTOM_INTEL_PATH = BASE_DIR / "data" / "custom_intel.json"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

SEVERITY_WEIGHTS: Dict[str, float] = {
    "critical": 10.0,
    "kritická": 10.0,
    "4": 10.0,
    "high": 6.5,
    "vysoká": 6.5,
    "3": 6.5,
    "medium": 3.2,
    "střední": 3.2,
    "2": 3.2,
    "low": 1.2,
    "nízká": 1.2,
    "1": 1.2,
    "info": 0.3,
    "informational": 0.3,
    "0": 0.3,
}

EFFORT_PENALTY: Dict[RestartType, float] = {
    RestartType.NONE: 1.0,
    RestartType.APP_RESTART: 1.2,
    RestartType.OS_REBOOT_POSSIBLE: 2.1,
    RestartType.OS_REBOOT: 2.8,
}


class ThreatIntelEngine:
    def __init__(
        self,
        seed_path: Path = SEED_INTEL_PATH,
        custom_path: Path = CUSTOM_INTEL_PATH,
    ) -> None:
        self.seed_path = seed_path
        self.custom_path = custom_path
        self.catalog: Dict[str, Dict[str, Any]] = {}
        self.meta: Dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        merged: Dict[str, Dict[str, Any]] = {}
        meta: Dict[str, Any] = {"seed_count": 0, "custom_count": 0, "updated": ""}

        if self.seed_path.exists():
            try:
                data = json.loads(self.seed_path.read_text(encoding="utf-8"))
                cves = data.get("cves") or {}
                for k, v in cves.items():
                    merged[k.upper()] = dict(v)
                meta["seed_count"] = len(cves)
                meta["updated"] = (data.get("meta") or {}).get("updated", "")
            except Exception:
                pass

        if self.custom_path.exists():
            try:
                data = json.loads(self.custom_path.read_text(encoding="utf-8"))
                cves = data.get("cves") or {}
                for k, v in cves.items():
                    ku = k.upper()
                    cur = merged.get(ku, {})
                    cur.update(v)
                    merged[ku] = cur
                meta["custom_count"] = len(cves)
                if (data.get("meta") or {}).get("updated"):
                    meta["updated"] = data["meta"]["updated"]
            except Exception:
                pass

        self.catalog = merged
        self.meta = {
            **meta,
            "total_cves": len(merged),
            "kev_count": sum(1 for v in merged.values() if v.get("kev")),
        }

    def get_status(self) -> Dict[str, Any]:
        return dict(self.meta)

    def import_offline_feed(self, content: bytes, filename: str) -> Dict[str, Any]:
        """Import offline CISA KEV JSON, FIRST EPSS CSV, or custom CVE JSON."""
        text = content.decode("utf-8-sig", errors="replace").lstrip()
        existing_custom: Dict[str, Dict[str, Any]] = {}
        if self.custom_path.exists():
            try:
                existing_custom = json.loads(self.custom_path.read_text(encoding="utf-8")).get("cves") or {}
            except Exception:
                existing_custom = {}

        imported = 0
        lower = (filename or "").lower()

        if lower.endswith(".json") or text.startswith("{"):
            payload = json.loads(text)
            # Case A: Official CISA KEV JSON feed {"vulnerabilities": [{"cveID": ...}]}
            if isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
                for item in payload["vulnerabilities"]:
                    cid = str(item.get("cveID") or "").strip().upper()
                    if not CVE_RE.fullmatch(cid):
                        continue
                    entry = existing_custom.setdefault(cid, {})
                    entry["kev"] = True
                    entry["ransomware"] = str(item.get("knownRansomwareCampaignUse", "")).lower() == "known"
                    entry["name"] = str(item.get("vulnerabilityName") or entry.get("name") or "")[:140]
                    entry.setdefault("epss", 0.85)
                    imported += 1
            # Case B: Custom / Mitigace JSON {"cves": {"CVE-...": {"kev": ..., "epss": ...}}}
            elif isinstance(payload, dict) and isinstance(payload.get("cves"), dict):
                for cid_raw, info in payload["cves"].items():
                    cid = cid_raw.strip().upper()
                    if not CVE_RE.fullmatch(cid) or not isinstance(info, dict):
                        continue
                    entry = existing_custom.setdefault(cid, {})
                    if "kev" in info:
                        entry["kev"] = bool(info["kev"])
                    if "ransomware" in info:
                        entry["ransomware"] = bool(info["ransomware"])
                    if "epss" in info:
                        entry["epss"] = max(0.0, min(1.0, float(info["epss"])))
                    if info.get("name"):
                        entry["name"] = str(info["name"])[:140]
                    imported += 1
            else:
                raise ValueError("Nepodporovaný JSON formát (očekáváno CISA KEV JSON nebo objekt s klíčem 'cves').")
        else:
            # Case C: FIRST.org EPSS CSV (optional '#model_version...' comment header, then cve,epss,percentile)
            lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            reader = csv.DictReader(io.StringIO("\n".join(lines)))
            for row in reader:
                norm_row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
                cid = norm_row.get("cve", "").upper()
                if not CVE_RE.fullmatch(cid):
                    continue
                try:
                    epss_val = max(0.0, min(1.0, float(norm_row.get("epss") or 0.0)))
                except ValueError:
                    continue
                entry = existing_custom.setdefault(cid, {})
                entry["epss"] = epss_val
                if norm_row.get("kev", "").lower() in ("1", "true", "yes"):
                    entry["kev"] = True
                imported += 1

        if imported == 0:
            raise ValueError("V souboru nebyla nalezena žádná platná CVE data.")

        self.custom_path.parent.mkdir(parents=True, exist_ok=True)
        now_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self.custom_path.write_text(
            json.dumps(
                {"meta": {"updated": now_date, "last_file": filename}, "cves": existing_custom},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        self.reload()
        return {"imported": imported, **self.get_status()}

    def score_finding(self, res: RemediationResult) -> Dict[str, Any]:
        """Calculate composite risk score for a single finding using Severity + CISA KEV + EPSS."""
        sev_key = (res.severity or "").strip().lower()
        base = SEVERITY_WEIGHTS.get(sev_key, 3.2)

        # Gather CVEs from detected_cves + raw Description if present
        cves = list(OrderedDict.fromkeys(c.upper() for c in res.detected_cves))
        if not cves and res.raw_data:
            for col in ("Description", "CVE", "CVE IDs"):
                raw_v = res.raw_data.get(col) or ""
                for m in CVE_RE.findall(str(raw_v)):
                    cu = m.upper()
                    if cu not in cves:
                        cves.append(cu)

        is_kev = False
        is_ransomware = False
        max_epss = 0.0
        kev_cves: List[str] = []

        for cve in cves:
            intel = self.catalog.get(cve)
            if intel:
                if intel.get("kev"):
                    is_kev = True
                    kev_cves.append(cve)
                if intel.get("ransomware"):
                    is_ransomware = True
                epss = float(intel.get("epss") or 0.0)
                if epss > max_epss:
                    max_epss = epss

        # Realistic offline heuristic fallback when CVE isn't in local KEV/EPSS catalog
        if max_epss == 0.0:
            if res.rule_id in ("smbv1", "print_spooler", "winverifytrust"):
                max_epss = 0.45
            elif base >= 10.0:
                max_epss = 0.18
            elif base >= 6.5:
                max_epss = 0.08
            else:
                max_epss = 0.02

        kev_mult = 3.3 if is_ransomware else (2.7 if is_kev else 1.0)
        epss_mult = 1.0 + (1.8 * max_epss)
        risk_points = round(base * kev_mult * epss_mult, 2)

        return {
            "risk_points": risk_points,
            "is_kev": is_kev,
            "is_ransomware": is_ransomware,
            "kev_cves": kev_cves,
            "max_epss": round(max_epss, 3),
            "all_cves": cves,
        }

    def evaluate_fleet(
        self,
        results: List[RemediationResult],
        summaries: List[ServerSummary],
    ) -> Dict[str, Any]:
        """Compute total fleet risk, per-server risk scores, and Pareto 'Top Fixes' ranking."""
        if not results:
            return {
                "total_risk_score": 0.0,
                "kev_findings_count": 0,
                "kev_cves_found": [],
                "pareto_top_fixes": [],
                "headline_cs": "Žádné nálezy k vyhodnocení.",
                "headline_en": "No findings to evaluate.",
                "server_risk": {},
                "intel_meta": self.get_status(),
            }

        total_risk = 0.0
        kev_findings_count = 0
        all_kev_cves: Set[str] = set()
        server_risk: Dict[str, Dict[str, Any]] = {}
        action_buckets: Dict[str, Dict[str, Any]] = {}
        finding_intel_by_row: Dict[int, Dict[str, Any]] = {}

        for res in results:
            sc = self.score_finding(res)
            finding_intel_by_row[res.row_number] = sc
            pts = sc["risk_points"]
            total_risk += pts
            if sc["is_kev"]:
                kev_findings_count += 1
                all_kev_cves.update(sc["kev_cves"])

            srv = server_risk.setdefault(
                res.hostname,
                {"risk_score": 0.0, "kev_count": 0, "max_epss": 0.0},
            )
            srv["risk_score"] = round(srv["risk_score"] + pts, 2)
            if sc["is_kev"]:
                srv["kev_count"] += 1
            if sc["max_epss"] > srv["max_epss"]:
                srv["max_epss"] = sc["max_epss"]

            # Group remediable rules for Pareto Top Fixes
            b_key = res.rule_id if res.matched else f"manual::{res.problem[:50].lower()}"
            bucket = action_buckets.setdefault(
                b_key,
                {
                    "rule_id": res.rule_id,
                    "title": res.rule_name.split("–")[0].strip() if res.matched else res.problem[:70],
                    "full_title": res.rule_name,
                    "matched": res.matched,
                    "restart_type": res.restart_type,
                    "restart_label": res.restart_label,
                    "risk_removed": 0.0,
                    "findings_count": 0,
                    "servers": set(),
                    "kev_cves": set(),
                    "max_epss": 0.0,
                    "is_ransomware": False,
                },
            )
            bucket["risk_removed"] += pts
            bucket["findings_count"] += 1
            bucket["servers"].add(res.hostname)
            bucket["kev_cves"].update(sc["kev_cves"])
            if sc["max_epss"] > bucket["max_epss"]:
                bucket["max_epss"] = sc["max_epss"]
            if sc["is_ransomware"]:
                bucket["is_ransomware"] = True

        total_risk = round(total_risk, 2) or 1.0

        # Compute ROI = risk_removed / effort_penalty (prioritizes high-impact, low-disruption fixes!)
        ranked_actions: List[Dict[str, Any]] = []
        for b in action_buckets.values():
            effort = EFFORT_PENALTY.get(b["restart_type"], 2.0)
            if not b["matched"]:
                effort *= 1.8  # Manual vendor research requires extra effort
            risk_rem = round(b["risk_removed"], 2)
            share_pct = round((risk_rem / total_risk) * 100.0, 1)
            roi = round(risk_rem / effort, 2)
            ranked_actions.append(
                {
                    "rule_id": b["rule_id"],
                    "title": b["title"],
                    "full_title": b["full_title"],
                    "matched": b["matched"],
                    "restart_type": b["restart_type"].value,
                    "restart_label": b["restart_label"],
                    "no_os_reboot": b["restart_type"] in (RestartType.NONE, RestartType.APP_RESTART),
                    "risk_removed": risk_rem,
                    "risk_share_pct": share_pct,
                    "roi_score": roi,
                    "findings_count": b["findings_count"],
                    "servers_count": len(b["servers"]),
                    "sample_servers": sorted(b["servers"])[:5],
                    "kev_cves": sorted(b["kev_cves"]),
                    "is_kev": len(b["kev_cves"]) > 0,
                    "is_ransomware": b["is_ransomware"],
                    "max_epss": b["max_epss"],
                }
            )

        # Sort primarily by ROI score (highest bang-for-the-buck first), then raw risk removed
        ranked_actions.sort(key=lambda x: (-x["roi_score"], -x["risk_removed"]))

        cum_risk = 0.0
        for rank_idx, act in enumerate(ranked_actions, start=1):
            act["rank"] = rank_idx
            cum_risk += act["risk_removed"]
            act["cumulative_pct"] = min(100.0, round((cum_risk / total_risk) * 100.0, 1))

        top_n = ranked_actions[: min(5, len(ranked_actions))]
        top_pct = top_n[-1]["cumulative_pct"] if top_n else 0.0
        no_reboot_in_top = sum(1 for a in top_n if a["no_os_reboot"])

        headline_cs = (
            f"Top {len(top_n)} akcí odstraní {top_pct} % celkového rizika "
            f"({no_reboot_in_top} z nich nevyžaduje restart OS)."
        )
        headline_en = (
            f"Top {len(top_n)} actions eliminate {top_pct}% of total fleet risk "
            f"({no_reboot_in_top} require no OS reboot)."
        )

        return {
            "total_risk_score": total_risk,
            "kev_findings_count": kev_findings_count,
            "kev_cves_found": sorted(all_kev_cves),
            "pareto_top_fixes": ranked_actions[:10],
            "headline_cs": headline_cs,
            "headline_en": headline_en,
            "server_risk": server_risk,
            "finding_intel": finding_intel_by_row,
            "intel_meta": self.get_status(),
        }

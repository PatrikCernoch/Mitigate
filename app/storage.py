"""SQLite persistence layer for Mitigace v3:
- Customer & Campaign management
- Persistent Scan snapshots (survives restarts, preserves progress, notes, excluded rules)
- Automatic Scan-to-Scan Diff (Fixed / New / Persisting / Reopened)
- Finding age tracking & SLA compliance engine
- Maintenance windows, cluster/HA server groups, and verification results storage
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from app.models import RemediationResult, ServerSummary

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "mitigace.db"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _parse_iso(ts: str) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    clean = ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return datetime.now(timezone.utc)


def make_finding_fingerprint(
    hostname: str,
    rule_id: str,
    problem: str,
    matched: bool,
    file_path: str = "",
) -> str:
    """Stable finding identity across consecutive scanner exports."""
    h = (hostname or "UNKNOWN").strip().upper()
    if matched and rule_id and rule_id != "manual_review":
        # Group by host + rule + normalized problem core (strip transient fixed-version suffixes)
        core = re.split(r"\s*(?:<=?|>=?|\bprior\s+to\b)", (problem or "").strip().lower(), maxsplit=1)[0].strip()
        return f"{h}::{rule_id}::{core[:80]}"
    p = (problem or "").strip().lower()[:100]
    fp = (file_path or "").strip().lower()[:100]
    return f"{h}::manual::{p}::{fp}"


def _sla_days_for_severity(
    severity: str,
    campaign: Dict[str, Any],
) -> int:
    s = (severity or "").strip().lower()
    if s in ("critical", "kritická", "4"):
        return int(campaign.get("sla_critical_days", 15))
    if s in ("high", "vysoká", "3"):
        return int(campaign.get("sla_high_days", 30))
    if s in ("medium", "střední", "2"):
        return int(campaign.get("sla_medium_days", 60))
    return int(campaign.get("sla_low_days", 90))


class CampaignStore:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS campaigns (
                    id TEXT PRIMARY KEY,
                    customer TEXT NOT NULL,
                    name TEXT NOT NULL,
                    sla_critical_days INTEGER NOT NULL DEFAULT 15,
                    sla_high_days INTEGER NOT NULL DEFAULT 30,
                    sla_medium_days INTEGER NOT NULL DEFAULT 60,
                    sla_low_days INTEGER NOT NULL DEFAULT 90,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    campaign_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    total_servers INTEGER NOT NULL DEFAULT 0,
                    total_findings INTEGER NOT NULL DEFAULT 0,
                    matched_findings INTEGER NOT NULL DEFAULT 0,
                    risk_score REAL NOT NULL DEFAULT 0,
                    excluded_rules TEXT NOT NULL DEFAULT '',
                    progress_json TEXT NOT NULL DEFAULT '{}',
                    mapping_json TEXT NOT NULL DEFAULT '{}',
                    raw_content BLOB,
                    FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS scan_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    row_number INTEGER NOT NULL DEFAULT 0,
                    hostname TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    problem TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT '',
                    cves TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL DEFAULT '',
                    restart_type TEXT NOT NULL DEFAULT '',
                    matched INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_scan_findings_fp ON scan_findings(fingerprint);

                CREATE TABLE IF NOT EXISTS maintenance_windows (
                    id TEXT PRIMARY KEY,
                    campaign_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'PROD',
                    start_at TEXT NOT NULL,
                    end_at TEXT NOT NULL,
                    wave TEXT NOT NULL DEFAULT 'OS_REBOOT_WAVE',
                    servers_json TEXT NOT NULL DEFAULT '[]',
                    owner TEXT NOT NULL DEFAULT '',
                    approver TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS server_groups (
                    campaign_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    cluster_group TEXT NOT NULL DEFAULT '',
                    environment TEXT NOT NULL DEFAULT 'PROD',
                    owner TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (campaign_id, hostname),
                    FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS verifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    rule_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    reboot_pending INTEGER NOT NULL DEFAULT 0,
                    verified_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );
                """
            )

    # ------------------------------------------------------------------
    # Campaigns
    # ------------------------------------------------------------------
    def list_campaigns(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT c.*,
                       COUNT(s.id) AS scan_count,
                       MAX(s.scanned_at) AS last_scan_at
                FROM campaigns c
                LEFT JOIN scans s ON s.campaign_id = c.id
                GROUP BY c.id
                ORDER BY COALESCE(MAX(s.scanned_at), c.created_at) DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_campaign(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()
            return dict(row) if row else None

    def create_or_get_campaign(
        self,
        customer: str,
        name: str = "Hlavní kampaň",
        sla_critical_days: int = 15,
        sla_high_days: int = 30,
        sla_medium_days: int = 60,
        sla_low_days: int = 90,
    ) -> Dict[str, Any]:
        cust = (customer or "Default Customer").strip()
        camp_name = (name or "Hlavní kampaň").strip()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM campaigns WHERE lower(customer) = lower(?) AND lower(name) = lower(?)",
                (cust, camp_name),
            ).fetchone()
            if existing:
                return dict(existing)

            cid = f"camp_{uuid.uuid4().hex[:10]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO campaigns (id, customer, name, sla_critical_days, sla_high_days, sla_medium_days, sla_low_days, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cid, cust, camp_name, sla_critical_days, sla_high_days, sla_medium_days, sla_low_days, now),
            )
            return {
                "id": cid,
                "customer": cust,
                "name": camp_name,
                "sla_critical_days": sla_critical_days,
                "sla_high_days": sla_high_days,
                "sla_medium_days": sla_medium_days,
                "sla_low_days": sla_low_days,
                "created_at": now,
            }

    # ------------------------------------------------------------------
    # Scans & Persistence
    # ------------------------------------------------------------------
    def infer_customer_from_results(self, results: List[RemediationResult], filename: str) -> str:
        for r in results:
            if not r.raw_data:
                continue
            for k, v in r.raw_data.items():
                if k and k.strip().lower() in ("company", "customer", "zákazník", "organization") and v and str(v).strip():
                    return str(v).strip()
        # Try filename pattern like "Vulnerability_report_-_Fjordkraft_AS_-_01-12-2026.xlsx"
        m = re.search(r"report[_ -]+([A-Za-z0-9_ .&-]{3,40}?)[_ -]+\d{2}", filename or "", re.IGNORECASE)
        if m:
            return m.group(1).replace("_", " ").strip(" -")
        return "Interní infrastruktura"

    def save_scan(
        self,
        scan_id: str,
        campaign_id: str,
        filename: str,
        results: List[RemediationResult],
        summaries: List[ServerSummary],
        risk_score: float = 0.0,
        mapping: Optional[Dict[str, Any]] = None,
        raw_content: Optional[bytes] = None,
        scanned_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = scanned_at or _utc_now_iso()
        matched_count = sum(1 for r in results if r.matched)
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT progress_json, excluded_rules, scanned_at FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
            prog_json = existing["progress_json"] if existing else "{}"
            excl_rules = existing["excluded_rules"] if existing else ""
            if existing and not scanned_at:
                ts = existing["scanned_at"]

            conn.execute(
                """
                INSERT INTO scans (id, campaign_id, filename, scanned_at, total_servers, total_findings,
                                   matched_findings, risk_score, excluded_rules, progress_json, mapping_json, raw_content)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    campaign_id = excluded.campaign_id,
                    total_servers = excluded.total_servers,
                    total_findings = excluded.total_findings,
                    matched_findings = excluded.matched_findings,
                    risk_score = excluded.risk_score,
                    mapping_json = COALESCE(NULLIF(excluded.mapping_json, '{}'), scans.mapping_json),
                    raw_content = COALESCE(excluded.raw_content, scans.raw_content)
                """,
                (
                    scan_id,
                    campaign_id,
                    filename,
                    ts,
                    len(summaries),
                    len(results),
                    matched_count,
                    round(float(risk_score), 2),
                    excl_rules,
                    prog_json,
                    json.dumps(mapping or {}, ensure_ascii=False),
                    raw_content,
                ),
            )
            conn.execute("DELETE FROM scan_findings WHERE scan_id = ?", (scan_id,))
            finding_tuples = [
                (
                    scan_id,
                    make_finding_fingerprint(r.hostname, r.rule_id, r.problem, r.matched, r.file_path),
                    r.row_number,
                    r.hostname,
                    r.rule_id,
                    r.rule_name,
                    r.problem,
                    r.severity or "",
                    ",".join(r.detected_cves),
                    r.file_path or "",
                    r.restart_type.value,
                    1 if r.matched else 0,
                )
                for r in results
            ]
            conn.executemany(
                """
                INSERT INTO scan_findings (
                    scan_id, fingerprint, row_number, hostname, rule_id, rule_name,
                    problem, severity, cves, file_path, restart_type, matched
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                finding_tuples,
            )
        return self.get_scan_meta(scan_id) or {}

    def get_scan_meta(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.id, s.campaign_id, s.filename, s.scanned_at, s.total_servers,
                       s.total_findings, s.matched_findings, s.risk_score,
                       s.excluded_rules, s.progress_json, s.mapping_json,
                       c.customer, c.name AS campaign_name
                FROM scans s
                JOIN campaigns c ON c.id = s.campaign_id
                WHERE s.id = ?
                """,
                (scan_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["progress"] = json.loads(d.pop("progress_json") or "{}")
            d["mapping"] = json.loads(d.pop("mapping_json") or "{}")
            d["excluded_rules_list"] = [x for x in (d.get("excluded_rules") or "").split(",") if x]
            return d

    def get_scan_blob(self, scan_id: str) -> Optional[Tuple[Dict[str, Any], bytes]]:
        meta = self.get_scan_meta(scan_id)
        if not meta:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT raw_content FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row or not row["raw_content"]:
                return None
            return meta, bytes(row["raw_content"])

    def list_scans(self, campaign_id: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if campaign_id:
                rows = conn.execute(
                    """
                    SELECT s.id, s.campaign_id, s.filename, s.scanned_at, s.total_servers,
                           s.total_findings, s.matched_findings, s.risk_score,
                           c.customer, c.name AS campaign_name
                    FROM scans s
                    JOIN campaigns c ON c.id = s.campaign_id
                    WHERE s.campaign_id = ?
                    ORDER BY s.scanned_at DESC, s.rowid DESC
                    LIMIT ?
                    """,
                    (campaign_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT s.id, s.campaign_id, s.filename, s.scanned_at, s.total_servers,
                           s.total_findings, s.matched_findings, s.risk_score,
                           c.customer, c.name AS campaign_name
                    FROM scans s
                    JOIN campaigns c ON c.id = s.campaign_id
                    ORDER BY s.scanned_at DESC, s.rowid DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def update_scan_state(
        self,
        scan_id: str,
        progress: Optional[Dict[str, Any]] = None,
        excluded_rules: Optional[List[str]] = None,
    ) -> None:
        with self._connect() as conn:
            if progress is not None:
                conn.execute(
                    "UPDATE scans SET progress_json = ? WHERE id = ?",
                    (json.dumps(progress, ensure_ascii=False), scan_id),
                )
            if excluded_rules is not None:
                clean = ",".join(sorted({x.strip() for x in excluded_rules if x and x.strip()}))
                conn.execute(
                    "UPDATE scans SET excluded_rules = ? WHERE id = ?",
                    (clean, scan_id),
                )

    # ------------------------------------------------------------------
    # Scan Diff & SLA Engine
    # ------------------------------------------------------------------
    def compute_scan_diff_and_sla(
        self,
        scan_id: str,
        compare_to_scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        meta = self.get_scan_meta(scan_id)
        if not meta:
            return {"has_baseline": False}

        campaign = self.get_campaign(meta["campaign_id"]) or {}
        now_dt = _parse_iso(meta["scanned_at"])

        with self._connect() as conn:
            # Order all scans in this campaign up to & including current scan chronologically
            camp_scans = conn.execute(
                """
                SELECT id, filename, scanned_at, total_findings, risk_score
                FROM scans
                WHERE campaign_id = ?
                ORDER BY scanned_at ASC, rowid ASC
                """,
                (meta["campaign_id"],),
            ).fetchall()

            cur_rows = conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ?", (scan_id,)
            ).fetchall()

            # Earliest appearance of every fingerprint in this campaign
            first_seen_rows = conn.execute(
                """
                SELECT sf.fingerprint, MIN(s.scanned_at) AS first_seen
                FROM scan_findings sf
                JOIN scans s ON s.id = sf.scan_id
                WHERE s.campaign_id = ?
                GROUP BY sf.fingerprint
                """,
                (meta["campaign_id"],),
            ).fetchall()
            first_seen_map = {r["fingerprint"]: r["first_seen"] for r in first_seen_rows}

            # Determine baseline scan (explicit or immediate predecessor)
            baseline_scan = None
            older_fps: Set[str] = set()
            if compare_to_scan_id:
                baseline_scan = next((s for s in camp_scans if s["id"] == compare_to_scan_id), None)
            else:
                idx = next((i for i, s in enumerate(camp_scans) if s["id"] == scan_id), -1)
                if idx > 0:
                    baseline_scan = camp_scans[idx - 1]
                    for older in camp_scans[: idx - 1]:
                        o_rows = conn.execute(
                            "SELECT DISTINCT fingerprint FROM scan_findings WHERE scan_id = ?",
                            (older["id"],),
                        ).fetchall()
                        older_fps.update(r["fingerprint"] for r in o_rows)

            prev_rows = []
            if baseline_scan:
                prev_rows = conn.execute(
                    "SELECT * FROM scan_findings WHERE scan_id = ?",
                    (baseline_scan["id"],),
                ).fetchall()

        cur_by_fp: Dict[str, Dict[str, Any]] = {}
        for r in cur_rows:
            cur_by_fp.setdefault(r["fingerprint"], dict(r))

        prev_by_fp: Dict[str, Dict[str, Any]] = {}
        for r in prev_rows:
            prev_by_fp.setdefault(r["fingerprint"], dict(r))

        # SLA calculation on current active findings
        breached_items: List[Dict[str, Any]] = []
        at_risk_count = 0
        compliant_count = 0
        finding_states: Dict[str, Dict[str, Any]] = {}

        for fp, item in cur_by_fp.items():
            first_ts = first_seen_map.get(fp, meta["scanned_at"])
            age_days = max(0, int((now_dt - _parse_iso(first_ts)).total_seconds() // 86400))
            limit_days = _sla_days_for_severity(item["severity"], campaign)
            remaining = limit_days - age_days
            breached = remaining < 0

            if baseline_scan:
                if fp in prev_by_fp:
                    diff_state = "persisting"
                elif fp in older_fps:
                    diff_state = "reopened"
                else:
                    diff_state = "new"
            else:
                diff_state = "baseline"

            info = {
                "fingerprint": fp,
                "hostname": item["hostname"],
                "rule_id": item["rule_id"],
                "rule_name": item["rule_name"],
                "problem": item["problem"],
                "severity": item["severity"],
                "diff_state": diff_state,
                "first_seen_at": first_ts,
                "age_days": age_days,
                "sla_limit_days": limit_days,
                "sla_remaining_days": remaining,
                "sla_breached": breached,
            }
            finding_states[f"{item['hostname']}::{item['row_number']}"] = info

            if breached:
                breached_items.append(info)
            elif remaining <= 5:
                at_risk_count += 1
            else:
                compliant_count += 1

        total_unique = len(cur_by_fp)
        compliance_pct = round(((total_unique - len(breached_items)) / total_unique) * 100, 1) if total_unique else 100.0

        sla_summary = {
            "total_unique_findings": total_unique,
            "breached_count": len(breached_items),
            "at_risk_count": at_risk_count,
            "compliant_count": compliant_count,
            "compliance_pct": compliance_pct,
            "policies": {
                "critical_days": campaign.get("sla_critical_days", 15),
                "high_days": campaign.get("sla_high_days", 30),
                "medium_days": campaign.get("sla_medium_days", 60),
                "low_days": campaign.get("sla_low_days", 90),
            },
            "top_breaches": sorted(breached_items, key=lambda x: x["sla_remaining_days"])[:15],
        }

        if not baseline_scan:
            return {
                "has_baseline": False,
                "scan_id": scan_id,
                "campaign_id": meta["campaign_id"],
                "customer": meta["customer"],
                "sla": sla_summary,
                "finding_states": finding_states,
            }

        fixed_fps = [fp for fp in prev_by_fp if fp not in cur_by_fp]
        new_fps = [fp for fp in cur_by_fp if fp not in prev_by_fp and fp not in older_fps]
        reopened_fps = [fp for fp in cur_by_fp if fp not in prev_by_fp and fp in older_fps]
        persisting_fps = [fp for fp in cur_by_fp if fp in prev_by_fp]

        return {
            "has_baseline": True,
            "scan_id": scan_id,
            "baseline_scan_id": baseline_scan["id"],
            "baseline_filename": baseline_scan["filename"],
            "baseline_scanned_at": baseline_scan["scanned_at"],
            "campaign_id": meta["campaign_id"],
            "customer": meta["customer"],
            "counts": {
                "fixed": len(fixed_fps),
                "new": len(new_fps),
                "persisting": len(persisting_fps),
                "reopened": len(reopened_fps),
                "net_change": len(cur_by_fp) - len(prev_by_fp),
            },
            "fixed_items": [
                {
                    "hostname": prev_by_fp[fp]["hostname"],
                    "problem": prev_by_fp[fp]["problem"],
                    "rule_name": prev_by_fp[fp]["rule_name"],
                    "severity": prev_by_fp[fp]["severity"],
                }
                for fp in fixed_fps[:40]
            ],
            "new_items": [
                {
                    "hostname": cur_by_fp[fp]["hostname"],
                    "problem": cur_by_fp[fp]["problem"],
                    "rule_name": cur_by_fp[fp]["rule_name"],
                    "severity": cur_by_fp[fp]["severity"],
                }
                for fp in new_fps[:40]
            ],
            "reopened_items": [
                {
                    "hostname": cur_by_fp[fp]["hostname"],
                    "problem": cur_by_fp[fp]["problem"],
                    "rule_name": cur_by_fp[fp]["rule_name"],
                    "severity": cur_by_fp[fp]["severity"],
                }
                for fp in reopened_fps[:25]
            ],
            "sla": sla_summary,
            "finding_states": finding_states,
        }

    def get_campaign_trend(self, campaign_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            scans = conn.execute(
                """
                SELECT id, filename, scanned_at, total_servers, total_findings, matched_findings, risk_score
                FROM scans
                WHERE campaign_id = ?
                ORDER BY scanned_at ASC, rowid ASC
                """,
                (campaign_id,),
            ).fetchall()
            trend: List[Dict[str, Any]] = []
            prev_fps: Optional[Set[str]] = None
            for s in scans:
                fps_rows = conn.execute(
                    "SELECT DISTINCT fingerprint FROM scan_findings WHERE scan_id = ?",
                    (s["id"],),
                ).fetchall()
                cur_fps = {r["fingerprint"] for r in fps_rows}
                fixed_cnt = len(prev_fps - cur_fps) if prev_fps is not None else 0
                new_cnt = len(cur_fps - prev_fps) if prev_fps is not None else len(cur_fps)
                prev_fps = cur_fps
                item = dict(s)
                item["unique_findings"] = len(cur_fps)
                item["fixed_since_prev"] = fixed_cnt
                item["new_since_prev"] = new_cnt
                trend.append(item)
            return trend

    # ------------------------------------------------------------------
    # Maintenance Windows & Cluster Anti-affinity (Phase 4)
    # ------------------------------------------------------------------
    def set_server_group(
        self,
        campaign_id: str,
        hostname: str,
        cluster_group: str = "",
        environment: str = "PROD",
        owner: str = "",
    ) -> Dict[str, str]:
        host = hostname.strip().upper()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO server_groups (campaign_id, hostname, cluster_group, environment, owner)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(campaign_id, hostname) DO UPDATE SET
                    cluster_group = excluded.cluster_group,
                    environment = excluded.environment,
                    owner = excluded.owner
                """,
                (campaign_id, host, cluster_group.strip(), environment.strip() or "PROD", owner.strip()),
            )
        return {
            "campaign_id": campaign_id,
            "hostname": host,
            "cluster_group": cluster_group.strip(),
            "environment": environment.strip() or "PROD",
            "owner": owner.strip(),
        }

    def get_server_groups(self, campaign_id: str) -> Dict[str, Dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM server_groups WHERE campaign_id = ?", (campaign_id,)
            ).fetchall()
            return {r["hostname"]: dict(r) for r in rows}

    def create_maintenance_window(self, data: Dict[str, Any]) -> Dict[str, Any]:
        wid = data.get("id") or f"mw_{uuid.uuid4().hex[:10]}"
        camp_id = data["campaign_id"]
        servers = [s.strip().upper() for s in (data.get("servers") or []) if s and s.strip()]
        groups = self.get_server_groups(camp_id)

        # Check HA / Cluster anti-affinity conflicts!
        cluster_members: Dict[str, List[str]] = {}
        for srv in servers:
            grp = (groups.get(srv) or {}).get("cluster_group", "")
            if grp:
                cluster_members.setdefault(grp, []).append(srv)
        conflicts = [
            f"HA/Cluster kolize ve skupině '{grp}': servery {', '.join(hosts)} jsou ve stejném servisním okně!"
            for grp, hosts in cluster_members.items()
            if len(hosts) > 1
        ]

        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO maintenance_windows (
                    id, campaign_id, title, environment, start_at, end_at,
                    wave, servers_json, owner, approver, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    environment = excluded.environment,
                    start_at = excluded.start_at,
                    end_at = excluded.end_at,
                    wave = excluded.wave,
                    servers_json = excluded.servers_json,
                    owner = excluded.owner,
                    approver = excluded.approver,
                    notes = excluded.notes
                """,
                (
                    wid,
                    camp_id,
                    data.get("title", "Servisní okno").strip(),
                    data.get("environment", "PROD").strip(),
                    data["start_at"],
                    data["end_at"],
                    data.get("wave", "OS_REBOOT_WAVE"),
                    json.dumps(servers),
                    data.get("owner", "").strip(),
                    data.get("approver", "").strip(),
                    data.get("notes", "").strip(),
                    now,
                ),
            )
        return {
            "id": wid,
            "campaign_id": camp_id,
            "title": data.get("title", "Servisní okno").strip(),
            "environment": data.get("environment", "PROD").strip(),
            "start_at": data["start_at"],
            "end_at": data["end_at"],
            "wave": data.get("wave", "OS_REBOOT_WAVE"),
            "servers": servers,
            "owner": data.get("owner", "").strip(),
            "approver": data.get("approver", "").strip(),
            "notes": data.get("notes", "").strip(),
            "conflicts": conflicts,
            "created_at": now,
        }

    def list_maintenance_windows(self, campaign_id: str) -> List[Dict[str, Any]]:
        groups = self.get_server_groups(campaign_id)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM maintenance_windows WHERE campaign_id = ? ORDER BY start_at ASC",
                (campaign_id,),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                servers = json.loads(d.pop("servers_json") or "[]")
                d["servers"] = servers
                cluster_members: Dict[str, List[str]] = {}
                for srv in servers:
                    grp = (groups.get(srv) or {}).get("cluster_group", "")
                    if grp:
                        cluster_members.setdefault(grp, []).append(srv)
                d["conflicts"] = [
                    f"HA/Cluster kolize '{grp}': {', '.join(hosts)}"
                    for grp, hosts in cluster_members.items()
                    if len(hosts) > 1
                ]
                out.append(d)
            return out

    def delete_maintenance_window(self, window_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM maintenance_windows WHERE id = ?", (window_id,))
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Closed-Loop Verifications (Phase 3)
    # ------------------------------------------------------------------
    def record_verifications(
        self,
        scan_id: str,
        records: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        meta = self.get_scan_meta(scan_id)
        if not meta:
            raise ValueError("Sken nenalezen.")
        progress = meta.get("progress") or {}
        now = _utc_now_iso()
        applied = 0

        with self._connect() as conn:
            for rec in records:
                host = str(rec.get("hostname") or "").strip().upper()
                if not host:
                    continue
                rule_id = str(rec.get("rule_id") or "").strip()
                status = str(rec.get("status") or "UNKNOWN").strip().upper()
                details = str(rec.get("details") or "").strip()
                reboot_pending = 1 if rec.get("reboot_pending") else 0

                conn.execute(
                    """
                    INSERT INTO verifications (scan_id, hostname, rule_id, status, details, reboot_pending, verified_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (scan_id, host, rule_id, status, details, reboot_pending, now),
                )
                applied += 1

                # Automatically reflect verified results into server progress state!
                srv_prog = progress.setdefault(host, {"status": "Čeká", "note": "", "doneActions": {}, "verified": {}})
                srv_prog.setdefault("verified", {})
                if rule_id:
                    srv_prog["verified"][rule_id] = {
                        "status": status,
                        "details": details,
                        "verified_at": now,
                    }
                if status in ("SUCCESS", "VERIFIED", "OK", "COMPLETED"):
                    if reboot_pending:
                        srv_prog["status"] = "Čeká na servisní okno"
                        note_tag = f"[VERIFIED {now[:10]}: OK, čeká na restart OS]"
                    else:
                        srv_prog["status"] = "Hotovo"
                        note_tag = f"[VERIFIED {now[:10]}: OK]"
                elif status in ("FAILED", "ERROR"):
                    srv_prog["status"] = "Rozpracováno"
                    note_tag = f"[VERIFY FAILED {now[:10]}: {details[:80]}]"
                elif status == "WHATIF":
                    note_tag = f"[DRY-RUN OK {now[:10]}]"
                else:
                    note_tag = f"[VERIFY: {status}]"

                existing_note = srv_prog.get("note") or ""
                if note_tag not in existing_note:
                    srv_prog["note"] = (f"{existing_note} {note_tag}").strip()

            conn.execute(
                "UPDATE scans SET progress_json = ? WHERE id = ?",
                (json.dumps(progress, ensure_ascii=False), scan_id),
            )

        return {"applied": applied, "progress": progress}

    def list_verifications(self, scan_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM verifications WHERE scan_id = ? ORDER BY id DESC",
                (scan_id,),
            ).fetchall()
            return [dict(r) for r in rows]

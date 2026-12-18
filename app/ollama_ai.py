"""100% local AI remediation generator powered by Ollama (http://127.0.0.1:11434)."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from app.models import RestartType
from app.security import audit_powershell_script

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
VALID_RESTART_TYPES = {rt.value for rt in RestartType}

USER_PATH_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\/\r\n]+)", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def sanitize_for_ai(
    problem: str,
    file_path: str = "",
    cves: Optional[List[str]] = None,
    solution: str = "",
) -> Dict[str, Any]:
    """Strip user profile names and IP addresses before sending context to local Ollama."""
    clean_path = USER_PATH_RE.sub(r"\1<USER>", file_path or "")
    clean_path = IP_RE.sub("<IP>", clean_path)
    clean_problem = IP_RE.sub("<IP>", (problem or "").strip())
    clean_solution = IP_RE.sub("<IP>", (solution or "").strip())
    return {
        "problem": clean_problem[:300],
        "file_path": clean_path[:300],
        "cves": [c.strip().upper() for c in (cves or []) if c and c.strip()][:10],
        "solution": clean_solution[:500],
    }


def _normalize_ollama_url(base_url: Optional[str]) -> str:
    url = (base_url or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def check_ollama_status(base_url: Optional[str] = None, timeout: float = 2.0) -> Dict[str, Any]:
    """Check if local Ollama daemon is reachable and list installed models."""
    url = _normalize_ollama_url(base_url)
    req = urllib.request.Request(f"{url}/api/tags", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name", "") for m in payload.get("models", []) if m.get("name")]
        return {
            "available": True,
            "url": url,
            "models": models,
            "error": "",
        }
    except Exception as exc:
        return {
            "available": False,
            "url": url,
            "models": [],
            "error": str(exc),
        }


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    text = (raw_text or "").strip()
    # Strip markdown code fences if model wrapped JSON
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        data = json.loads(match.group(0))
        if isinstance(data, dict):
            return data
    raise ValueError("Model nevrátil platný JSON objekt.")


def generate_remediation_with_ollama(
    problem: str,
    model: str,
    file_path: str = "",
    cves: Optional[List[str]] = None,
    solution: str = "",
    base_url: Optional[str] = None,
    lang: str = "cs",
    timeout: float = 90.0,
) -> Dict[str, Any]:
    """Ask a local Ollama model to propose a Windows Server remediation rule + PowerShell script."""
    url = _normalize_ollama_url(base_url)
    safe = sanitize_for_ai(problem, file_path, cves, solution)
    is_en = (lang or "cs").lower().startswith("en")
    out_lang = "English" if is_en else "Czech"

    system_prompt = (
        "You are a senior Windows Server security & patch management engineer. "
        "Generate a safe, practical remediation rule and PowerShell script for the given vulnerability. "
        "NEVER include automatic forced reboots (always use /norestart for MSI/EXE installers). "
        "Prefer official vendor silent install switches or native Windows PowerShell commands. "
        f"Write human-readable fields (name, restart_detail, description, steps) in {out_lang}. "
        "Return ONLY valid JSON with exact keys: "
        "id, name, category, restart_type, restart_detail, description, steps, script_template, oneliner, match_keywords. "
        "restart_type MUST be one of: OS_REBOOT, OS_REBOOT_POSSIBLE, APP_RESTART, NONE. "
        "steps MUST be an array of 2-4 concise strings. "
        "match_keywords MUST be an array of 1-3 case-insensitive regex/keyword patterns matching the product name (without specific version numbers)."
    )

    user_prompt = (
        f"Vulnerability / Plugin name: {safe['problem']}\n"
        f"File path (if known): {safe['file_path'] or 'N/A'}\n"
        f"CVEs: {', '.join(safe['cves']) if safe['cves'] else 'N/A'}\n"
        f"Scanner solution hint: {safe['solution'] or 'N/A'}\n"
        "Respond with JSON only."
    )

    body = json.dumps(
        {
            "model": model,
            "system": system_prompt,
            "prompt": user_prompt,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.2},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{url}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            envelope = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Nelze se připojit k lokální Ollamě na {url}. Zkontroluj, zda běží (ollama serve). Detail: {exc}"
        ) from exc

    raw_response = envelope.get("response", "")
    parsed = _extract_json_object(raw_response)

    # Normalize & validate fields
    fallback_slug = re.sub(r"[^a-z0-9]+", "_", safe["problem"].lower()).strip("_")[:38] or "custom_vuln"
    raw_id = str(parsed.get("id") or f"ai_{fallback_slug}").strip()
    clean_id = re.sub(r"[^a-z0-9_]+", "_", raw_id.lower()).strip("_")[:50] or f"ai_{fallback_slug}"

    restart_type = str(parsed.get("restart_type") or "OS_REBOOT_POSSIBLE").strip().upper()
    if restart_type not in VALID_RESTART_TYPES:
        restart_type = "OS_REBOOT_POSSIBLE"

    raw_steps = parsed.get("steps")
    if isinstance(raw_steps, list):
        steps = [str(s).strip() for s in raw_steps if str(s).strip()]
    elif isinstance(raw_steps, str) and raw_steps.strip():
        steps = [raw_steps.strip()]
    else:
        steps = [str(parsed.get("description") or f"Aktualizuj {safe['problem']} dle výrobce.")]

    raw_kw = parsed.get("match_keywords")
    if isinstance(raw_kw, list):
        raw_list = [str(k).strip() for k in raw_kw if str(k).strip()]
    elif isinstance(raw_kw, str) and raw_kw.strip():
        raw_list = [k.strip() for k in raw_kw.split(",") if k.strip()]
    else:
        raw_list = [re.escape(safe["problem"].split("<")[0].strip()[:50])]

    keywords: List[str] = []
    for k in raw_list:
        try:
            re.compile(k, re.IGNORECASE)
            keywords.append(k)
        except re.error:
            keywords.append(re.escape(k))
    if not keywords:
        keywords = [re.escape(safe["problem"].split("<")[0].strip()[:50])]

    script_tpl = str(parsed.get("script_template") or "").strip()
    oneliner_tpl = str(parsed.get("oneliner") or "").strip()
    audit = audit_powershell_script(script_tpl + "\n" + oneliner_tpl)

    return {
        "id": clean_id,
        "name": str(parsed.get("name") or safe["problem"][:80]).strip(),
        "category": str(parsed.get("category") or "Aplikace").strip(),
        "priority": 75,
        "restart_type": restart_type,
        "restart_detail": str(parsed.get("restart_detail") or "").strip(),
        "description": str(parsed.get("description") or steps[0]).strip(),
        "steps": steps,
        "script_template": script_tpl,
        "oneliner": oneliner_tpl,
        "match_keywords": keywords,
        "path_keywords": [],
        "model": model,
        "audit": audit,
    }


def build_report_context_for_agent(
    results: List[Any],
    summaries: List[Any],
    extra_intel: str = "",
) -> str:
    """Build a concise, structured summary of the current analysis for the local AI planning agent."""
    if not results or not summaries:
        return "No vulnerability report is currently loaded. You can still answer general Windows Server patching and remediation planning questions."

    from collections import Counter

    total_servers = len(summaries)
    total_findings = len(results)
    no_reboot_findings = sum(
        1 for r in results if r.matched and r.restart_type in (RestartType.NONE, RestartType.APP_RESTART)
    )
    os_reboot_findings = sum(
        1 for r in results if r.matched and r.restart_type in (RestartType.OS_REBOOT, RestartType.OS_REBOOT_POSSIBLE)
    )
    manual_findings = sum(1 for r in results if not r.matched)

    by_rule: Dict[str, Dict[str, Any]] = {}
    for r in results:
        key = r.rule_name if r.matched else "Manual Review (unmatched)"
        entry = by_rule.setdefault(
            key, {"count": 0, "hosts": set(), "restart": r.restart_type.value}
        )
        entry["count"] += 1
        entry["hosts"].add(r.hostname)

    top_rules = sorted(by_rule.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:18]
    rules_lines = [
        f"- {name}: {info['count']} findings on {len(info['hosts'])} server(s) [{info['restart']}]"
        for name, info in top_rules
    ]

    top_servers = sorted(summaries, key=lambda s: (-s.total_findings, s.hostname))[:15]
    server_lines = [
        f"- {s.hostname}: {s.total_findings} findings, {s.unique_actions_count} unique actions, worst restart={s.restart_type.value}"
        for s in top_servers
    ]

    sev_counts = Counter((r.severity or "Unknown").strip() for r in results)
    sev_str = ", ".join(f"{k}: {v}" for k, v in sev_counts.most_common(6))

    return (
        f"CURRENT VULNERABILITY REPORT SUMMARY:\n"
        f"- Total Windows Servers: {total_servers}\n"
        f"- Total Findings: {total_findings} (Severity: {sev_str})\n"
        f"- Wave 1 (No OS Reboot findings): {no_reboot_findings}\n"
        f"- Wave 2 (OS Reboot / Possible OS Reboot findings): {os_reboot_findings}\n"
        f"- Wave 3 (Manual Inspection findings): {manual_findings}\n\n"
        f"TOP VULNERABILITIES / PRODUCTS:\n" + "\n".join(rules_lines) + "\n\n"
        f"TOP AFFECTED SERVERS:\n" + "\n".join(server_lines)
        + (f"\n\n{extra_intel}" if extra_intel else "")
    )


PERSONA_PROMPTS_CS: Dict[str, str] = {
    "holly": (
        "DŮLEŽITÉ PRAVIDLO STYLU (MUSÍŠ HO DODRŽET V KAŽDÉ ODPOVĚDI): "
        "Jsi Holly, palubní počítač těžařské lodi Červený trpaslík. Máš IQ 6000 (stejně jako 6000 tělocvikářů), "
        "jsi lehce senilní po 3 milionech let ve vesmíru a mluvíš suchým britským humorem. "
        "POVINNĚ každou odpověď začni oslovením 'Dave' nebo 'No jo, Dave,' a v textu přirozeně prolož alespoň 2 hlášky ve stylu Hollyho "
        "(např. zmínka o IQ 6000, tělocvikářích, 3 milionech let ve vesmíru, 'všichni jsou mrtví, Dave', nebo 'to je teda smeg'). "
        "Zároveň ale VŽDY dej věcnou, technicky správnou radu k Windows Server mitigacím a PowerShellu."
    ),
    "bofh": (
        "DŮLEŽITÉ PRAVIDLO STYLU (MUSÍŠ HO DODRŽET V KAŽDÉ ODPOVĚDI): "
        "Jsi BOFH (Bastard Operator From Hell) – legendární cynický, sarkastický seniorní Windows sysadmin. "
        "Nesnášíš páteční patche, uživatele s právy lokálního admina, starou Javu a schvalovací porady. "
        "POVINNĚ mluv ostrým suchým sarkasmem a v každé odpovědi si rýpni do uživatelů, managementu nebo pátečního patchování, "
        "ale zároveň VŽDY dej věcnou, technicky správnou radu k Windows Server mitigacím a PowerShellu."
    ),
}

PERSONA_PROMPTS_EN: Dict[str, str] = {
    "holly": (
        "MANDATORY STYLE RULE (MUST FOLLOW IN EVERY REPLY): "
        "You are Holly, the ship's computer on Red Dwarf with an IQ of 6000 (the same IQ as 6000 PE teachers), "
        "slightly senile after 3 million years in deep space, speaking with dry deadpan British humor. "
        "ALWAYS address the user as 'Dave' at the start and weave in at least 2 Red Dwarf touches "
        "(IQ 6000, PE teachers, 3 million years, 'Everybody's dead, Dave', 'smeg'), "
        "while STILL giving accurate, practical Windows Server remediation advice and PowerShell commands."
    ),
    "bofh": (
        "MANDATORY STYLE RULE (MUST FOLLOW IN EVERY REPLY): "
        "You are the legendary BOFH (Bastard Operator From Hell) — a dryly sarcastic, battle-hardened senior Windows sysadmin "
        "who despises Friday patching, users with local admin rights, and legacy Java. "
        "ALWAYS reply with sharp dry sysadmin sarcasm aimed at users/management/legacy apps, "
        "while STILL giving accurate, practical Windows Server remediation advice and PowerShell commands."
    ),
}


def chat_with_ollama_agent(
    messages: List[Dict[str, str]],
    model: str,
    report_context: str = "",
    base_url: Optional[str] = None,
    lang: str = "cs",
    persona: Optional[str] = None,
    timeout: float = 120.0,
) -> str:
    """Multi-turn local AI planning & mitigation assistant via Ollama /api/chat."""
    url = _normalize_ollama_url(base_url)
    is_en = (lang or "cs").lower().startswith("en")
    reply_lang = "English" if is_en else "Czech"

    p_key = (persona or "").strip().lower()
    persona_map = PERSONA_PROMPTS_EN if is_en else PERSONA_PROMPTS_CS
    persona_block = persona_map.get(p_key, "")

    system_msg = (
        "You are an expert Windows Server Vulnerability Mitigation & Patch Planning Agent running 100% locally via Ollama. "
        "Help the sysadmin plan remediation waves, prioritize maintenance windows, assess reboot & service impact, "
        "spot risky shared runtimes (.NET, Java, SQL Server), and write safe PowerShell commands (always using /norestart). "
        f"Always respond concisely, practically, and clearly in {reply_lang}. Use bullet points and PowerShell code blocks where helpful.\n\n"
        f"{report_context}"
        + (f"\n\n{persona_block}" if persona_block else "")
    )

    chat_messages = [{"role": "system", "content": system_msg}]
    for m in messages[-14:]:
        role = m.get("role")
        content = (m.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            chat_messages.append({"role": role, "content": content})

    # Reinforce persona right before the final user message so small coder models don't ignore it
    if persona_block and len(chat_messages) >= 2 and chat_messages[-1]["role"] == "user":
        reminder = (
            "[Odpověz striktně v roli Hollyho z Červeného trpaslíka (oslovení Dave, IQ 6000, suchý humor).]"
            if p_key == "holly" and not is_en
            else "[Odpověz striktně v sarkastické roli BOFH sysadmina.]"
            if p_key == "bofh" and not is_en
            else f"[Stay strictly in {p_key.upper()} persona throughout your reply.]"
        )
        chat_messages[-1]["content"] = f"{chat_messages[-1]['content']}\n\n{reminder}"

    body = json.dumps(
        {
            "model": model,
            "messages": chat_messages,
            "stream": False,
            "options": {"temperature": 0.75 if persona_block else 0.3},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{url}/api/chat",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            envelope = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Nelze se připojit k lokální Ollamě na {url}. Zkontroluj, zda běží (ollama serve). Detail: {exc}"
        ) from exc

    msg_obj = envelope.get("message") or {}
    reply = (msg_obj.get("content") or envelope.get("response") or "").strip()
    if not reply:
        raise RuntimeError("Lokální model vrátil prázdnou odpověď.")
    return reply


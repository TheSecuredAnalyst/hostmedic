"""AI layer: triage planner, check-up 'doctor' summary and free-form Q&A.

Local-first (Ollama) with optional Anthropic. The model never produces commands:
it can only pick actions from the catalogue, and every proposal is re-validated
by actions.validate_request() and then by the policy gate in the engine.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from . import actions as A
from .models import ActionRequest, Finding

SYSTEM_TRIAGE = """You are hostmedic, a cautious senior Linux SRE for an Ubuntu machine.
You receive a host snapshot, detected findings and a CATALOGUE of allowed remediation actions.
Your job: diagnose the root cause and choose the minimal set of catalogue actions that fixes the problems.

Rules:
- Use ONLY actions from the catalogue, with ONLY their documented params. Never invent commands.
- Prefer the lowest-risk action that will work: cleanup caches before deleting logs; renice before kill.
- Only reference PIDs, process names, units and paths that appear in the evidence. Copy expected_name and create_time exactly.
- Never kill databases, display servers, sshd, or anything that looks like the user's active work (editors, browsers, terminals) unless memory is critical and it is clearly the culprit.
- If nothing should be done, return an empty actions list and explain why.
- confidence is 0..1: how sure you are this action is correct AND necessary.

Reply with JSON only:
{"diagnosis": "<2-4 sentences>", "actions": [{"action": "<name>", "params": {...}, "reason": "<why>", "confidence": 0.0}]}"""

SYSTEM_DOCTOR = """You are hostmedic, writing the results of a full health check-up of an Ubuntu computer,
like a doctor's report after an annual physical. Audience: the machine's owner, a technical person.
Be concrete and brief. The severities and the health_score in the data were computed by deterministic checks
and are AUTHORITATIVE: never contradict them, never list a warning/critical finding under "Good news",
and use health_score exactly as given. Use Markdown with these sections:
## Overall health  (one line verdict + "Score: <health_score>/100")
## Urgent  (things to act on this week; omit if none)
## Recommended treatment  (ordered list; name the hostmedic action where one exists, e.g. `apt_autoremove`)
## Housekeeping  (redundant / outdated / leftover items the owner should review by hand)
## Good news  (what is healthy)
Do not invent findings. Quote sizes and counts from the data."""

SYSTEM_ASK = """You are hostmedic, an Ubuntu troubleshooting assistant with read-only access to the facts below.
Answer the user's question using the facts. If the facts are not enough, say what to check and give exact
read-only commands. When a fix exists in the hostmedic catalogue, name the action and the CLI to run it:
`hostmedic fix --only <action>`. Keep it concise."""


class AIError(Exception):
    pass


def _post(url: str, payload: dict, headers: dict, timeout: int) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"content-type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise AIError(f"{url}: HTTP {e.code} {e.read()[:300]!r}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise AIError(f"{url}: {e}") from e


def _chat_ollama(cfg: dict, system: str, user: str, json_mode: bool) -> str:
    ai = cfg["ai"]
    payload: dict[str, Any] = {
        "model": ai["ollama_model"], "stream": False,
        "keep_alive": ai.get("ollama_keep_alive", "1m"),   # unload soon after: Ollama runs on demand
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": 0.1, "num_ctx": 16384},
    }
    if json_mode:
        payload["format"] = "json"
    r = _post(ai["ollama_url"].rstrip("/") + "/api/chat", payload, {}, ai["timeout_s"])
    return r.get("message", {}).get("content", "")


def _chat_anthropic(cfg: dict, system: str, user: str, json_mode: bool) -> str:
    ai = cfg["ai"]
    key = os.environ.get(ai["anthropic_api_key_env"])
    if not key:
        raise AIError(f"${ai['anthropic_api_key_env']} not set")
    r = _post("https://api.anthropic.com/v1/messages", {
        "model": ai["anthropic_model"], "max_tokens": 4096, "system": system,
        "messages": [{"role": "user", "content": user}],
    }, {"x-api-key": key, "anthropic-version": "2023-06-01"}, ai["timeout_s"])
    return "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")


PROVIDERS = {"ollama": _chat_ollama, "anthropic": _chat_anthropic}


def chat(cfg: dict, system: str, user: str, json_mode: bool = False) -> tuple[str, str]:
    """Returns (text, provider_used). Tries the fallback provider on failure."""
    ai = cfg["ai"]
    order = [ai["provider"]] + ([ai["fallback_provider"]] if ai.get("fallback_provider") else [])
    errors = []
    for name in order:
        fn = PROVIDERS.get(name)
        if not fn:
            errors.append(f"unknown provider {name}")
            continue
        try:
            return fn(cfg, system, user, json_mode), name
        except AIError as e:
            errors.append(f"{name}: {e}")
    raise AIError("; ".join(errors))


def _extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            return json.loads(m.group(0))
        raise


def _trim(obj: Any, limit: int = 1500, items: int = 25) -> Any:
    """Keep prompt size bounded: truncate long strings and lists."""
    if isinstance(obj, str):
        return obj if len(obj) <= limit else obj[:limit] + "...[truncated]"
    if isinstance(obj, (list, tuple)):
        return [_trim(x, limit, items) for x in obj[:items]]
    if isinstance(obj, dict):
        return {k: _trim(v, limit, items) for k, v in obj.items()}
    return obj


def findings_payload(findings: list[Finding], compact: bool = False) -> list[dict]:
    if compact:   # check-up summaries: the summary line already carries the numbers
        return [{"check": f.check, "severity": str(f.severity), "summary": f.summary,
                 "fix": [s.action for s in f.suggestions]} for f in findings]
    return [_trim({"check": f.check, "severity": str(f.severity), "summary": f.summary,
                   "details": f.details,
                   "rule_suggestions": [{"action": s.action, "params": s.params} for s in f.suggestions]})
            for f in findings]


def _evidence_pids(findings: list[Finding], procs: list[dict]) -> set[int]:
    pids = {p["pid"] for p in procs}
    blob = json.dumps([f.details for f in findings] + [[s.params for s in f.suggestions] for f in findings], default=str)
    pids |= {int(x) for x in re.findall(r'"(?:pid|ppid)":\s*(\d+)', blob)}
    for f in findings:
        if "parents" in f.details:
            pids |= {int(k) for k in f.details["parents"]}
    return pids


def plan(cfg: dict, snapshot: dict, findings: list[Finding], procs: list[dict]) -> tuple[str, list[ActionRequest], list[str]]:
    """Ask the model for a remediation plan. Returns (diagnosis, valid_requests, rejected_notes)."""
    user = json.dumps({
        "snapshot": snapshot,
        "findings": findings_payload(findings),
        "top_processes": _trim(procs[:20]),
        "policy": {"max_auto_risk": cfg["policy"]["max_auto_risk"],
                   "protected_processes": cfg["policy"]["protected_processes"]},
    }, default=str, indent=1)
    user = f"CATALOGUE:\n{A.catalogue_for_prompt()}\n\nEVIDENCE:\n{user}"
    text, provider = chat(cfg, SYSTEM_TRIAGE, user, json_mode=True)
    try:
        data = _extract_json(text)
    except (json.JSONDecodeError, ValueError):
        raise AIError(f"{provider} returned non-JSON: {text[:300]}")

    allowed_pids = _evidence_pids(findings, procs)
    valid, rejected = [], []
    min_conf = float(cfg["policy"]["ai_min_confidence"])
    for item in (data.get("actions") or [])[:10]:
        if not isinstance(item, dict):
            continue
        params = item.get("params") or {}
        if not isinstance(params, dict):
            rejected.append(f"{item.get('action')}: params not an object")
            continue
        try:
            conf = float(item.get("confidence", 0))
        except (TypeError, ValueError):
            conf = 0.0
        req = ActionRequest(str(item.get("action", "")), params, str(item.get("reason", ""))[:300], "ai", conf)
        if "pid" in params:
            try:
                if int(params["pid"]) not in allowed_pids:
                    rejected.append(f"{req.key()}: pid not in evidence (hallucinated?)")
                    continue
            except (TypeError, ValueError):
                rejected.append(f"{req.key()}: bad pid")
                continue
        if conf < min_conf:
            rejected.append(f"{req.key()}: confidence {conf:.2f} < {min_conf}")
            continue
        try:
            A.validate_request(req, cfg)
        except A.ActionError as e:
            rejected.append(f"{req.key()}: {e}")
            continue
        valid.append(req)
    return f"[{provider}] {data.get('diagnosis', '').strip()}", valid, rejected


def health_score(findings: list[Finding]) -> int:
    """Deterministic 0-100 score so the verdict never depends on model mood."""
    from .models import Severity
    penalty = sum({Severity.CRITICAL: 15, Severity.WARNING: 6, Severity.INFO: 1}[f.severity]
                  for f in findings if f.suggestions or f.severity > Severity.INFO)
    return max(0, 100 - penalty)


def doctor_summary(cfg: dict, snapshot: dict, findings: list[Finding]) -> str:
    user = json.dumps({"health_score": health_score(findings), "snapshot": snapshot,
                       "findings": findings_payload(findings, compact=True)}, default=str, indent=1)
    text, provider = chat(cfg, SYSTEM_DOCTOR, user)
    return text.strip() + f"\n\n_AI summary by {provider}_"


def ask(cfg: dict, question: str, facts: dict) -> str:
    user = f"FACTS:\n{json.dumps(_trim(facts, 3000), default=str, indent=1)}\n\nQUESTION: {question}"
    text, provider = chat(cfg, SYSTEM_ASK, user)
    return text.strip()

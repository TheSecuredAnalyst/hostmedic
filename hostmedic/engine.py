"""Orchestration: detect -> plan (rules + AI) -> policy gate -> act -> verify -> audit/notify."""
from __future__ import annotations

import fcntl
import fnmatch
import html
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Callable

import psutil

from . import actions as A
from . import ai
from . import checks as C
from . import rollback as R
from .config import Config
from .models import ActionRequest, ActionResult, Finding, Risk, Severity, human_bytes

Prompt = Callable[[ActionRequest, A.ActionSpec, str], bool]


class LockBusy(Exception):
    pass


@contextmanager
def action_lock(cfg: Config, wait_s: int = 0):
    """Serialise *actions* (not scans or prompts) across all hostmedic processes."""
    fh = open(cfg.state_dir / "hostmedic.lock", "w")
    deadline = time.time() + wait_s
    try:
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.time() >= deadline:
                    raise LockBusy("another hostmedic process is running an action")
                time.sleep(0.5)
        yield
    finally:
        fh.close()     # closing releases the flock


class Engine:
    def __init__(self, cfg: Config, dry_run: bool = False, prompt: Prompt | None = None,
                 log: Callable[[str], None] = print, use_ai: bool | None = None):
        self.cfg = cfg
        self.dry_run = dry_run
        self.prompt = prompt                         # None => non-interactive
        self.log = log
        self.use_ai = cfg["ai"]["enabled"] if use_ai is None else use_ai
        self.state_path = cfg.state_dir / "state.json"
        self.state = self._load_state()

    # ------------------------------------------------------------------ state & audit

    def _load_state(self) -> dict:
        try:
            st = json.loads(self.state_path.read_text())
        except (OSError, json.JSONDecodeError):
            st = {}
        for k in ("last_run", "pending", "acks"):
            st.setdefault(k, {})
        return st

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1, default=str))
        os.replace(tmp, self.state_path)

    def audit(self, event: str, **data) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, "host": os.uname().nodename,
               "user": os.environ.get("SUDO_USER") or os.environ.get("USER", "?"), "dry_run": self.dry_run, **data}
        with self.cfg.audit_log.open("a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            fh.write(json.dumps(rec, default=str) + "\n")

    # ------------------------------------------------------------------ ack / snooze

    def ack(self, pattern: str, seconds: int | None, note: str = "") -> None:
        """Silence findings whose fingerprint matches a glob, e.g. 'failed_unit:vmware.service' or 'duplicates'."""
        self.state["acks"][pattern] = {"until": time.time() + seconds if seconds else None,
                                       "note": note, "ts": time.time()}
        self._save_state()
        self.audit("ack", pattern=pattern, seconds=seconds, note=note)

    def unack(self, pattern: str) -> bool:
        found = self.state["acks"].pop(pattern, None) is not None
        self._save_state()
        self.audit("unack", pattern=pattern)
        return found

    def filter(self, findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
        """Split into (active, suppressed). Expired acks are dropped."""
        now = time.time()
        expired = [k for k, a in self.state["acks"].items() if a["until"] and a["until"] < now]
        for k in expired:
            del self.state["acks"][k]
        if expired:
            self._save_state()
        active, suppressed = [], []
        for f in findings:
            hit = any(fnmatch.fnmatchcase(f.fingerprint, pat) for pat in self.state["acks"])
            (suppressed if hit else active).append(f)
        return active, suppressed

    # ------------------------------------------------------------------ policy

    def decide(self, req: ActionRequest, spec: A.ActionSpec) -> tuple[str, str]:
        """Returns ('run'|'ask'|'queue'|'skip', reason)."""
        pol, mode = self.cfg["policy"], self.cfg["mode"]
        if mode == "observe":
            return "skip", "observe mode"
        if req.source == "ai" and not pol["allow_ai_actions"]:
            return "skip", "AI actions disabled by policy"
        last = self.state["last_run"].get(req.key())
        if last and time.time() - last < pol["cooldown_s"] and not self.dry_run:
            return "skip", f"cooldown ({int(pol['cooldown_s'] - (time.time() - last))}s left)"
        max_auto = Risk.parse(pol["max_auto_risk"])
        if mode == "auto" and spec.risk <= max_auto:
            return "run", f"auto: risk {spec.risk} <= {max_auto}"
        if self.prompt:
            return "ask", f"risk {spec.risk} needs approval"
        return "queue", f"risk {spec.risk} needs approval; queued"

    # ------------------------------------------------------------------ actions

    def perform(self, req: ActionRequest, context: str = "") -> ActionResult | None:
        try:
            spec, _ = A.validate_request(req, self.cfg)
        except A.ActionError as e:
            self.log(f"   ✗ {req.key()}: {e}")
            self.audit("action_rejected", request=asdict(req), error=str(e))
            return None
        verdict, why = self.decide(req, spec)
        if verdict == "skip":
            self.log(f"   · skip {req.key()} - {why}")
            return None
        if self.dry_run:
            verdict = "run"                                # dry-run previews everything, queues nothing
        if verdict == "queue":
            if any(v["request"]["action"] == req.action and v["request"]["params"] == req.params
                   for v in self.state["pending"].values()):
                self.log(f"   ⏸ {req.key()} already awaiting approval")
                return None
            pid = uuid.uuid4().hex[:8]
            self.state["pending"][pid] = {"request": asdict(req), "context": context, "ts": time.time(),
                                          "risk": str(spec.risk)}
            self._save_state()
            self.log(f"   ⏸ queued {req.key()} as [{pid}] - approve with: hostmedic approve {pid}")
            self.audit("action_queued", id=pid, request=asdict(req), context=context)
            return None
        if verdict == "ask" and not self.prompt(req, spec, context):
            self.log(f"   · declined {req.key()}")
            self.audit("action_declined", request=asdict(req))
            return None
        try:
            with action_lock(self.cfg, wait_s=0 if self.dry_run else 120):
                res = A.execute(req, self.cfg, self.dry_run)
        except LockBusy as e:
            self.log(f"   · skip {req.key()} - {e}")
            return None
        mark = "✓" if res.ok else "✗"
        freed = f" (+{human_bytes(res.freed_bytes)} free)" if res.freed_bytes else ""
        self.log(f"   {mark} {'[dry-run] ' if res.dry_run else ''}{res.message}{freed}")
        if res.ok and not res.dry_run:
            self.state["last_run"][req.key()] = time.time()
            self._save_state()
        self.audit("action", result=res.to_dict(), risk=str(spec.risk), context=context)
        return res

    # ------------------------------------------------------------------ vitals cycle

    def scan(self) -> list[Finding]:
        return C.run_checks(C.VITALS, self.cfg)

    def remediate(self, findings: list[Finding], only: set[str] | None = None,
                  min_severity: Severity = Severity.WARNING, budget: int | None = None) -> list[ActionResult]:
        results: list[ActionResult] = []
        budget = int(self.cfg["policy"]["max_actions_per_cycle"]) if budget is None else budget
        actionable = [f for f in findings if f.severity >= min_severity and (f.suggestions or f.severity >= Severity.WARNING)]
        if not actionable:
            return results

        # 1) AI triage (optional): may reorder / add / replace rule suggestions
        ai_reqs: list[ActionRequest] = []
        threshold = Severity[self.cfg["watch"]["ai_on_severity"].upper()]
        if self.use_ai and any(f.severity >= threshold for f in actionable):
            try:
                self.log("🧠 asking AI for a remediation plan…")
                procs = C.proc_snapshot(15, 0.5)
                diagnosis, ai_reqs, rejected = ai.plan(self.cfg, C.system_snapshot(), actionable, procs)
                self.log(f"   {diagnosis}")
                for r in rejected:
                    self.log(f"   ⚠ AI proposal rejected: {r}")
                self.audit("ai_plan", diagnosis=diagnosis, accepted=[asdict(r) for r in ai_reqs], rejected=rejected)
            except ai.AIError as e:
                self.log(f"   ⚠ AI unavailable, using rules only: {e}")

        # 2) execute per finding; disk findings stop as soon as usage is healthy again
        seen: set[str] = set()
        plan: list[tuple[Finding | None, ActionRequest]] = [(None, r) for r in ai_reqs]
        for f in actionable:
            plan += [(f, s) for s in f.suggestions]
        for f, req in plan:
            if budget <= 0:
                self.log("   · action budget for this cycle exhausted")
                break
            if only and req.action not in only:
                continue
            if req.key() in seen:
                continue
            seen.add(req.key())
            if f and f.check == "disk" and self._disk_ok(f.details["mount"]):
                continue
            ctx = f.summary if f else "AI plan"
            res = self.perform(req, ctx)
            if res:
                results.append(res)
                budget -= 1
        return results

    def _disk_ok(self, mount: str) -> bool:
        try:
            return psutil.disk_usage(mount).percent < self.cfg["thresholds"]["disk_warn_pct"]
        except OSError:
            return True

    def cycle(self, only: set[str] | None = None, reason: str = "") -> tuple[list[Finding], list[ActionResult]]:
        findings, suppressed = self.filter(self.scan())
        self.audit("scan", findings=[f.to_dict() for f in findings], suppressed=len(suppressed), reason=reason)
        results = self.remediate(findings, only) if findings else []
        self.notify(findings, results)
        self.expire_pending()
        R.prune(self.cfg, int(self.cfg["rollback"]["keep_days"]))
        return findings, results

    # ------------------------------------------------------------------ pending approvals

    def expire_pending(self, max_age_s: int = 3600) -> None:
        old = [k for k, v in self.state["pending"].items() if time.time() - v["ts"] > max_age_s]
        for k in old:
            del self.state["pending"][k]
        if old:
            self._save_state()

    def approve(self, pid: str) -> ActionResult | None:
        item = self.state["pending"].pop(pid, None)
        self._save_state()
        if not item:
            self.log(f"no pending action {pid}")
            return None
        req = ActionRequest(**item["request"])
        self.audit("action_approved", id=pid, request=item["request"])
        with action_lock(self.cfg, wait_s=120):
            res = A.execute(req, self.cfg, self.dry_run)   # re-validates (PID reuse, protection, root)
        self.log(f"{'✓' if res.ok else '✗'} {res.message}")
        self.audit("action", result=res.to_dict(), context=item["context"], approved_id=pid)
        if res.ok and not res.dry_run:
            self.state["last_run"][req.key()] = time.time()
            self._save_state()
        return res

    # ------------------------------------------------------------------ check-up

    def checkup(self, with_ai: bool = True, progress: Callable[[str], None] | None = None) -> tuple[list[Finding], Path, str]:
        findings: list[Finding] = []
        for fn in C.VITALS + C.CHECKUP:
            if progress:
                progress(fn.__name__.replace("check_", "").replace("ck_", ""))
            findings += C.run_checks([fn], self.cfg)
        findings.sort(key=lambda f: -f.severity)
        findings, suppressed = self.filter(findings)
        snap = C.system_snapshot()
        summary = ""
        if with_ai and self.use_ai:
            try:
                summary = ai.doctor_summary(self.cfg, snap, findings)
            except ai.AIError as e:
                summary = f"_AI summary unavailable: {e}_"
        path = self.write_report(findings, snap, summary, suppressed)
        self.audit("checkup", findings=len(findings), report=str(path),
                   critical=sum(f.severity == Severity.CRITICAL for f in findings))
        crit = [f for f in findings if f.severity >= Severity.WARNING]
        self.send_notification(f"hostmedic check-up: {len(crit)} issue(s) need attention" if crit
                               else "hostmedic check-up: all healthy", f"Report: {path}", force=True)
        return findings, path, summary

    def write_report(self, findings: list[Finding], snap: dict, summary: str,
                     suppressed: list[Finding] | None = None) -> Path:
        d = self.cfg.state_dir / "reports"
        d.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M")
        (d / f"checkup-{stamp}.json").write_text(json.dumps(
            {"snapshot": snap, "summary": summary, "findings": [f.to_dict() for f in findings]}, indent=1, default=str))
        path = d / f"checkup-{stamp}.html"
        path.write_text(render_html(findings, snap, summary, suppressed or [], self.state["acks"]))
        latest = d / "latest.html"
        latest.unlink(missing_ok=True)
        latest.symlink_to(path.name)
        if os.geteuid() == 0 and os.environ.get("SUDO_UID"):
            # let the invoking user open the report
            for p in d.iterdir():
                os.chmod(p, 0o644) if p.is_file() else None
        return path

    # ------------------------------------------------------------------ notifications

    def notify(self, findings: list[Finding], results: list[ActionResult]) -> None:
        minsev = Severity[self.cfg["notify"]["min_severity"].upper()]
        important = [f for f in findings if f.severity >= minsev]
        if not important and not results:
            return
        key = "|".join(sorted(f.summary.split(" (")[0] for f in important))
        if key == self.state.get("last_notified") and not results:
            return                                            # don't nag about the same thing every minute
        self.state["last_notified"] = key
        self._save_state()
        title = f"hostmedic: {len(important)} issue(s)" + (f", {len(results)} action(s) taken" if results else "")
        body = "\n".join(f"• {f.summary}" for f in important[:5])
        body += "".join(f"\n✓ {r.message}" for r in results if r.ok)
        if self.state["pending"]:
            body += f"\n⏸ {len(self.state['pending'])} action(s) awaiting approval: hostmedic pending"
        self.send_notification(title, body)

    def send_notification(self, title: str, body: str, force: bool = False) -> None:
        n = self.cfg["notify"]
        if n.get("desktop") and shutil.which("notify-send"):
            _desktop_notify(title, body)
        if n.get("webhook_url"):
            try:
                req = urllib.request.Request(n["webhook_url"], method="POST",
                                             data=json.dumps({"text": f"*{title}*\n{body}"}).encode(),
                                             headers={"content-type": "application/json"})
                urllib.request.urlopen(req, timeout=10).close()
            except Exception as e:  # notifications must never break remediation
                self.log(f"   ⚠ webhook failed: {e}")


# ---------------------------------------------------------------------- trigger inbox
# Unprivileged producers (Netdata alarms, systemd OnFailure=, cron) drop a small file here;
# the root watcher consumes it and runs a cycle immediately. The text is only logged,
# never sent to the AI or used as a parameter - a trigger can only cause a normal scan.

def post_trigger(cfg: Config, reason: str) -> Path:
    d = cfg.inbox_dir
    p = d / f"{time.time_ns()}-{os.getpid()}.json"
    p.write_text(json.dumps({"reason": reason[:300], "uid": os.getuid(), "ts": time.time()}))
    return p


def consume_triggers(cfg: Config) -> list[str]:
    reasons = []
    try:
        entries = sorted(cfg.inbox_dir.iterdir())[:50]
    except OSError:
        return reasons
    for p in entries:
        try:
            if p.is_file() and not p.is_symlink():
                with p.open() as fh:
                    data = json.loads(fh.read(2048) or "{}")
                reasons.append(f"{str(data.get('reason', ''))[:300]} (uid {data.get('uid')})")
        except (OSError, json.JSONDecodeError, ValueError):
            reasons.append("unreadable trigger")
        try:
            p.unlink()
        except OSError:
            pass
    return reasons


def _desktop_notify(title: str, body: str) -> None:
    if os.geteuid() != 0:
        subprocess.run(["notify-send", "-a", "hostmedic", title, body], capture_output=True, timeout=10)
        return
    # running as root (systemd): deliver to each graphical user session
    for u in psutil.users():
        try:
            import pwd
            pw = pwd.getpwnam(u.name)
        except KeyError:
            continue
        bus = f"/run/user/{pw.pw_uid}/bus"
        if os.path.exists(bus):
            subprocess.run(["runuser", "-u", u.name, "--", "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
                            "notify-send", "-a", "hostmedic", title, body], capture_output=True, timeout=10)


# ---------------------------------------------------------------------- HTML report

def _md(text: str) -> str:
    """Tiny markdown -> HTML for the AI summary (headings, lists, bold, code)."""
    out, in_list = [], None
    for line in html.escape(text).splitlines():
        line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
        line = re.sub(r"`(.+?)`", r"<code>\1</code>", line)
        line = re.sub(r"(?<!\w)_(.+?)_(?!\w)", r"<i>\1</i>", line)
        m = re.match(r"^(#{1,4})\s+(.*)", line)
        li = re.match(r"^\s*(?:[-*]|\d+\.)\s+(.*)", line)
        if li:
            tag = "ol" if re.match(r"^\s*\d+\.", line) else "ul"
            if in_list != tag:
                if in_list:
                    out.append(f"</{in_list}>")
                out.append(f"<{tag}>")
                in_list = tag
            out.append(f"<li>{li.group(1)}</li>")
            continue
        if in_list:
            out.append(f"</{in_list}>")
            in_list = None
        if m:
            lvl = min(len(m.group(1)) + 1, 4)
            out.append(f"<h{lvl}>{m.group(2)}</h{lvl}>")
        elif line.strip():
            out.append(f"<p>{line}</p>")
    if in_list:
        out.append(f"</{in_list}>")
    return "\n".join(out)


def _details_html(d: dict) -> str:
    if not d:
        return ""
    return f"<details><summary>details</summary><pre>{html.escape(json.dumps(d, indent=1, default=str)[:6000])}</pre></details>"


def render_html(findings: list[Finding], snap: dict, summary: str,
                suppressed: list[Finding] | None = None, acks: dict | None = None) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in Severity}
    rows = []
    for f in findings:
        acts = " ".join(f"<code>{html.escape(s.action)}</code>" for s in f.suggestions) or "<span class=muted>review by hand</span>"
        rows.append(f"<tr class='{f.severity}'><td><span class='pill {f.severity}'>{f.severity}</span></td>"
                    f"<td><b>{html.escape(f.check)}</b></td><td>{html.escape(f.summary)}{_details_html(f.details)}</td>"
                    f"<td>{acts}<div class=muted><small>ack: <code>hostmedic ack '{html.escape(f.fingerprint)}'</code></small></div></td></tr>")
    supp_html = ""
    if suppressed:
        items = "".join(f"<li>[{f.severity}] {html.escape(f.summary)} <code>{html.escape(f.fingerprint)}</code></li>" for f in suppressed)
        supp_html = f"<div class=card><details><summary>{len(suppressed)} acknowledged finding(s) hidden</summary><ul>{items}</ul></details></div>"
    disks = "".join(f"<li>{html.escape(d['mount'])}: {d['pct']}% used, {d['free']} free</li>" for d in snap["disks"])
    return f"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>hostmedic check-up · {html.escape(snap['host'])}</title>
<style>
:root{{--bg:#f7f7f5;--fg:#1d1d1f;--muted:#6e6e73;--card:#fff;--line:#e3e3e0;--crit:#c0392b;--warn:#b7791f;--info:#2b6cb0}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151517;--fg:#ececec;--muted:#9a9aa0;--card:#1f1f22;--line:#2e2e33;--crit:#ff6b5b;--warn:#f0b54a;--info:#6aa9ff}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 20px;margin:16px 0}}
h1{{margin:0 0 4px}} .muted{{color:var(--muted)}} code{{font-size:.9em}}
.stats{{display:flex;gap:12px;flex-wrap:wrap}} .stat{{flex:1;min-width:120px}} .stat b{{font-size:28px;display:block}}
table{{width:100%;border-collapse:collapse}} td{{padding:8px;border-top:1px solid var(--line);vertical-align:top}}
.pill{{font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid currentColor}}
.pill.critical{{color:var(--crit)}} .pill.warning{{color:var(--warn)}} .pill.info{{color:var(--info)}}
pre{{white-space:pre-wrap;font-size:12px;max-height:300px;overflow:auto}}
.table-wrap{{overflow-x:auto}}
</style></head><body><main>
<h1>Check-up report</h1><div class=muted>{html.escape(snap['host'])} · {time.strftime('%Y-%m-%d %H:%M')} · kernel {html.escape(snap['kernel'])} · up {snap['uptime_days']} days</div>
<div class="card stats">
<div class=stat><b style="color:var(--crit)">{counts[Severity.CRITICAL]}</b>critical</div>
<div class=stat><b style="color:var(--warn)">{counts[Severity.WARNING]}</b>warnings</div>
<div class=stat><b style="color:var(--info)">{counts[Severity.INFO]}</b>notes</div>
<div class=stat><b>{ai.health_score(findings)}</b>health score</div>
<div class=stat><b>{snap['mem']['used_pct']}%</b>RAM used</div></div>
<div class=card><ul>{disks}</ul></div>
{f'<div class=card>{_md(summary)}</div>' if summary else ''}
<div class="card table-wrap"><table>{''.join(rows)}</table></div>
{supp_html}
<p class=muted>Apply treatments: <code>sudo hostmedic fix --checkup</code> (asks before each one) · audit log: hostmedic history</p>
</main></body></html>"""

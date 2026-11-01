"""hostmedic command line."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import sys
import time
from contextlib import contextmanager

from . import __version__
from . import actions as A
from . import ai
from . import checks as C
from .config import load_config
from .engine import Engine
from .models import ActionRequest, Finding, Severity, human_bytes

TTY = sys.stdout.isatty()
COL = {Severity.CRITICAL: "\033[1;31m", Severity.WARNING: "\033[33m", Severity.INFO: "\033[36m"}


def c(text: str, sev: Severity | None = None, code: str = "") -> str:
    if not TTY:
        return text
    return f"{COL.get(sev, code)}{text}\033[0m"


def print_findings(findings: list[Finding], verbose: bool = False) -> None:
    if not findings:
        print(c("✓ all vitals healthy", code="\033[32m"))
        return
    for f in sorted(findings, key=lambda f: -f.severity):
        print(f"{c(f'[{f.severity}]'.ljust(11), f.severity)} {f.check:<17} {f.summary}")
        if f.suggestions:
            print(" " * 30 + c("→ " + ", ".join(s.key() for s in f.suggestions[:6]), code="\033[2m"))
        if verbose and f.details:
            print(" " * 30 + json.dumps(f.details, default=str)[:600])


def tty_prompt(req: ActionRequest, spec: A.ActionSpec, context: str) -> bool:
    preview = A.execute(req, _CFG, dry_run=True)
    print(f"\n   {c('?', code=chr(27) + '[1;35m')} [{spec.risk}] {req.key()}  ({req.source}"
          + (f", confidence {req.confidence:.0%}" if req.source == "ai" else "") + ")")
    if req.reason:
        print(f"     why: {req.reason}")
    print(f"     preview: {preview.message}")
    if not sys.stdin.isatty():
        return False
    try:
        return input("     run it? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


@contextmanager
def action_lock(cfg):
    """Only one acting hostmedic at a time (watch service vs manual fix)."""
    fh = open(cfg.state_dir / "hostmedic.lock", "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("another hostmedic instance is acting right now (is the watch service running?)")
    try:
        yield
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


_CFG = None


def main(argv: list[str] | None = None) -> int:
    global _CFG
    ap = argparse.ArgumentParser(prog="hostmedic", description="Detect AND fix Ubuntu problems, with an AI co-pilot.")
    ap.add_argument("-c", "--config", help="config file (default: /etc/hostmedic/config.yaml, ~/.config/hostmedic/config.yaml)")
    ap.add_argument("--no-ai", action="store_true", help="rules only, never call the model")
    ap.add_argument("--version", action="version", version=f"hostmedic {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="check vitals, change nothing")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--json", action="store_true")

    f = sub.add_parser("fix", help="scan and remediate (asks before each action unless --mode auto)")
    f.add_argument("--dry-run", action="store_true", help="show what would happen")
    f.add_argument("--mode", choices=["observe", "approve", "auto"])
    f.add_argument("--only", help="comma-separated action names to allow")
    f.add_argument("--checkup", action="store_true", help="also treat check-up findings (outdated/redundant)")

    w = sub.add_parser("watch", help="daemon: scan + remediate every interval")
    w.add_argument("--interval", type=int)
    w.add_argument("--dry-run", action="store_true")
    w.add_argument("--once", action="store_true")

    k = sub.add_parser("checkup", help="full health check-up -> HTML report with AI doctor's summary")
    k.add_argument("--no-summary", action="store_true")
    k.add_argument("--open", action="store_true", help="open the report in a browser")

    q = sub.add_parser("ask", help="ask the AI about this machine (read-only)")
    q.add_argument("question", nargs="+")

    r = sub.add_parser("run", help="run one catalogue action directly")
    r.add_argument("action")
    r.add_argument("params", nargs="*", help="key=value")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("-y", "--yes", action="store_true")

    sub.add_parser("pending", help="list actions queued for approval by the watch service")
    ap_ = sub.add_parser("approve", help="approve and run a queued action")
    ap_.add_argument("id")
    rj = sub.add_parser("reject", help="drop a queued action")
    rj.add_argument("id")

    h = sub.add_parser("history", help="show the audit log")
    h.add_argument("-n", type=int, default=30)
    h.add_argument("--all", action="store_true", help="include scans")

    sub.add_parser("actions", help="list the action catalogue")
    d = sub.add_parser("du", help="biggest directories on a filesystem")
    d.add_argument("path", nargs="?", default="/")
    sub.add_parser("config", help="print effective config")

    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    _CFG = cfg
    if getattr(args, "mode", None):
        cfg["mode"] = args.mode
    use_ai = False if args.no_ai else None

    if args.cmd == "scan":
        findings = C.run_checks(C.VITALS, cfg)
        if args.json:
            print(json.dumps([f.to_dict() for f in findings], indent=1, default=str))
        else:
            print_findings(findings, args.verbose)
        return 2 if any(f.severity == Severity.CRITICAL for f in findings) else 1 if findings else 0

    if args.cmd == "fix":
        eng = Engine(cfg, dry_run=args.dry_run, prompt=tty_prompt, use_ai=use_ai)
        only = set(args.only.split(",")) if args.only else None
        with action_lock(cfg):
            print(c(f"mode={cfg['mode']} max_auto_risk={cfg['policy']['max_auto_risk']}"
                    f"{' DRY-RUN' if args.dry_run else ''}{'' if A.is_root() else ' (not root: root-only actions will fail)'}",
                    code="\033[2m"))
            if args.checkup:
                print("running check-up…")
                findings, path, _ = eng.checkup(with_ai=False)
                print_findings(findings)
                results = eng.remediate(findings, only, min_severity=Severity.INFO, budget=50)
            else:
                findings = eng.scan()
                print_findings(findings)
                results = eng.remediate(findings, only)
        freed = sum(r.freed_bytes for r in results)
        print(f"\n{sum(r.ok for r in results)}/{len(results)} actions succeeded" + (f", {human_bytes(freed)} freed" if freed else ""))
        return 0

    if args.cmd == "watch":
        interval = args.interval or cfg["watch"]["interval_s"]
        eng = Engine(cfg, dry_run=args.dry_run, prompt=None, use_ai=use_ai)
        stop = {"flag": False}
        signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
        print(f"hostmedic watch: every {interval}s, mode={cfg['mode']}, root={A.is_root()}, ai={eng.use_ai}", flush=True)
        while not stop["flag"]:
            t0 = time.time()
            try:
                with action_lock(cfg):
                    findings, results = eng.cycle()
                if findings:
                    print(time.strftime("%H:%M:%S"), "; ".join(f"[{f.severity}] {f.summary}" for f in findings), flush=True)
            except SystemExit as e:
                print(e, flush=True)
            except Exception as e:  # the daemon must survive anything
                print(f"cycle error: {e!r}", flush=True)
                eng.audit("cycle_error", error=repr(e))
            if args.once:
                break
            while not stop["flag"] and time.time() - t0 < interval:
                time.sleep(1)
        return 0

    if args.cmd == "checkup":
        eng = Engine(cfg, use_ai=use_ai)
        print("🩺 full check-up (this can take a few minutes)…")
        findings, path, summary = eng.checkup(with_ai=not args.no_summary,
                                              progress=lambda n: print(c(f"   examining {n}…", code="\033[2m"), flush=True))
        print()
        print_findings(findings)
        if summary:
            print("\n" + summary)
        print(f"\nreport: {path}")
        if args.open:
            os.system(f"xdg-open '{path}' >/dev/null 2>&1 &")
        return 0

    if args.cmd == "ask":
        facts = {"snapshot": C.system_snapshot(), "findings": ai.findings_payload(C.run_checks(C.VITALS, cfg)),
                 "top_processes": C.proc_snapshot(15, 1.0),
                 "failed_units": C.sh(["systemctl", "--failed", "--no-legend", "--plain"]),
                 "recent_errors": C.sh(["journalctl", "-p", "err", "--since", "-1h", "-n", "40", "--no-pager", "-o", "cat"])[-3000:],
                 "biggest_dirs_root": [(p, human_bytes(s)) for p, s in C.top_dirs("/", 12)] if A.is_root() else "need root",
                 "catalogue": A.catalogue_for_prompt()}
        try:
            print(ai.ask(cfg, " ".join(args.question), facts))
        except ai.AIError as e:
            print(f"AI unavailable: {e}")
            return 1
        return 0

    if args.cmd == "run":
        params = {}
        for p in args.params:
            key, _, val = p.partition("=")
            params[key] = int(val) if val.isdigit() else val
        req = ActionRequest(args.action, params, "manual", "user")
        try:
            spec, _ = A.validate_request(req, cfg)
        except A.ActionError as e:
            print(f"✗ {e}")
            return 1
        print(A.execute(req, cfg, dry_run=True).message)
        if args.dry_run:
            return 0
        if not args.yes and input(f"run [{spec.risk}] {req.key()}? [y/N] ").lower() not in ("y", "yes"):
            return 1
        eng = Engine(cfg, prompt=lambda *a: True)
        with action_lock(cfg):
            res = A.execute(req, cfg, dry_run=False)
            eng.audit("action", result=res.to_dict(), risk=str(spec.risk), context="manual run")
        print(("✓ " if res.ok else "✗ ") + res.message + (f" (+{human_bytes(res.freed_bytes)})" if res.freed_bytes else ""))
        if res.output:
            print(res.output[-1500:])
        return 0 if res.ok else 1

    if args.cmd in ("pending", "approve", "reject"):
        eng = Engine(cfg)
        eng.expire_pending()
        if args.cmd == "pending":
            if not eng.state["pending"]:
                print("nothing awaiting approval")
            for pid, item in eng.state["pending"].items():
                r = item["request"]
                age = int((time.time() - item["ts"]) / 60)
                print(f"[{pid}] {item['risk']:<11} {ActionRequest(**r).key()}  ({r['source']}, {age} min ago)\n"
                      f"           {item['context']}  {('- ' + r['reason']) if r['reason'] else ''}")
        elif args.cmd == "approve":
            with action_lock(cfg):
                res = eng.approve(args.id)
            return 0 if res and res.ok else 1
        else:
            dropped = eng.state["pending"].pop(args.id, None)
            eng._save_state()
            eng.audit("action_rejected_by_user", id=args.id)
            print("dropped" if dropped else "no such id")
        return 0

    if args.cmd == "history":
        try:
            lines = cfg.audit_log.read_text().splitlines()
        except OSError:
            print("no history yet")
            return 0
        recs = [json.loads(l) for l in lines]
        if not args.all:
            recs = [r for r in recs if r["event"] != "scan"]
        for r in recs[-args.n:]:
            if r["event"] == "action":
                res = r["result"]
                msg = ("✓ " if res["ok"] else "✗ ") + ("[dry] " if res["dry_run"] else "") + res["message"]
            elif r["event"] == "ai_plan":
                msg = r["diagnosis"]
            else:
                msg = json.dumps({k: v for k, v in r.items() if k not in ("ts", "event", "host", "user", "dry_run")},
                                 default=str)[:160]
            print(f"{r['ts']}  {r['event']:<18} {msg}")
        return 0

    if args.cmd == "actions":
        for s in A.REGISTRY.values():
            print(f"{s.name:<24} {str(s.risk):<12} {'root' if s.needs_root else '    '}  {s.description}")
            for k, v in s.params.items():
                print(f"{'':<42}{k}: {v}")
        return 0

    if args.cmd == "du":
        for p, s in C.top_dirs(args.path, 25):
            print(f"{human_bytes(s):>12}  {p}")
        return 0

    if args.cmd == "config":
        print(f"# loaded from: {cfg.path or 'built-in defaults'}")
        print(json.dumps(cfg, indent=2, default=str))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

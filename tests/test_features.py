"""Sensors parsing, ack/snooze, trigger inbox, undo journal, escalation."""
import json
import subprocess
import sys
import time

import psutil
import pytest

from hostmedic import actions as A
from hostmedic import checks as C
from hostmedic import rollback as R
from hostmedic.config import DEFAULTS, Config, _merge
from hostmedic.engine import Engine, consume_triggers, post_trigger
from hostmedic.models import ActionRequest, Finding, Severity


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Config, "state_dir", property(lambda self: tmp_path / "state"))
    (tmp_path / "state").mkdir()
    c = Config(_merge(DEFAULTS, {"ai": {"enabled": False}, "notify": {"desktop": False},
                                 "inbox_dir": str(tmp_path / "no-system-inbox")}))
    return c


# ---------------------------------------------------------------- parsers

def test_parse_needrestart():
    out = """NEEDRESTART-VER: 3.11
NEEDRESTART-KCUR: 7.0.0-38-generic
NEEDRESTART-KEXP: 7.0.0-41-generic
NEEDRESTART-KSTA: 3
NEEDRESTART-UCSTA: 1
NEEDRESTART-SVC: nginx.service
NEEDRESTART-SVC: php8.3-fpm.service
NEEDRESTART-SESS: evillair @ session #2
"""
    r = C.parse_needrestart(out)
    assert r["kernel_status"] == 3 and r["kernel_expected"] == "7.0.0-41-generic"
    assert r["services"] == ["nginx.service", "php8.3-fpm.service"]
    assert r["microcode"] == 1 and len(r["sessions"]) == 1


def test_parse_lynis():
    text = """hardening_index=58
warning[]=SSH-7408|Root login allowed|-|-|
suggestion[]=AUTH-9230|Configure password hashing rounds|-|-|
suggestion[]=PKGS-7370|Install debsums|-|-|
"""
    r = C.parse_lynis(text)
    assert r["hardening_index"] == 58
    assert r["warnings"] == [["SSH-7408", "Root login allowed"]]
    assert len(r["suggestions"]) == 2


def test_rmlint_groups():
    entries = [{"description": "header"},
               {"type": "duplicate_file", "path": "/a", "size": 10, "is_original": True},
               {"type": "duplicate_file", "path": "/b", "size": 10, "is_original": False},
               {"type": "duplicate_file", "path": "/c", "size": 20, "is_original": True},
               {"type": "duplicate_file", "path": "/d", "size": 20, "is_original": False},
               {"type": "duplicate_file", "path": "/e", "size": 20, "is_original": False},
               {"type": "emptydir", "path": "/x"}, {"aborted": False}]
    assert C.rmlint_groups(entries) == [(10, ["/a", "/b"]), (20, ["/c", "/d", "/e"])]


def test_flatpak_only_flags_unused_desktop_platforms():
    apps = "org.kde.Platform/x86_64/6.11\norg.freedesktop.Platform/x86_64/25.08\n"
    runtimes = ("org.freedesktop.Platform/x86_64/24.08\norg.freedesktop.Platform.GL.default/x86_64/25.08\n"
                "org.kde.Platform/x86_64/6.10\norg.kde.Platform/x86_64/6.11\norg.gnome.Platform/x86_64/50\n")
    # freedesktop base and GL extensions are never flagged (other platforms build on them)
    assert C.unused_flatpak_platforms(apps, runtimes) == ["org.kde.Platform/x86_64/6.10", "org.gnome.Platform/x86_64/50"]


# ---------------------------------------------------------------- ack / snooze

def test_ack_glob_and_expiry(cfg):
    e = Engine(cfg)
    f1 = Finding("failed_unit", Severity.WARNING, "vmware failed", subject="vmware.service")
    f2 = Finding("failed_unit", Severity.WARNING, "nginx failed", subject="nginx.service")
    f3 = Finding("duplicates", Severity.INFO, "dupes")
    e.ack("failed_unit:vmware.*", None)
    e.ack("duplicates", 3600)
    active, supp = e.filter([f1, f2, f3])
    assert active == [f2] and set(map(id, supp)) == {id(f1), id(f3)}
    e.state["acks"]["duplicates"]["until"] = time.time() - 1      # expire it
    active, _ = e.filter([f3])
    assert active == [f3] and "duplicates" not in e.state["acks"]


def test_acked_findings_are_not_remediated(cfg):
    cfg["mode"] = "auto"
    e = Engine(cfg)
    e.ack("disk:/", None)
    called = []
    e.scan = lambda: [Finding("disk", Severity.CRITICAL, "full", {"mount": "/"}, [ActionRequest("apt_clean")], subject="/")]
    e.perform = lambda req, ctx="": called.append(req)
    e.cycle()
    assert called == []


# ---------------------------------------------------------------- trigger inbox

def test_trigger_roundtrip(cfg):
    post_trigger(cfg, "netdata: disk_space._ CRITICAL")
    post_trigger(cfg, "x" * 5000)
    reasons = consume_triggers(cfg)
    assert len(reasons) == 2 and reasons[0].startswith("netdata:")
    assert len(reasons[1]) < 400                       # bounded
    assert consume_triggers(cfg) == []                 # consumed


# ---------------------------------------------------------------- undo

def test_kill_then_undo_relaunches(cfg, tmp_path):
    marker = tmp_path / "relaunched"
    code = f"import time,pathlib; pathlib.Path({str(marker)!r}).touch(); time.sleep(30)"
    p = subprocess.Popen([sys.executable, "-c", code])
    time.sleep(0.5)
    marker.unlink()
    proc = psutil.Process(p.pid)
    res = A.execute(ActionRequest("kill_process", {"pid": p.pid, "expected_name": proc.name(),
                                                   "create_time": proc.create_time()}), cfg, dry_run=False)
    p.wait(5)
    assert res.ok and res.undo_id
    rec = R.load_record(cfg, res.undo_id)
    assert rec["data"]["cmdline"][-1] == code
    assert not any("TOKEN" in k or "KEY" in k for k in rec["data"]["env"])   # secrets never stored
    msg = A.undo(res.undo_id, cfg)
    assert "relaunched" in msg
    for _ in range(50):
        if marker.exists():
            break
        time.sleep(0.1)
    assert marker.exists()
    with pytest.raises(A.ActionError, match="already undone"):
        A.undo(res.undo_id, cfg)
    for q in psutil.process_iter(["cmdline"]):
        if q.info["cmdline"] and q.info["cmdline"][-1] == code:
            q.kill()


def test_dry_run_creates_no_undo_record(cfg):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.2)
        proc = psutil.Process(p.pid)
        res = A.execute(ActionRequest("kill_process", {"pid": p.pid, "expected_name": proc.name()}), cfg, dry_run=True)
        assert res.ok and res.undo_id is None and R.list_records(cfg) == []
    finally:
        p.kill()


def test_snapshot_required_aborts_when_unavailable(cfg, monkeypatch):
    cfg["rollback"]["require_snapshot"] = True
    monkeypatch.setattr(A, "is_root", lambda: True)
    monkeypatch.setattr(R, "snapshot_status", lambda: (False, "timeshift not installed"))
    ran = []
    monkeypatch.setattr(A.REGISTRY["security_updates"], "run", lambda *a: ran.append(1) or ("x", ""))
    res = A.execute(ActionRequest("security_updates"), cfg, dry_run=False)
    assert not res.ok and "snapshot required" in res.message and ran == []


# ---------------------------------------------------------------- escalation ladder

def test_cpu_hog_escalation(cfg, monkeypatch):
    cfg["thresholds"]["proc_cpu_sustain_s"] = 10
    row = {"pid": 4242, "name": "burn", "user": "u", "cpu_pct": 100.0, "mem_pct": 1.0, "rss": 1,
           "create_time": 1.0, "cmd": "burn", "status": "running"}
    monkeypatch.setattr(C, "proc_snapshot", lambda *a, **k: [row])
    nice = {"v": 0}

    class FakeProc:
        def __init__(self, pid): pass
        def nice(self): return nice["v"]
    monkeypatch.setattr(C.psutil, "Process", FakeProc)
    C._cpu_since.clear()
    C._cpu_since[(4242, 1.0)] = time.time() - 15          # sustained 15 s
    [f] = C.check_processes(cfg)
    assert [s.action for s in f.suggestions] == ["renice_process"]
    nice["v"] = 15                                          # reniced, still hogging but not long enough
    [f] = C.check_processes(cfg)
    assert f.suggestions == []
    C._cpu_since[(4242, 1.0)] = time.time() - 31            # > 3x sustain
    [f] = C.check_processes(cfg)
    assert [s.action for s in f.suggestions] == ["kill_process"]

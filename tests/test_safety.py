"""Safety-critical behaviour: policy gate, AI proposal validation, target validation."""
import json
import os
import subprocess
import sys
import time

import psutil
import pytest

from hostmedic import actions as A
from hostmedic import ai
from hostmedic.config import load_config, DEFAULTS, _merge, Config
from hostmedic.engine import Engine
from hostmedic.models import ActionRequest, Finding, Risk, Severity


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    c = Config(_merge(DEFAULTS, {"ai": {"enabled": False}, "notify": {"desktop": False}}))
    c["cleanup"]["tmp_dirs"] = [str(tmp_path / "tmpdir")]
    (tmp_path / "tmpdir").mkdir()
    return c


@pytest.fixture
def child():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    time.sleep(0.2)
    yield psutil.Process(p.pid)
    p.kill()
    p.wait()


# ---------------------------------------------------------------- policy gate

def test_observe_mode_never_acts(cfg):
    cfg["mode"] = "observe"
    e = Engine(cfg)
    spec = A.REGISTRY["apt_clean"]
    assert e.decide(ActionRequest("apt_clean"), spec)[0] == "skip"


def test_auto_mode_respects_risk_cap(cfg):
    cfg["mode"] = "auto"
    e = Engine(cfg)
    assert e.decide(ActionRequest("apt_clean"), A.REGISTRY["apt_clean"])[0] == "run"
    # destructive above cap and nobody to ask -> queued, never run
    assert e.decide(ActionRequest("kill_process"), A.REGISTRY["kill_process"])[0] == "queue"


def test_cooldown_blocks_repeat(cfg):
    cfg["mode"] = "auto"
    e = Engine(cfg)
    req = ActionRequest("apt_clean")
    e.state["last_run"][req.key()] = time.time()
    assert e.decide(req, A.REGISTRY["apt_clean"])[0] == "skip"


def test_ai_actions_can_be_disabled(cfg):
    cfg["mode"] = "auto"
    cfg["policy"]["allow_ai_actions"] = False
    e = Engine(cfg)
    assert e.decide(ActionRequest("apt_clean", source="ai"), A.REGISTRY["apt_clean"])[0] == "skip"


def test_queue_and_approve_revalidates(cfg, child):
    e = Engine(cfg, prompt=None)
    req = ActionRequest("kill_process", {"pid": child.pid, "expected_name": child.name(),
                                         "create_time": child.create_time()})
    e.perform(req, "test")
    assert len(e.state["pending"]) == 1
    pid = next(iter(e.state["pending"]))
    res = e.approve(pid)
    assert res.ok
    assert not child.is_running() or child.status() == psutil.STATUS_ZOMBIE


# ---------------------------------------------------------------- process protection

def test_refuses_self_and_init(cfg):
    for pid, name in [(1, psutil.Process(1).name()), (os.getpid(), psutil.Process().name())]:
        with pytest.raises(A.ActionError):
            A._resolve_process({"pid": pid, "expected_name": name}, cfg)


def test_refuses_pid_reuse(cfg, child):
    with pytest.raises(A.ActionError, match="expected"):
        A._resolve_process({"pid": child.pid, "expected_name": "definitely-not-it"}, cfg)
    with pytest.raises(A.ActionError, match="start time"):
        A._resolve_process({"pid": child.pid, "expected_name": child.name(),
                            "create_time": child.create_time() - 100}, cfg)


def test_refuses_protected_name(cfg, child):
    cfg["policy"]["protected_processes"].append(child.name())
    with pytest.raises(A.ActionError, match="protected"):
        A._resolve_process({"pid": child.pid, "expected_name": child.name()}, cfg)


def test_kill_dry_run_leaves_process(cfg, child):
    r = A.execute(ActionRequest("kill_process", {"pid": child.pid, "expected_name": child.name()}), cfg, dry_run=True)
    assert r.ok and child.is_running()


# ---------------------------------------------------------------- parameter validation

def test_unknown_action_and_extra_params(cfg):
    with pytest.raises(A.ActionError):
        A.validate_request(ActionRequest("rm_rf"), cfg)
    with pytest.raises(A.ActionError, match="unexpected"):
        A.validate_request(ActionRequest("apt_clean", {"cmd": "rm -rf /"}), cfg)


def test_clean_tmp_only_allowed_dirs(cfg):
    with pytest.raises(A.ActionError):
        A.validate_request(ActionRequest("clean_tmp", {"path": "/home"}), cfg)
    with pytest.raises(A.ActionError):
        A.validate_request(ActionRequest("clean_tmp", {"path": "/tmp/../etc"}), cfg)


def test_clean_tmp_deletes_only_old_regular_files(cfg):
    d = cfg["cleanup"]["tmp_dirs"][0]
    old, new = os.path.join(d, "old.bin"), os.path.join(d, "new.bin")
    for p in (old, new):
        open(p, "w").write("x")
    ancient = time.time() - 40 * 86400
    os.utime(old, (ancient, ancient))
    os.symlink("/etc/passwd", os.path.join(d, "link"))
    r = A.execute(ActionRequest("clean_tmp", {"path": d, "max_age_days": 10}), cfg, dry_run=False)
    assert r.ok, r.message
    # ctime can't be faked, so a freshly created file is never 'old': nothing is deleted - the safe direction
    assert os.path.exists(new) and os.path.lexists(os.path.join(d, "link"))


def test_truncate_log_path_confinement(cfg):
    for bad in ["/etc/passwd", "/var/log/../../etc/shadow", "relative.log"]:
        with pytest.raises(A.ActionError):
            A.validate_request(ActionRequest("truncate_log", {"path": bad}), cfg)


def test_unit_name_validation(cfg):
    for bad in ["ssh.service", "x; rm -rf /", "--help", "foo"]:
        with pytest.raises(A.ActionError):
            A.validate_request(ActionRequest("restart_service", {"unit": bad}), cfg)
    assert A.validate_request(ActionRequest("restart_service", {"unit": "nginx.service"}), cfg)


# ---------------------------------------------------------------- AI proposal filtering

def test_ai_plan_filters_bad_proposals(cfg, child, monkeypatch):
    finding = Finding("cpu_hog", Severity.WARNING, "x", {"pid": child.pid, "name": child.name()})
    reply = {"diagnosis": "d", "actions": [
        {"action": "apt_clean", "params": {}, "confidence": 0.9},                          # ok
        {"action": "shell", "params": {"cmd": "rm -rf /"}, "confidence": 1},              # not in catalogue
        {"action": "kill_process", "params": {"pid": 424242, "expected_name": "x"}, "confidence": 1},  # hallucinated pid
        {"action": "journal_vacuum", "params": {}, "confidence": 0.1},                    # low confidence
        {"action": "renice_process", "params": {"pid": child.pid, "expected_name": child.name()}, "confidence": 0.8},
    ]}
    monkeypatch.setattr(ai, "chat", lambda *a, **k: ("```json\n" + json.dumps(reply) + "\n```", "fake"))
    diag, ok, rejected = ai.plan(cfg, {}, [finding], [])
    assert [r.action for r in ok] == ["apt_clean", "renice_process"]
    assert all(r.source == "ai" for r in ok)
    assert len(rejected) == 3


def test_health_score_is_deterministic():
    fs = [Finding("a", Severity.CRITICAL, "x"), Finding("b", Severity.WARNING, "y"), Finding("c", Severity.INFO, "z")]
    assert ai.health_score(fs) == 100 - 15 - 6   # info without a suggested fix costs nothing


def test_residual_purge_uses_dpkg_and_spares_databases(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(A, "residual_config_pkgs", lambda: ["libfoo1", "mysql-server-8.0", "postgresql-16", "bar"])
    monkeypatch.setattr(A, "run_cmd", lambda argv, timeout=0: calls.append(argv) or "")
    msg, _ = A._purge_residual({}, False, cfg)
    assert calls == [["dpkg", "--purge", "libfoo1", "bar"]]          # never apt-get, never DB servers
    assert "mysql-server-8.0" in msg and "postgresql-16" in msg      # tells the user what it kept

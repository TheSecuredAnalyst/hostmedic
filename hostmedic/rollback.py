"""Reversibility: system snapshots before package changes, and an undo journal per action.

Two layers:
- snapshot: Timeshift (if configured) before actions flagged `snapshot=True`
  (autoremove, purge configs, security updates). Whole-system rollback.
- undo record: action-specific data captured *before* running (a killed process's
  command line, the packages autoremove removed, a tarball of purged config files).
  `hostmedic undo <id>` replays it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path


class SnapshotError(Exception):
    pass


def _timeshift(argv: list[str], timeout: int) -> str:
    cp = subprocess.run(["timeshift", *argv], capture_output=True, text=True, timeout=timeout,
                        env={**os.environ, "LC_ALL": "C"})
    out = cp.stdout + cp.stderr
    if cp.returncode != 0:
        raise SnapshotError(f"timeshift {' '.join(argv)} exited {cp.returncode}: {out[-400:]}")
    return out


def snapshot_status() -> tuple[bool, str]:
    """(usable, explanation). Usable = installed, configured, root, and has a baseline snapshot."""
    if not shutil.which("timeshift"):
        return False, "timeshift not installed"
    if os.geteuid() != 0:
        return False, "snapshots need root"
    if not Path("/etc/timeshift/timeshift.json").exists():
        return False, "timeshift not configured (run timeshift-gtk once)"
    try:
        out = _timeshift(["--list", "--scripted"], 120)
    except (SnapshotError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    n = len(re.findall(r"^\s*\d+\s+>\s+\S+", out, re.M))
    if n == 0:
        # the first rsync snapshot copies the whole system - never do that unattended
        return False, "timeshift has no baseline snapshot yet; create one manually first"
    return True, f"timeshift ready ({n} snapshots)"


def take_snapshot(label: str, cfg: dict) -> str:
    """Create a snapshot and return its name, or raise SnapshotError."""
    rb = cfg["rollback"]
    if rb["snapshot"] == "off":
        raise SnapshotError("snapshots disabled (rollback.snapshot: off)")
    ok, why = snapshot_status()
    if not ok:
        raise SnapshotError(why)
    st = os.statvfs("/")
    free_gb = st.f_bavail * st.f_frsize / 1024**3
    if free_gb < rb["min_free_gb"]:
        raise SnapshotError(f"only {free_gb:.1f} GiB free, need {rb['min_free_gb']} for a snapshot")
    out = _timeshift(["--create", "--scripted", "--comments", f"hostmedic: {label}"[:100], "--tags", "O"],
                     int(rb["timeout_s"]))
    m = re.search(r"Tagged snapshot '([^']+)'", out) or re.search(r"snapshot saved successfully.*?\(([^)]+)\)", out, re.I)
    if not m:
        m = re.search(r"(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})", out)
    if not m:
        raise SnapshotError(f"could not parse snapshot name from: {out[-300:]}")
    return m.group(1)


# ---------------------------------------------------------------------- undo journal

def undo_dir(cfg) -> Path:
    d = cfg.state_dir / "undo"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def new_record(cfg, action: str, params: dict, data: dict | None, snapshot: str | None) -> str:
    rid = time.strftime("%m%d-") + uuid.uuid4().hex[:6]
    rec = {"id": rid, "ts": time.time(), "action": action, "params": params,
           "data": data or {}, "snapshot": snapshot, "undone": False}
    p = undo_dir(cfg) / f"{rid}.json"
    p.write_text(json.dumps(rec, indent=1, default=str))
    os.chmod(p, 0o600)        # may hold command lines / env of killed processes
    return rid


def list_records(cfg, limit: int = 30) -> list[dict]:
    recs = []
    for p in undo_dir(cfg).glob("*.json"):
        try:
            recs.append(json.loads(p.read_text()))
        except (OSError, json.JSONDecodeError):
            pass
    return sorted(recs, key=lambda r: -r["ts"])[:limit]


def load_record(cfg, rid: str) -> dict:
    p = undo_dir(cfg) / f"{rid}.json"
    if not p.exists() or "/" in rid:
        raise KeyError(rid)
    return json.loads(p.read_text())


def mark_undone(cfg, rid: str, message: str) -> None:
    p = undo_dir(cfg) / f"{rid}.json"
    rec = json.loads(p.read_text())
    rec.update(undone=True, undone_ts=time.time(), undo_message=message)
    p.write_text(json.dumps(rec, indent=1, default=str))


def prune(cfg, keep_days: int = 30) -> None:
    cutoff = time.time() - keep_days * 86400
    for p in undo_dir(cfg).iterdir():
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            pass

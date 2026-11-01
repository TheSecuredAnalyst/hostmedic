"""The action catalogue: the ONLY things hostmedic can ever do to the system.

Neither rules nor the AI can run arbitrary commands. They can only request one of
these actions by name, with parameters that each action validates strictly.
Every action supports dry-run and reports bytes freed where applicable.
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import psutil

from .models import ActionRequest, ActionResult, Risk, human_bytes


class ActionError(Exception):
    """Raised when parameters fail validation or the target is not allowed."""


@dataclass
class ActionSpec:
    name: str
    risk: Risk
    needs_root: bool
    description: str
    params: dict[str, str]                                  # name -> human description (for AI + docs)
    run: Callable[[dict, bool, dict], tuple[str, str]]      # (params, dry_run, cfg) -> (message, output)
    measure_path: Callable[[dict], str | None] | None = None  # filesystem to measure freed space on
    validate: Callable[[dict, dict], dict] | None = None    # returns normalised params or raises
    snapshot: bool = False                                  # take a system snapshot first (package changes)
    prepare_undo: Callable[[dict, dict], dict | None] | None = None  # capture state BEFORE running
    undo: Callable[[dict, dict], str] | None = None         # (undo_data, cfg) -> message


REGISTRY: dict[str, ActionSpec] = {}


def register(spec: ActionSpec) -> ActionSpec:
    REGISTRY[spec.name] = spec
    return spec


# --------------------------------------------------------------------------- helpers

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:\\-]{1,200}\.(service|socket|timer|mount|path)$")


def is_root() -> bool:
    return os.geteuid() == 0


def run_cmd(argv: list[str], timeout: int = 600) -> str:
    """Run a command without a shell. Raises ActionError on failure."""
    if not shutil.which(argv[0]):
        raise ActionError(f"{argv[0]} not installed")
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"})
    except subprocess.TimeoutExpired as e:
        raise ActionError(f"{' '.join(argv)} timed out after {timeout}s") from e
    out = (cp.stdout + cp.stderr).strip()
    if cp.returncode != 0:
        raise ActionError(f"{' '.join(argv)} exited {cp.returncode}: {out[-500:]}")
    return out


def free_bytes(path: str) -> int:
    try:
        st = os.statvfs(path)
        return st.f_bavail * st.f_frsize
    except OSError:
        return 0


def dir_size(path: Path) -> int:
    total = 0
    for root, dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def human_homes() -> list[tuple[str, Path, int]]:
    """(user, home, uid) for real login users. Non-root sees only itself."""
    if not is_root():
        pw = pwd.getpwuid(os.geteuid())
        return [(pw.pw_name, Path(pw.pw_dir), pw.pw_uid)]
    out = []
    for pw in pwd.getpwall():
        if pw.pw_uid >= 1000 and pw.pw_uid < 65534 and Path(pw.pw_dir).is_dir():
            out.append((pw.pw_name, Path(pw.pw_dir), pw.pw_uid))
    return out


def _self_ancestry() -> set[int]:
    pids = set()
    try:
        p = psutil.Process()
        while p:
            pids.add(p.pid)
            p = p.parent()
    except psutil.Error:
        pass
    return pids


def protection_reason(proc: psutil.Process, cfg: dict) -> str | None:
    """Return why a process must not be touched, or None if it may be."""
    pol = cfg["policy"]
    try:
        if proc.pid <= 2:
            return "pid 1/2 (init / kthreadd)"
        if proc.pid in _self_ancestry():
            return "hostmedic itself or its parent chain"
        if proc.ppid() == 2:
            return "kernel thread"
        name = proc.name()
        exe_base = os.path.basename(proc.exe()) if proc.exe() else ""
        protected = {p.lower() for p in pol["protected_processes"]}
        if name.lower() in protected or exe_base.lower() in protected:
            return f"'{name}' is in protected_processes"
        user = proc.username()
        if user in pol.get("protected_users", []):
            return f"owned by protected user {user}"
        if not is_root() and proc.uids().real != os.geteuid():
            return f"owned by {user}; need root"
    except psutil.AccessDenied:
        # exe() can be denied for other users' processes; fall back to name check only
        try:
            if proc.name().lower() in {p.lower() for p in pol["protected_processes"]}:
                return "protected process"
        except psutil.Error:
            pass
        if not is_root():
            return "access denied; need root"
    except psutil.NoSuchProcess:
        return "process no longer exists"
    return None


def _resolve_process(params: dict, cfg: dict) -> psutil.Process:
    try:
        pid = int(params["pid"])
    except (KeyError, TypeError, ValueError):
        raise ActionError("pid (int) is required")
    expected = params.get("expected_name")
    if not expected:
        raise ActionError("expected_name is required (guards against PID reuse)")
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except psutil.NoSuchProcess:
        raise ActionError(f"pid {pid} no longer exists")
    if name != expected:
        raise ActionError(f"pid {pid} is now '{name}', expected '{expected}' (PID reused?)")
    created = params.get("create_time")
    if created is not None and abs(proc.create_time() - float(created)) > 1:
        raise ActionError(f"pid {pid} start time changed (PID reused)")
    reason = protection_reason(proc, cfg)
    if reason:
        raise ActionError(f"refusing to touch pid {pid} ({name}): {reason}")
    return proc


# --------------------------------------------------------------------------- disk actions

def _journal_usage() -> int:
    try:
        out = run_cmd(["journalctl", "--disk-usage"], timeout=60)
    except ActionError:
        return 0
    m = re.search(r"take up ([\d.]+)([KMGT]?)B?", out)
    if not m:
        return 0
    mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}[m.group(2)]
    return int(float(m.group(1)) * mult)


def _journal_vacuum(p, dry, cfg):
    target = int(p.get("target_mb") or cfg["cleanup"]["journal_target_mb"])
    usage = _journal_usage()
    if dry:
        return f"would vacuum journal from {human_bytes(usage)} down to {target} MiB", ""
    out = run_cmd(["journalctl", f"--vacuum-size={target}M"])
    return f"journal vacuumed to <= {target} MiB (was {human_bytes(usage)})", out


register(ActionSpec(
    "journal_vacuum", Risk.SAFE, True,
    "Shrink systemd journal to a target size (oldest entries removed first).",
    {"target_mb": "optional int, target journal size in MiB"},
    _journal_vacuum, measure_path=lambda p: "/var/log/journal",
    validate=lambda p, c: {"target_mb": max(50, int(p.get("target_mb") or c["cleanup"]["journal_target_mb"]))},
))


def _apt_clean(p, dry, cfg):
    size = dir_size(Path("/var/cache/apt/archives"))
    if dry:
        return f"would clear apt package cache ({human_bytes(size)})", ""
    return f"apt cache cleared ({human_bytes(size)})", run_cmd(["apt-get", "clean"])


register(ActionSpec(
    "apt_clean", Risk.SAFE, True, "Delete downloaded .deb files in /var/cache/apt.",
    {}, _apt_clean, measure_path=lambda p: "/var/cache/apt",
))


def _apt_autoremove(p, dry, cfg):
    sim = run_cmd(["apt-get", "-s", "autoremove", "--purge"], timeout=120)
    pkgs = re.findall(r"^Purg (\S+)", sim, re.M) or re.findall(r"^Remv (\S+)", sim, re.M)
    if not pkgs:
        return "nothing to autoremove", ""
    if dry:
        return f"would autoremove {len(pkgs)} packages: {', '.join(pkgs[:15])}", ""
    out = run_cmd(["apt-get", "-y", "autoremove", "--purge"], timeout=1800)
    return f"autoremoved {len(pkgs)} packages (incl. old kernels)", out


register(ActionSpec(
    "apt_autoremove", Risk.MODERATE, True,
    "Remove packages no longer needed, including old kernels.",
    {}, _apt_autoremove, measure_path=lambda p: "/usr",
))


def _snap_disabled() -> list[tuple[str, str]]:
    try:
        out = run_cmd(["snap", "list", "--all"], timeout=60)
    except ActionError:
        return []
    revs = []
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 6 and "disabled" in cols[-1]:
            revs.append((cols[0], cols[2]))
    return revs


def _snap_remove_disabled(p, dry, cfg):
    revs = _snap_disabled()
    if not revs:
        return "no disabled snap revisions", ""
    desc = ", ".join(f"{n}@{r}" for n, r in revs)
    if dry:
        return f"would remove {len(revs)} disabled snap revisions: {desc}", ""
    outs = []
    for name, rev in revs:
        try:
            outs.append(run_cmd(["snap", "remove", name, f"--revision={rev}"], timeout=300))
        except ActionError as e:
            outs.append(str(e))
    return f"removed disabled snap revisions: {desc}", "\n".join(outs)


register(ActionSpec(
    "snap_remove_disabled", Risk.SAFE, True,
    "Remove old (disabled) snap revisions kept after refreshes.",
    {}, _snap_remove_disabled, measure_path=lambda p: "/var/lib/snapd",
))


def _docker_prune(p, dry, cfg):
    if not shutil.which("docker"):
        raise ActionError("docker not installed")
    if dry:
        try:
            df = run_cmd(["docker", "system", "df"], timeout=60)
        except ActionError as e:
            df = str(e)
        return "would prune dangling images, stopped-build cache and stopped containers older than 24h (never volumes)", df
    outs = [
        run_cmd(["docker", "container", "prune", "-f", "--filter", "until=24h"], timeout=600),
        run_cmd(["docker", "image", "prune", "-f"], timeout=600),
        run_cmd(["docker", "builder", "prune", "-f"], timeout=600),
    ]
    return "docker pruned (dangling images, build cache, old stopped containers)", "\n".join(outs)


register(ActionSpec(
    "docker_prune", Risk.SAFE, True,
    "Prune dangling docker images, build cache and containers stopped >24h. Never touches volumes.",
    {}, _docker_prune, measure_path=lambda p: "/var/lib/docker",
))


def _validate_tmp(p, cfg):
    path = os.path.realpath(p.get("path") or "/tmp")
    allowed = [os.path.realpath(d) for d in cfg["cleanup"]["tmp_dirs"]]
    if path not in allowed:
        raise ActionError(f"{path} is not one of cleanup.tmp_dirs {allowed}")
    days = int(p.get("max_age_days") or cfg["thresholds"]["tmp_max_age_days"])
    if days < 1:
        raise ActionError("max_age_days must be >= 1")
    return {"path": path, "max_age_days": days}


def _clean_tmp(p, dry, cfg):
    root, days = Path(p["path"]), int(p["max_age_days"])
    cutoff = time.time() - days * 86400
    victims, total = [], 0
    for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
        # never descend into systemd private tmp dirs or X11 sockets
        dirs[:] = [d for d in dirs if not d.startswith(("systemd-private-", ".X11-unix", ".ICE-unix", "snap-private-tmp"))]
        for f in files:
            fp = os.path.join(dirpath, f)
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            import stat as _s
            if not _s.S_ISREG(st.st_mode):
                continue
            if max(st.st_mtime, st.st_atime, st.st_ctime) < cutoff:
                victims.append(fp)
                total += st.st_size
    if dry:
        return f"would delete {len(victims)} files ({human_bytes(total)}) older than {days}d in {root}", "\n".join(victims[:50])
    deleted = 0
    for fp in victims:
        try:
            os.unlink(fp)
            deleted += 1
        except OSError:
            pass
    return f"deleted {deleted} files ({human_bytes(total)}) older than {days}d in {root}", ""


register(ActionSpec(
    "clean_tmp", Risk.SAFE, False,
    "Delete regular files not accessed/modified for N days in an allowed tmp dir.",
    {"path": "one of cleanup.tmp_dirs, default /tmp", "max_age_days": "optional int"},
    _clean_tmp, measure_path=lambda p: p.get("path", "/tmp"), validate=_validate_tmp,
))


CORE_DIRS = [Path("/var/crash"), Path("/var/lib/systemd/coredump")]


def _clean_coredumps(p, dry, cfg):
    files = [f for d in CORE_DIRS if d.is_dir() for f in d.iterdir() if f.is_file() and not f.is_symlink()]
    total = sum(f.stat().st_size for f in files)
    if dry:
        return f"would delete {len(files)} crash dumps ({human_bytes(total)})", "\n".join(map(str, files[:30]))
    for f in files:
        try:
            f.unlink()
        except OSError:
            pass
    return f"deleted {len(files)} crash dumps ({human_bytes(total)})", ""


register(ActionSpec(
    "clean_coredumps", Risk.SAFE, True, "Delete crash reports in /var/crash and systemd coredumps.",
    {}, _clean_coredumps, measure_path=lambda p: "/var",
))


USER_CACHE_PATHS = [".cache/thumbnails", ".cache/pip", ".local/share/Trash/files",
                    ".local/share/Trash/info", ".cache/yarn", ".npm/_cacache"]


def _clean_user_caches(p, dry, cfg):
    report, total = [], 0
    for user, home, uid in human_homes():
        for rel in USER_CACHE_PATHS:
            d = home / rel
            if d.is_dir() and not d.is_symlink():
                s = dir_size(d)
                if s:
                    report.append((d, s))
                    total += s
    if dry:
        return (f"would clear {len(report)} cache/trash dirs ({human_bytes(total)})",
                "\n".join(f"{human_bytes(s):>10}  {d}" for d, s in report))
    for d, _ in report:
        for child in d.iterdir():
            try:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink()
            except OSError:
                pass
    return f"cleared {len(report)} cache/trash dirs ({human_bytes(total)})", ""


register(ActionSpec(
    "clean_user_caches", Risk.SAFE, False,
    "Empty thumbnail/pip/npm/yarn caches and the desktop Trash for human users.",
    {}, _clean_user_caches, measure_path=lambda p: "/home",
))


def _validate_log(p, cfg):
    path = os.path.realpath(str(p.get("path", "")))
    if not path.startswith("/var/log/"):
        raise ActionError("path must be under /var/log")
    fp = Path(path)
    if not fp.is_file() or Path(p.get("path", "")).is_symlink():
        raise ActionError(f"{path} is not a regular file")
    min_bytes = cfg["cleanup"]["large_log_mb"] * 1024 * 1024
    if fp.stat().st_size < min_bytes:
        raise ActionError(f"{path} is smaller than cleanup.large_log_mb; refusing")
    return {"path": path}


def _truncate_log(p, dry, cfg):
    fp = Path(p["path"])
    size = fp.stat().st_size
    if dry:
        return f"would truncate {fp} ({human_bytes(size)}) to 0 bytes, keeping the last 2 MiB in {fp}.hostmedic-tail", ""
    # keep a tail for forensics before truncating in place (open handles stay valid)
    with fp.open("rb") as src, open(f"{fp}.hostmedic-tail", "wb") as dst:
        src.seek(max(0, size - 2 * 1024 * 1024))
        shutil.copyfileobj(src, dst)
    os.truncate(fp, 0)
    return f"truncated {fp} (was {human_bytes(size)}); tail saved to {fp}.hostmedic-tail", ""


register(ActionSpec(
    "truncate_log", Risk.DESTRUCTIVE, True,
    "Truncate one oversized log file under /var/log in place (tail is preserved).",
    {"path": "absolute path to a file under /var/log larger than cleanup.large_log_mb"},
    _truncate_log, measure_path=lambda p: "/var/log", validate=_validate_log,
))


def _delete_rotated_logs(p, dry, cfg):
    days = max(7, int(p.get("older_than_days") or 14))
    cutoff = time.time() - days * 86400
    pat = re.compile(r"\.(\d+|gz|xz|bz2|zst)$|\.\d+\.(gz|xz|bz2|zst)$")
    victims, total = [], 0
    for dirpath, _, files in os.walk("/var/log", onerror=lambda e: None):
        if dirpath.startswith("/var/log/journal"):
            continue
        for f in files:
            if pat.search(f):
                fp = os.path.join(dirpath, f)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    victims.append(fp)
                    total += st.st_size
    if dry:
        return f"would delete {len(victims)} rotated logs older than {days}d ({human_bytes(total)})", "\n".join(victims[:50])
    for fp in victims:
        try:
            os.unlink(fp)
        except OSError:
            pass
    return f"deleted {len(victims)} rotated logs older than {days}d ({human_bytes(total)})", ""


register(ActionSpec(
    "delete_rotated_logs", Risk.MODERATE, True,
    "Delete already-rotated/compressed logs (*.1, *.gz ...) under /var/log older than N days (min 7).",
    {"older_than_days": "optional int >= 7, default 14"},
    _delete_rotated_logs, measure_path=lambda p: "/var/log",
))


# --------------------------------------------------------------------------- process actions

def _kill_process(p, dry, cfg):
    proc = _resolve_process(p, cfg)
    grace = int(cfg["policy"]["kill_grace_s"])
    info = f"pid {proc.pid} ({proc.name()}, user {proc.username()}, cmd: {' '.join(proc.cmdline())[:120]})"
    if dry:
        return f"would SIGTERM {info}, then SIGKILL after {grace}s if still alive", ""
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=grace)
        return f"terminated {info} with SIGTERM", ""
    except psutil.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        return f"killed {info} with SIGKILL after {grace}s grace", ""


register(ActionSpec(
    "kill_process", Risk.DESTRUCTIVE, False,
    "Gracefully terminate a process (SIGTERM, then SIGKILL after grace). Protected processes are refused.",
    {"pid": "int", "expected_name": "exact process name (guards PID reuse)", "create_time": "optional float from the finding"},
    _kill_process, validate=lambda p, c: (_resolve_process(p, c), p)[1],
))


def _renice_process(p, dry, cfg):
    proc = _resolve_process(p, cfg)
    nice = min(19, max(0, int(p.get("nice", 10))))
    if dry:
        return f"would renice pid {proc.pid} ({proc.name()}) from {proc.nice()} to {nice} and set idle IO priority", ""
    proc.nice(nice)
    try:
        proc.ionice(psutil.IOPRIO_CLASS_IDLE)
    except (psutil.Error, AttributeError, OSError):
        pass
    return f"reniced pid {proc.pid} ({proc.name()}) to {nice}", ""


register(ActionSpec(
    "renice_process", Risk.MODERATE, False,
    "Lower a process's CPU and IO priority instead of killing it.",
    {"pid": "int", "expected_name": "exact process name", "create_time": "optional float", "nice": "0-19, default 10"},
    _renice_process, validate=lambda p, c: (_resolve_process(p, c), p)[1],
))


# --------------------------------------------------------------------------- service actions

def _validate_unit(p, cfg):
    unit = str(p.get("unit", ""))
    if not UNIT_RE.match(unit):
        raise ActionError(f"invalid unit name {unit!r}")
    pol = cfg["policy"]
    if unit in pol["protected_services"]:
        raise ActionError(f"{unit} is in protected_services")
    if pol["restartable_services"] and unit not in pol["restartable_services"]:
        raise ActionError(f"{unit} is not in restartable_services")
    return {"unit": unit}


def _restart_service(p, dry, cfg):
    unit = p["unit"]
    if dry:
        return f"would restart {unit}", ""
    out = run_cmd(["systemctl", "restart", unit], timeout=120)
    time.sleep(3)
    state = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()
    if state != "active":
        raise ActionError(f"{unit} restarted but is '{state}'")
    return f"restarted {unit}; now active", out


register(ActionSpec(
    "restart_service", Risk.MODERATE, True,
    "Restart a systemd unit and verify it comes back active.",
    {"unit": "systemd unit name, e.g. nginx.service"},
    _restart_service, validate=_validate_unit,
))


# --------------------------------------------------------------------------- package hygiene

def residual_config_pkgs() -> list[str]:
    try:
        out = run_cmd(["dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${binary:Package}\\n"], timeout=60)
    except ActionError:
        return []
    return [l.split()[1] for l in out.splitlines() if l.startswith("rc ")]


# A database server's purge script can delete its data directory (/var/lib/mysql, /var/lib/postgresql)
# even when a newer server version is installed and using it - never purge those automatically.
NEVER_PURGE = re.compile(r"^(mysql-server|mysql-server-core|mariadb-server|postgresql|percona-server|mongodb|redis-server)")


def _purge_residual(p, dry, cfg):
    all_pkgs = residual_config_pkgs()
    pkgs = [x for x in all_pkgs if not NEVER_PURGE.match(x)]
    kept = sorted(set(all_pkgs) - set(pkgs))
    note = f"; kept database configs: {', '.join(kept)}" if kept else ""
    if not pkgs:
        return "no residual package configs" + note, ""
    if dry:
        return f"would purge leftover configs of {len(pkgs)} removed packages: {', '.join(pkgs[:20])}{note}", ""
    # dpkg, not apt-get: apt resolves 'purge' through dependencies and can remove INSTALLED packages
    # (on 2026-10-19 apt-get purge of 106 rc packages planned 264 removals). dpkg --purge only
    # touches packages already in config-files-only state.
    return (f"purged leftover configs of {len(pkgs)} packages{note}",
            run_cmd(["dpkg", "--purge", *pkgs], timeout=900))


register(ActionSpec(
    "purge_residual_configs", Risk.MODERATE, True,
    "Purge config files left behind by already-removed packages (dpkg state 'rc').",
    {}, _purge_residual, measure_path=lambda p: "/etc",
))


def _flatpak_unused(p, dry, cfg):
    if not shutil.which("flatpak"):
        raise ActionError("flatpak not installed")
    if dry:
        return "would remove unused flatpak runtimes", ""
    return "removed unused flatpak runtimes", run_cmd(["flatpak", "uninstall", "--unused", "-y", "--noninteractive"], timeout=900)


register(ActionSpec(
    "flatpak_remove_unused", Risk.SAFE, False,
    "Remove flatpak runtimes no installed app depends on.",
    {}, _flatpak_unused, measure_path=lambda p: "/var/lib/flatpak",
))


def _security_updates(p, dry, cfg):
    if not shutil.which("unattended-upgrade"):
        raise ActionError("unattended-upgrades not installed (apt install unattended-upgrades)")
    if dry:
        return "would install pending security updates via unattended-upgrade", run_cmd(["unattended-upgrade", "--dry-run"], timeout=900) if is_root() else ""
    run_cmd(["apt-get", "update"], timeout=600)
    return "installed pending security updates", run_cmd(["unattended-upgrade", "-v"], timeout=3600)


register(ActionSpec(
    "security_updates", Risk.MODERATE, True,
    "Install pending security updates only (unattended-upgrade, honours its config).",
    {}, _security_updates,
))


# --------------------------------------------------------------------------- undo support

# Only these env vars are kept for relaunching a killed process (never tokens/secrets).
RELAUNCH_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "SHELL", "DISPLAY", "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS",
                "VIRTUAL_ENV", "PWD", "TERM")


def _prep_kill(p, cfg):
    proc = _resolve_process(p, cfg)
    try:
        env = {k: v for k, v in proc.environ().items() if k in RELAUNCH_ENV}
    except psutil.AccessDenied:
        env = {}
    return {"name": proc.name(), "user": proc.username(), "uid": proc.uids().real,
            "cmdline": proc.cmdline(), "cwd": proc.cwd(), "env": env}


def _undo_kill(d, cfg):
    if not d.get("cmdline"):
        raise ActionError("no command line recorded")
    if not is_root() and d["uid"] != os.geteuid():
        raise ActionError(f"process belonged to {d['user']}; undo needs root")
    argv = d["cmdline"]
    if is_root() and d["uid"] != 0:
        argv = ["runuser", "-u", d["user"], "--", *argv]
    p = subprocess.Popen(argv, cwd=d["cwd"] if os.path.isdir(d["cwd"]) else "/", env=d["env"] or None,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    return f"relaunched '{d['name']}' as {d['user']} (new pid {p.pid})"


def _prep_renice(p, cfg):
    proc = _resolve_process(p, cfg)
    return {"pid": proc.pid, "expected_name": proc.name(), "create_time": proc.create_time(), "old_nice": proc.nice()}


def _undo_renice(d, cfg):
    proc = _resolve_process({k: d[k] for k in ("pid", "expected_name", "create_time")}, cfg)
    proc.nice(d["old_nice"])
    return f"restored nice {d['old_nice']} on pid {proc.pid} ({proc.name()})"


def _prep_autoremove(p, cfg):
    sim = run_cmd(["apt-get", "-s", "autoremove", "--purge"], timeout=120)
    return {"packages": re.findall(r"^(?:Purg|Remv) (\S+)", sim, re.M)}


def _undo_autoremove(d, cfg):
    pkgs = d.get("packages") or []
    if not pkgs:
        return "nothing was removed"
    run_cmd(["apt-get", "install", "-y", "--no-upgrade", *pkgs], timeout=3600)
    run_cmd(["apt-mark", "auto", *pkgs], timeout=120)   # restore 'automatically installed' state
    return f"reinstalled {len(pkgs)} packages and marked them auto"


def _prep_residual(p, cfg):
    """Tar up the config files of every package about to be purged."""
    pkgs = [x for x in residual_config_pkgs() if not NEVER_PURGE.match(x)]
    files = []
    for pkg in pkgs:
        out = subprocess.run(["dpkg-query", "-W", "-f", "${Conffiles}\n", pkg], capture_output=True, text=True).stdout
        files += [l.split()[0] for l in out.splitlines() if l.strip().startswith("/") and os.path.exists(l.split()[0])]
    if not files:
        return {"packages": pkgs, "tarball": None}
    from .rollback import undo_dir
    tar = undo_dir(cfg) / f"residual-{int(time.time())}.tar.gz"
    run_cmd(["tar", "-czpf", str(tar), "--absolute-names", *files], timeout=300)
    os.chmod(tar, 0o600)
    return {"packages": pkgs, "tarball": str(tar), "files": len(files)}


def _undo_residual(d, cfg):
    if not d.get("tarball"):
        return "no config files had been left behind; nothing to restore"
    run_cmd(["tar", "-xzpf", d["tarball"], "--absolute-names", "--keep-newer-files"], timeout=300)
    return f"restored {d.get('files', '?')} config files from {d['tarball']}"


def _undo_truncate(d, cfg):
    raise ActionError(f"truncation can't be reversed; the last 2 MiB were kept in {d.get('tail')}")


for _name, _prep, _undo in [("kill_process", _prep_kill, _undo_kill),
                            ("renice_process", _prep_renice, _undo_renice),
                            ("apt_autoremove", _prep_autoremove, _undo_autoremove),
                            ("purge_residual_configs", _prep_residual, _undo_residual),
                            ("truncate_log", lambda p, c: {"tail": f"{p['path']}.hostmedic-tail"}, _undo_truncate)]:
    REGISTRY[_name].prepare_undo, REGISTRY[_name].undo = _prep, _undo
for _name in ("apt_autoremove", "purge_residual_configs", "security_updates"):
    REGISTRY[_name].snapshot = True


def lynis_available() -> bool:
    return bool(shutil.which("lynis"))


# --------------------------------------------------------------------------- execution

def validate_request(req: ActionRequest, cfg: dict) -> tuple[ActionSpec, dict]:
    spec = REGISTRY.get(req.action)
    if not spec:
        raise ActionError(f"unknown action {req.action!r}")
    allowed = set(spec.params)
    extra = set(req.params) - allowed
    if extra:
        raise ActionError(f"{req.action}: unexpected params {sorted(extra)}")
    params = spec.validate(req.params, cfg) if spec.validate else dict(req.params)
    return spec, params


def execute(req: ActionRequest, cfg: dict, dry_run: bool) -> ActionResult:
    from . import rollback as R
    t0 = time.time()
    try:
        spec, params = validate_request(req, cfg)
        if spec.needs_root and not is_root() and not dry_run:
            raise ActionError("needs root - rerun with sudo or via the systemd service")
        snap, undo_data = None, None
        if not dry_run:
            if spec.snapshot and cfg["rollback"]["snapshot"] != "off":
                try:
                    snap = R.take_snapshot(f"before {req.key()}", cfg)
                except (R.SnapshotError, subprocess.TimeoutExpired) as e:
                    if cfg["rollback"]["require_snapshot"]:
                        raise ActionError(f"aborted: snapshot required but failed ({e})")
            if spec.prepare_undo:
                undo_data = spec.prepare_undo(params, cfg)
        mpath = spec.measure_path(params) if spec.measure_path else None
        if mpath and not os.path.exists(mpath):
            mpath = "/"
        before = free_bytes(mpath) if mpath else 0
        msg, out = spec.run(params, dry_run, cfg)
        freed = max(0, free_bytes(mpath) - before) if (mpath and not dry_run) else 0
        undo_id = None
        if not dry_run and (undo_data is not None or snap):
            undo_id = R.new_record(cfg, req.action, params, undo_data, snap)
            msg += f" [undo: hostmedic undo {undo_id}]"
        if snap:
            msg += f" [snapshot {snap}]"
        return ActionResult(req, True, dry_run, msg, freed, out[-4000:], time.time() - t0, undo_id)
    except (ActionError, psutil.Error, OSError, ValueError) as e:
        return ActionResult(req, False, dry_run, str(e), 0, "", time.time() - t0)


def undo(rid: str, cfg) -> str:
    from . import rollback as R
    rec = R.load_record(cfg, rid)
    if rec["undone"]:
        raise ActionError(f"{rid} was already undone: {rec.get('undo_message')}")
    spec = REGISTRY[rec["action"]]
    if spec.undo and rec["data"]:
        msg = spec.undo(rec["data"], cfg)
    elif rec["snapshot"]:
        raise ActionError(f"no targeted undo for {rec['action']}; restore the system snapshot interactively:\n"
                          f"  sudo timeshift --restore --snapshot '{rec['snapshot']}'")
    else:
        raise ActionError(f"{rec['action']} has no undo")
    R.mark_undone(cfg, rid, msg)
    return msg


def catalogue_for_prompt() -> str:
    lines = []
    for s in REGISTRY.values():
        ps = "; ".join(f"{k}: {v}" for k, v in s.params.items()) or "no params"
        lines.append(f"- {s.name} [risk={s.risk}] {s.description} Params: {ps}")
    return "\n".join(lines)

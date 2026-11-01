"""Detectors.

VITALS run every watch cycle (cheap, seconds).
CHECKUP runs the full 'hospital check-up' (slow, minutes): outdated, redundant,
leftover and at-risk things. Report-only findings carry no suggestions - hostmedic
never deletes user data on its own, it tells you where it is.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

import psutil

from . import actions as A
from .models import ActionRequest as Req, Finding, Severity as S, human_bytes

SKIP_FSTYPES = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2",
                "efivarfs", "fuse.snapfuse", "nsfs", "ramfs", "iso9660", "fuse.portal"}


def sh(argv: list[str], timeout: int = 60) -> str:
    """Best-effort read-only command; returns '' on any failure."""
    if not shutil.which(argv[0]):
        return ""
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env={**os.environ, "LC_ALL": "C"})
        return cp.stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def _sev(value: float, warn: float, crit: float) -> S | None:
    if value >= crit:
        return S.CRITICAL
    if value >= warn:
        return S.WARNING
    return None


def real_mounts() -> list[psutil._common.sdiskpart]:
    seen, out = set(), []
    for p in psutil.disk_partitions(all=False):
        if p.fstype in SKIP_FSTYPES or p.mountpoint.startswith(("/snap", "/boot/efi", "/run")):
            continue
        if p.device in seen:
            continue
        seen.add(p.device)
        out.append(p)
    return out


def proc_snapshot(n: int = 15, sample_s: float = 1.5) -> list[dict]:
    """Top processes by CPU (sampled) and memory. Used by checks and AI context."""
    procs = []
    for p in psutil.process_iter(["pid", "name"]):
        try:
            p.cpu_percent(None)
            procs.append(p)
        except psutil.Error:
            pass
    time.sleep(sample_s)
    total = psutil.virtual_memory().total
    rows = []
    for p in procs:
        try:
            with p.oneshot():
                rows.append({
                    "pid": p.pid, "name": p.name(), "user": p.username(),
                    "cpu_pct": round(p.cpu_percent(None), 1),
                    "mem_pct": round(p.memory_info().rss / total * 100, 1),
                    "rss": p.memory_info().rss,
                    "create_time": p.create_time(),
                    "cmd": " ".join(p.cmdline())[:160],
                    "status": p.status(),
                })
        except psutil.Error:
            pass
    by_cpu = sorted(rows, key=lambda r: r["cpu_pct"], reverse=True)[:n]
    by_mem = sorted(rows, key=lambda r: r["rss"], reverse=True)[:n]
    seen, merged = set(), []
    for r in by_cpu + by_mem:
        if r["pid"] not in seen:
            seen.add(r["pid"])
            merged.append(r)
    return merged


# =========================================================================== VITALS

def check_disk(cfg) -> list[Finding]:
    t, out = cfg["thresholds"], []
    for part in real_mounts():
        try:
            u = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        sev = _sev(u.percent, t["disk_warn_pct"], t["disk_crit_pct"])
        if sev is None:
            continue
        sugg = [Req("journal_vacuum", reason="journal is usually the quickest safe win"),
                Req("apt_clean"), Req("clean_coredumps"), Req("snap_remove_disabled"),
                Req("clean_tmp", {"path": "/tmp"}), Req("clean_user_caches")]
        if shutil.which("docker"):
            sugg.append(Req("docker_prune"))
        if sev == S.CRITICAL:
            sugg += [Req("apt_autoremove"), Req("delete_rotated_logs")]
            sugg += [Req("truncate_log", {"path": f}, reason="oversized log") for f, _ in large_logs(cfg)]
        out.append(Finding("disk", sev,
                           f"{part.mountpoint} is {u.percent:.0f}% full ({human_bytes(u.free)} free of {human_bytes(u.total)})",
                           {"mount": part.mountpoint, "device": part.device, "pct": u.percent, "free": u.free,
                            "top_dirs": top_dirs(part.mountpoint) if sev == S.CRITICAL else []},
                           sugg, subject=part.mountpoint))
    return out


def check_inodes(cfg) -> list[Finding]:
    t, out = cfg["thresholds"], []
    for part in real_mounts():
        try:
            st = os.statvfs(part.mountpoint)
        except OSError:
            continue
        if not st.f_files:
            continue
        pct = (st.f_files - st.f_ffree) / st.f_files * 100
        sev = _sev(pct, t["inode_warn_pct"], t["inode_crit_pct"])
        if sev:
            out.append(Finding("inodes", sev, f"{part.mountpoint} inode usage {pct:.0f}% (many small files)",
                               {"mount": part.mountpoint, "pct": pct},
                               [Req("clean_tmp", {"path": "/tmp"}), Req("clean_user_caches"), Req("docker_prune")],
                               subject=part.mountpoint))
    return out


def check_memory(cfg) -> list[Finding]:
    t, out = cfg["thresholds"], []
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    sev = _sev(vm.percent, t["mem_warn_pct"], t["mem_crit_pct"])
    if sev:
        hogs = sorted(proc_snapshot(10, 0.2), key=lambda r: r["rss"], reverse=True)[:5]
        out.append(Finding("memory", sev, f"RAM {vm.percent:.0f}% used ({human_bytes(vm.available)} available)",
                           {"pct": vm.percent, "top": hogs}))
    if sw.total:
        sev = _sev(sw.percent, t["swap_warn_pct"], t["swap_crit_pct"])
        if sev:
            out.append(Finding("swap", sev, f"swap {sw.percent:.0f}% used - system is under memory pressure",
                               {"pct": sw.percent}))
    return out


def check_load(cfg) -> list[Finding]:
    t = cfg["thresholds"]
    cores = psutil.cpu_count() or 1
    l1, l5, l15 = os.getloadavg()
    per = l5 / cores
    sev = _sev(per, t["load_per_core_warn"], t["load_per_core_crit"])
    if not sev:
        return []
    return [Finding("load", sev, f"load average {l1:.1f}/{l5:.1f}/{l15:.1f} on {cores} cores",
                    {"load": [l1, l5, l15], "cores": cores})]


# Sustained-CPU tracking survives across watch cycles in-process.
_cpu_since: dict[tuple[int, float], float] = {}


def check_processes(cfg) -> list[Finding]:
    """CPU/RAM hogs with an escalation ladder:
    1. sustained CPU      -> renice (moderate)
    2. still hogging 3x as long AND already niced (by us or anyone) -> kill (destructive, approval by default)
    """
    t, out = cfg["thresholds"], []
    now = time.time()
    rows = proc_snapshot()
    live = set()
    for r in rows:
        key = (r["pid"], r["create_time"])
        ident = {"pid": r["pid"], "expected_name": r["name"], "create_time": r["create_time"]}
        if r["cpu_pct"] >= t["proc_cpu_pct"]:
            live.add(key)
            sustained = now - _cpu_since.setdefault(key, now)
            if sustained >= t["proc_cpu_sustain_s"]:
                try:
                    nice = psutil.Process(r["pid"]).nice()
                except psutil.Error:
                    continue
                if nice < 10:
                    sugg = [Req("renice_process", {**ident, "nice": 15}, reason="step 1: de-prioritise")]
                elif sustained >= 3 * t["proc_cpu_sustain_s"]:
                    sugg = [Req("kill_process", ident, reason=f"step 2: still at {r['cpu_pct']:.0f}% after renice")]
                else:
                    sugg = []          # reniced recently - give it time
                out.append(Finding("cpu_hog", S.WARNING,
                                   f"{r['name']} (pid {r['pid']}, {r['user']}, nice {nice}) at {r['cpu_pct']:.0f}% CPU for {sustained/60:.0f} min",
                                   r, sugg, subject=r["name"]))
        if r["mem_pct"] >= t["proc_mem_pct"]:
            vm = psutil.virtual_memory()
            sev = S.CRITICAL if vm.percent >= t["mem_crit_pct"] else S.WARNING
            out.append(Finding("mem_hog", sev,
                               f"{r['name']} (pid {r['pid']}, {r['user']}) using {human_bytes(r['rss'])} ({r['mem_pct']:.0f}% RAM)",
                               r, [Req("kill_process", ident, reason="free memory before the OOM killer picks something worse")]
                               if sev == S.CRITICAL else [], subject=r["name"]))
    for k in list(_cpu_since):
        if k not in live:
            del _cpu_since[k]
    return out


def check_zombies(cfg) -> list[Finding]:
    zs = []
    for p in psutil.process_iter(["pid", "ppid", "name", "status"]):
        if p.info["status"] == psutil.STATUS_ZOMBIE:
            zs.append(p.info)
    if len(zs) < cfg["thresholds"]["zombie_warn"]:
        return []
    parents = defaultdict(int)
    for z in zs:
        parents[z["ppid"]] += 1
    sugg = []
    for ppid, n in sorted(parents.items(), key=lambda x: -x[1])[:3]:
        try:
            pp = psutil.Process(ppid)
            sugg.append(Req("kill_process", {"pid": ppid, "expected_name": pp.name(), "create_time": pp.create_time()},
                            reason=f"parent not reaping {n} zombies"))
        except psutil.Error:
            pass
    return [Finding("zombies", S.WARNING, f"{len(zs)} zombie processes", {"parents": dict(parents)}, sugg)]


EXC_RE = re.compile(r"^[\w.]+(Error|Exception|Exit)\b.*:")
SYSTEMD_NOISE = re.compile(r"^(?:\S+: )?(Failed to start|Failed with result|Unit entered failed|Main process exited|Start request repeated|Scheduled restart)|Consumed .* CPU time")
ERR_RE = re.compile(r"error|fail|exception|denied|refused|not found|no such|timed out|fatal", re.I)


def check_failed_units(cfg) -> list[Finding]:
    out = sh(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"])
    findings = []
    for unit in [l.split()[0] for l in out.splitlines() if l.strip()]:
        log = sh(["journalctl", "-u", unit, "-n", "15", "--no-pager", "-o", "cat"])[-1500:]
        lines = [l.strip() for l in log.strip().splitlines() if l.strip() and not l.lstrip().startswith(("Consumed", "Main process exited"))
                 and " Consumed " not in l]
        app = [l for l in lines if not SYSTEMD_NOISE.search(l)]
        last = (next((l for l in reversed(app) if EXC_RE.search(l)), None)
                or next((l for l in reversed(app) if ERR_RE.search(l)), None)
                or (app or lines or [""])[-1])
        sugg = [Req("restart_service", {"unit": unit})] if (
            unit.endswith(".service") and unit not in cfg["policy"]["protected_services"]) else []
        findings.append(Finding("failed_unit", S.WARNING, f"{unit} failed" + (f" - {last[:140]}" if last else ""),
                                {"unit": unit, "recent_logs": log}, sugg, subject=unit))
    return findings


def check_oom(cfg) -> list[Finding]:
    out = sh(["journalctl", "-k", "--since", "-1h", "--no-pager", "-o", "short-iso"])
    kills = re.findall(r"Out of memory: Killed process (\d+) \(([^)]+)\)", out)
    if not kills:
        return []
    return [Finding("oom", S.CRITICAL, f"OOM killer fired {len(kills)}x in the last hour: "
                    + ", ".join(sorted({n for _, n in kills})), {"victims": kills})]


def check_temps(cfg) -> list[Finding]:
    try:
        temps = psutil.sensors_temperatures()
    except (AttributeError, OSError):
        return []
    hot = []
    for chip, entries in temps.items():
        for e in entries:
            if e.current and e.current >= cfg["thresholds"]["temp_warn_c"]:
                hot.append(f"{chip}/{e.label or 'temp'} {e.current:.0f}°C")
    if not hot:
        return []
    return [Finding("temperature", S.WARNING, "running hot: " + ", ".join(hot[:5]), {"sensors": hot})]


VITALS: list[Callable] = [check_disk, check_inodes, check_memory, check_load, check_processes,
                          check_zombies, check_failed_units, check_oom, check_temps]


# =========================================================================== CHECKUP helpers

def top_dirs(mount: str, n: int = 10) -> list[tuple[str, int]]:
    """Largest directories two levels deep on one filesystem (du -x)."""
    out = sh(["du", "-x", "-d", "2", "-B1", mount], timeout=180)
    rows = []
    for line in out.splitlines():
        try:
            size, path = line.split("\t", 1)
            if path != mount:
                rows.append((path, int(size)))
        except ValueError:
            pass
    return sorted(rows, key=lambda r: -r[1])[:n]


def large_logs(cfg) -> list[tuple[str, int]]:
    lim = cfg["cleanup"]["large_log_mb"] * 1024 * 1024
    out = []
    for dp, _, files in os.walk("/var/log", onerror=lambda e: None):
        if dp.startswith("/var/log/journal"):
            continue
        for f in files:
            fp = os.path.join(dp, f)
            try:
                if not os.path.islink(fp) and os.path.getsize(fp) >= lim:
                    out.append((fp, os.path.getsize(fp)))
            except OSError:
                pass
    return out


def _homes() -> list[Path]:
    return [h for _, h, _ in A.human_homes()]


# =========================================================================== CHECKUP

def ck_updates(cfg) -> list[Finding]:
    out = sh(["apt", "list", "--upgradable"], timeout=120)
    pkgs = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
    if not pkgs:
        return []
    sec = [l.split("/")[0] for l in pkgs if "-security" in l]
    stamp = Path("/var/lib/apt/periodic/update-success-stamp")
    age_d = (time.time() - stamp.stat().st_mtime) / 86400 if stamp.exists() else None
    sev = S.CRITICAL if len(sec) >= 10 else S.WARNING if sec else S.INFO
    note = f" (package lists {age_d:.0f}d old)" if age_d and age_d > 3 else ""
    return [Finding("updates", sev, f"{len(pkgs)} packages outdated, {len(sec)} are security fixes{note}",
                    {"security": sec[:40], "all": [l.split("/")[0] for l in pkgs][:80]},
                    [Req("security_updates")] if sec else [])]


def ck_reboot(cfg) -> list[Finding]:
    f = Path("/var/run/reboot-required")
    if not f.exists():
        return []
    pk = Path("/var/run/reboot-required.pkgs")
    pkgs = pk.read_text().split() if pk.exists() else []
    days = (time.time() - f.stat().st_mtime) / 86400
    return [Finding("reboot", S.WARNING if days > 7 else S.INFO,
                    f"reboot required for {len(pkgs) or 'some'} updated package(s), pending {days:.0f} days",
                    {"packages": pkgs})]


def ck_kernels(cfg) -> list[Finding]:
    running = os.uname().release
    out = sh(["dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "linux-image-*"])
    inst = [l.split()[0] for l in out.splitlines() if l.split()[1:2] == ["ii"] and re.search(r"\d", l.split()[0])]
    old = [k for k in inst if running not in k]
    if len(old) <= 1:   # keep one fallback kernel
        return []
    return [Finding("old_kernels", S.INFO, f"{len(inst)} kernels installed, running {running}; {len(old)} older ones",
                    {"installed": inst}, [Req("apt_autoremove")])]


def ck_autoremove(cfg) -> list[Finding]:
    sim = sh(["apt-get", "-s", "autoremove"], timeout=120)
    pkgs = re.findall(r"^Remv (\S+)", sim, re.M)
    if not pkgs:
        return []
    return [Finding("orphan_packages", S.INFO, f"{len(pkgs)} packages installed as dependencies that nothing needs any more",
                    {"packages": pkgs[:60]}, [Req("apt_autoremove")])]


def ck_residual(cfg) -> list[Finding]:
    pkgs = A.residual_config_pkgs()
    if not pkgs:
        return []
    return [Finding("residual_configs", S.INFO, f"{len(pkgs)} removed packages left config files behind",
                    {"packages": pkgs[:60]}, [Req("purge_residual_configs")])]


def ck_broken(cfg) -> list[Finding]:
    audit = sh(["dpkg", "--audit"]).strip()
    if not audit:
        return []
    return [Finding("broken_packages", S.WARNING, "dpkg reports half-installed / broken packages",
                    {"dpkg_audit": audit[:2000]})]


def ck_space_hygiene(cfg) -> list[Finding]:
    """Regenerable junk: journal, apt cache, crash dumps, snaps, user caches, docker, flatpak."""
    t, out = cfg["thresholds"], []
    j = A._journal_usage()
    if j > t["journal_max_mb"] * 1024 * 1024:
        out.append(Finding("journal_size", S.INFO, f"systemd journal is {human_bytes(j)}", {"bytes": j}, [Req("journal_vacuum")]))
    apt = A.dir_size(Path("/var/cache/apt/archives"))
    if apt > t["apt_cache_max_mb"] * 1024 * 1024:
        out.append(Finding("apt_cache", S.INFO, f"apt download cache holds {human_bytes(apt)}", {"bytes": apt}, [Req("apt_clean")]))
    cores = sum(A.dir_size(d) for d in A.CORE_DIRS if d.is_dir())
    if cores > 50 * 1024 * 1024:
        out.append(Finding("crash_dumps", S.INFO, f"{human_bytes(cores)} of crash dumps", {"bytes": cores}, [Req("clean_coredumps")]))
    revs = A._snap_disabled()
    if revs:
        out.append(Finding("snap_revisions", S.INFO, f"{len(revs)} old snap revisions kept around",
                           {"revisions": revs}, [Req("snap_remove_disabled")]))
    caches = []
    for h in _homes():
        for rel in A.USER_CACHE_PATHS:
            d = h / rel
            if d.is_dir():
                caches.append((str(d), A.dir_size(d)))
    total = sum(s for _, s in caches)
    if total > 500 * 1024 * 1024:
        out.append(Finding("user_caches", S.INFO, f"{human_bytes(total)} in user caches & Trash",
                           {"dirs": sorted(caches, key=lambda x: -x[1])[:10]}, [Req("clean_user_caches")]))
    if shutil.which("docker"):
        df = sh(["docker", "system", "df"])
        m = re.findall(r"^(Images|Build Cache)\s+.*?([\d.]+[kMGT]?B)\s+\((\d+)%\)", df, re.M)
        if m:
            out.append(Finding("docker", S.INFO, "docker reclaimable: " + ", ".join(f"{k} {v}" for k, v, _ in m),
                               {"system_df": df}, [Req("docker_prune")]))
    if shutil.which("flatpak"):
        unused = unused_flatpak_platforms(sh(["flatpak", "list", "--app", "--columns=runtime"]),
                                          sh(["flatpak", "list", "--runtime", "--columns=ref"]))
        if unused:
            out.append(Finding("flatpak", S.INFO, f"{len(unused)} flatpak platform runtime(s) no app uses: {', '.join(unused)}",
                               {"unused": unused}, [Req("flatpak_remove_unused")]))
    for f, sz in large_logs(cfg):
        out.append(Finding("large_log", S.WARNING, f"{f} is {human_bytes(sz)} - something is logging too much",
                           {"path": f, "bytes": sz}, [Req("truncate_log", {"path": f})], subject=f))
    return out


def unused_flatpak_platforms(apps_out: str, runtimes_out: str) -> list[str]:
    used = {l.strip() for l in apps_out.splitlines() if l.strip()}
    out = []
    for ref in (l.strip() for l in runtimes_out.splitlines()):
        rid = ref.split("/")[0]
        if rid in ("org.gnome.Platform", "org.kde.Platform", "org.gnome.Sdk", "org.kde.Sdk") and ref not in used:
            out.append(ref)
    return out


def ck_stale_dev_artifacts(cfg) -> list[Finding]:
    """node_modules / venvs / build dirs not touched in 90+ days (report only)."""
    names = {"node_modules", ".venv", "venv", "vendor", "target", "__pycache__", ".gradle", "dist", "build"}
    cutoff = time.time() - 90 * 86400
    hits = []
    for h in _homes():
        for dp, dirs, _ in os.walk(h, onerror=lambda e: None):
            if dp[len(str(h)):].count(os.sep) > 5:
                dirs[:] = []
                continue
            for d in list(dirs):
                if d.startswith(".") and d not in names:
                    dirs.remove(d)
                elif d in names:
                    full = os.path.join(dp, d)
                    try:
                        if os.stat(dp).st_mtime < cutoff:
                            hits.append((full, A.dir_size(Path(full))))
                    except OSError:
                        pass
                    dirs.remove(d)
    hits = [h for h in hits if h[1] > 50 * 1024 * 1024]
    if not hits:
        return []
    total = sum(s for _, s in hits)
    hits.sort(key=lambda x: -x[1])
    return [Finding("stale_dev", S.INFO,
                    f"{len(hits)} dependency/build folders in projects untouched 90+ days ({human_bytes(total)}, regenerable)",
                    {"dirs": [(p, human_bytes(s)) for p, s in hits[:25]]})]


def ck_old_downloads(cfg) -> list[Finding]:
    exts = (".deb", ".iso", ".appimage", ".zip", ".tar.gz", ".tgz", ".rpm", ".exe", ".msi", ".dmg", ".run", ".img")
    cutoff = time.time() - 60 * 86400
    hits = []
    for h in _homes():
        d = h / "Downloads"
        if not d.is_dir():
            continue
        for f in d.rglob("*"):
            try:
                if f.is_file() and f.name.lower().endswith(exts) and f.stat().st_mtime < cutoff:
                    hits.append((str(f), f.stat().st_size))
            except OSError:
                pass
    total = sum(s for _, s in hits)
    if total < 200 * 1024 * 1024:
        return []
    hits.sort(key=lambda x: -x[1])
    return [Finding("old_installers", S.INFO,
                    f"{len(hits)} installers/archives older than 60 days in Downloads ({human_bytes(total)})",
                    {"files": [(p, human_bytes(s)) for p, s in hits[:25]]})]


def ck_large_old_files(cfg) -> list[Finding]:
    cutoff = time.time() - 180 * 86400
    hits = []
    for h in _homes():
        for dp, dirs, files in os.walk(h, onerror=lambda e: None):
            dirs[:] = [d for d in dirs if d not in (".cache", "snap", ".local")]
            for f in files:
                fp = os.path.join(dp, f)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if st.st_size >= 500 * 1024 * 1024 and max(st.st_atime, st.st_mtime) < cutoff:
                    hits.append((fp, st.st_size))
    if not hits:
        return []
    hits.sort(key=lambda x: -x[1])
    return [Finding("large_old_files", S.INFO,
                    f"{len(hits)} files over 500 MiB not opened in 6 months ({human_bytes(sum(s for _, s in hits))})",
                    {"files": [(p, human_bytes(s)) for p, s in hits[:25]]})]


def _hash(path: str, first_only: bool) -> str | None:
    h = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as fh:
            if first_only:
                h.update(fh.read(64 * 1024))
            else:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def rmlint_groups(entries: list[dict]) -> list[tuple[int, list[str]]]:
    """rmlint JSON -> [(size, [paths])]. Each group starts with its 'original'."""
    groups: list[tuple[int, list[str]]] = []
    for e in entries:
        if not isinstance(e, dict) or e.get("type") != "duplicate_file":
            continue
        if e.get("is_original") or not groups:
            groups.append((int(e["size"]), [e["path"]]))
        else:
            groups[-1][1].append(e["path"])
    return [g for g in groups if len(g[1]) > 1]


def _dupes_rmlint() -> list[tuple[int, list[str]]] | None:
    import json, tempfile
    if not shutil.which("rmlint"):
        return None
    groups = []
    for h in _homes():
        with tempfile.NamedTemporaryFile(suffix=".json") as tf:
            subprocess.run(["rmlint", "-T", "df", "--size", "10M", "-o", f"json:{tf.name}", str(h)],
                           capture_output=True, timeout=1800, cwd="/")
            try:
                groups += rmlint_groups(json.load(open(tf.name)))
            except (json.JSONDecodeError, OSError):
                return None
    return groups


def ck_duplicates(cfg) -> list[Finding]:
    """Duplicate files >= 10 MiB in home dirs. Uses rmlint when installed (faster), else size -> partial -> full hash."""
    groups = _dupes_rmlint()
    engine = "rmlint"
    if groups is None:
        engine = "builtin"
        groups = _dupes_builtin()
    if not groups:
        return []
    wasted = sum(s * (len(ps) - 1) for s, ps in groups)
    groups.sort(key=lambda g: -g[0] * (len(g[1]) - 1))
    return [Finding("duplicates", S.INFO if wasted < 2 * 1024**3 else S.WARNING,
                    f"{len(groups)} sets of duplicate files wasting {human_bytes(wasted)}",
                    {"engine": engine, "groups": [{"size": human_bytes(s), "copies": ps} for s, ps in groups[:20]]})]


def _dupes_builtin() -> list[tuple[int, list[str]]]:
    by_size: dict[int, list[str]] = defaultdict(list)
    for h in _homes():
        for dp, dirs, files in os.walk(h, onerror=lambda e: None):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "venv", "snap")]
            for f in files:
                fp = os.path.join(dp, f)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if st.st_size >= 10 * 1024 * 1024 and not os.path.islink(fp):
                    by_size[st.st_size].append(fp)
    groups = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        partial = defaultdict(list)
        for p in paths:
            k = _hash(p, True)
            if k:
                partial[k].append(p)
        for ps in partial.values():
            if len(ps) < 2:
                continue
            full = defaultdict(list)
            for p in ps:
                k = _hash(p, False)
                if k:
                    full[k].append(p)
            for same in full.values():
                if len(same) > 1:
                    groups.append((size, same))
    return groups


def ck_smart(cfg) -> list[Finding]:
    out = []
    if not shutil.which("smartctl"):
        return [Finding("smart", S.INFO, "smartmontools not installed - disk health unknown (sudo apt install smartmontools)")]
    if not A.is_root():
        return [Finding("smart", S.INFO, "disk health (SMART) needs root - run the checkup with sudo")]
    scan = sh(["smartctl", "--scan"])
    for line in scan.splitlines():
        dev = line.split()[0]
        info = sh(["smartctl", "-H", "-A", dev], timeout=60)
        failed = "FAILED" in info or "FAILING_NOW" in info
        wear = re.search(r"Percentage Used:\s+(\d+)%", info)
        realloc = re.search(r"Reallocated_Sector_Ct.*\s(\d+)$", info, re.M)
        crit_warn = re.search(r"Critical Warning:\s+(0x[0-9a-f]+)", info)
        msgs, sev = [], S.INFO
        if failed:
            msgs.append("SMART health FAILED - back up now"); sev = S.CRITICAL
        if crit_warn and int(crit_warn.group(1), 16):
            msgs.append(f"NVMe critical warning {crit_warn.group(1)}"); sev = S.CRITICAL
        if wear and int(wear.group(1)) >= 80:
            msgs.append(f"SSD {wear.group(1)}% worn"); sev = max(sev, S.WARNING)
        if realloc and int(realloc.group(1)) > 0:
            msgs.append(f"{realloc.group(1)} reallocated sectors"); sev = max(sev, S.WARNING)
        if msgs:
            out.append(Finding("smart", sev, f"{dev}: " + "; ".join(msgs), {"device": dev}, subject=dev))
        else:
            out.append(Finding("smart", S.INFO, f"{dev}: healthy" + (f", {wear.group(1)}% wear" if wear else ""), {"device": dev}))
    return out


def ck_battery(cfg) -> list[Finding]:
    out = []
    for bat in Path("/sys/class/power_supply").glob("BAT*"):
        def rd(n):
            try:
                return int((bat / n).read_text())
            except (OSError, ValueError):
                return None
        full = rd("energy_full") or rd("charge_full")
        design = rd("energy_full_design") or rd("charge_full_design")
        cycles = rd("cycle_count")
        if full and design:
            health = full / design * 100
            sev = S.WARNING if health < 70 else S.INFO
            out.append(Finding("battery", sev, f"{bat.name} holds {health:.0f}% of its design capacity"
                               + (f", {cycles} cycles" if cycles else ""), {"health_pct": round(health, 1)}, subject=bat.name))
    return out


def ck_firmware(cfg) -> list[Finding]:
    if not shutil.which("fwupdmgr"):
        return []
    out = sh(["fwupdmgr", "get-updates", "--no-unreported-check", "--no-metadata-check"], timeout=60)
    devs = re.findall(r"^[├└]─(.+?):\s*$", out, re.M)
    if "No updates available" in out or not devs:
        return []
    return [Finding("firmware", S.INFO, f"firmware updates available for: {', '.join(d.strip() for d in devs[:5])}",
                    {"hint": "review with: fwupdmgr get-updates && fwupdmgr update"})]


def ck_security_posture(cfg) -> list[Finding]:
    out = []
    if shutil.which("ufw") and A.is_root():
        st = sh(["ufw", "status"])
        if "inactive" in st:
            out.append(Finding("firewall", S.WARNING, "ufw firewall is installed but inactive"))
    if not Path("/etc/apt/apt.conf.d/20auto-upgrades").exists() or \
            'Unattended-Upgrade "1"' not in Path("/etc/apt/apt.conf.d/20auto-upgrades").read_text(errors="ignore"):
        out.append(Finding("auto_updates", S.WARNING, "automatic security updates are not enabled",
                           {"hint": "sudo dpkg-reconfigure -plow unattended-upgrades"}))
    listening = []
    for c in psutil.net_connections(kind="inet") if A.is_root() else []:
        if c.status == psutil.CONN_LISTEN and c.laddr.ip not in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54"):
            try:
                name = psutil.Process(c.pid).name() if c.pid else "?"
            except psutil.Error:
                name = "?"
            listening.append(f"{c.laddr.ip}:{c.laddr.port} ({name})")
    if listening:
        out.append(Finding("exposed_ports", S.INFO, f"{len(set(listening))} services listening on non-loopback addresses",
                           {"listening": sorted(set(listening))}))
    os_rel = dict(l.split("=", 1) for l in Path("/etc/os-release").read_text().splitlines() if "=" in l)
    out.append(Finding("os", S.INFO, f"{os_rel.get('PRETTY_NAME', '').strip(chr(34))}, kernel {os.uname().release}, up "
                       f"{(time.time() - psutil.boot_time()) / 86400:.0f} days"))
    return out


def ck_boot(cfg) -> list[Finding]:
    total = sh(["systemd-analyze"]).strip().splitlines()
    blame = sh(["systemd-analyze", "blame", "--no-pager"]).splitlines()[:8]
    if not total:
        return []
    m = re.search(r"=\s*([\d.]+)(min|s)", total[0])
    secs = float(m.group(1)) * (60 if m.group(2) == "min" else 1) if m else 0
    return [Finding("boot", S.WARNING if secs > 90 else S.INFO, f"boot: {total[0].strip()}",
                    {"slowest_units": [b.strip() for b in blame]})]


# --------------------------------------------------------------------------- external sensors

def parse_needrestart(out: str) -> dict:
    r = {"kernel_status": None, "services": [], "containers": [], "sessions": [], "microcode": None}
    for line in out.splitlines():
        k, _, v = line.partition(":")
        v = v.strip()
        if k == "NEEDRESTART-KSTA":
            r["kernel_status"] = int(v or 0)
        elif k == "NEEDRESTART-KCUR":
            r["kernel_running"] = v
        elif k == "NEEDRESTART-KEXP":
            r["kernel_expected"] = v
        elif k == "NEEDRESTART-SVC":
            r["services"].append(v)
        elif k == "NEEDRESTART-CONT":
            r["containers"].append(v)
        elif k == "NEEDRESTART-SESS":
            r["sessions"].append(v)
        elif k == "NEEDRESTART-UCSTA":
            r["microcode"] = int(v or 0)
    return r


def ck_needrestart(cfg) -> list[Finding]:
    """Services still running old (pre-update) libraries - better than reboot-required alone."""
    if not shutil.which("needrestart"):
        return ck_reboot(cfg)
    r = parse_needrestart(sh(["needrestart", "-b", "-r", "l"], timeout=180))
    out = []
    if r["kernel_status"] and r["kernel_status"] > 1:
        out.append(Finding("reboot", S.WARNING, f"kernel upgrade pending: running {r.get('kernel_running', '?')}, "
                           f"installed {r.get('kernel_expected', '?')} - reboot to load it"))
    if r["microcode"] and r["microcode"] > 1:
        out.append(Finding("reboot", S.WARNING, "CPU microcode update pending - reboot to load it", subject="microcode"))
    svcs = r["services"]
    if svcs:
        prot = set(cfg["policy"]["protected_services"])
        out.append(Finding("needrestart", S.WARNING if len(svcs) > 3 else S.INFO,
                           f"{len(svcs)} service(s) still run outdated libraries after updates: {', '.join(svcs[:8])}",
                           {"services": svcs, "sessions": r["sessions"], "containers": r["containers"]},
                           [Req("restart_service", {"unit": u}) for u in svcs if u not in prot and A.UNIT_RE.match(u)]))
    if not A.is_root() and not out:
        out.append(Finding("needrestart", S.INFO, "needrestart needs root to see all services - run the check-up with sudo"))
    return out


def ck_oom_protection(cfg) -> list[Finding]:
    """A minute-level poller is too slow for memory spikes; an early-OOM daemon must exist."""
    for unit in ("systemd-oomd.service", "earlyoom.service"):
        if sh(["systemctl", "is-active", unit]).strip() == "active":
            return []
    return [Finding("oom_protection", S.WARNING, "no early-OOM daemon running: a memory spike can freeze the machine",
                    {"hint": "sudo systemctl enable --now systemd-oomd   (or: sudo apt install earlyoom)"})]


LYNIS_REPORT = Path("/var/log/lynis-report.dat")


def parse_lynis(text: str) -> dict:
    r = {"hardening_index": None, "warnings": [], "suggestions": []}
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k == "hardening_index":
            r["hardening_index"] = int(v) if v.isdigit() else None
        elif k == "warning[]":
            r["warnings"].append(v.split("|")[:2])
        elif k == "suggestion[]":
            r["suggestions"].append(v.split("|")[:2])
    return r


def ck_lynis(cfg) -> list[Finding]:
    if not shutil.which("lynis"):
        return []
    if not A.is_root():
        return [Finding("lynis", S.INFO, "Lynis security audit needs root - run the check-up with sudo")]
    stale = not LYNIS_REPORT.exists() or time.time() - LYNIS_REPORT.stat().st_mtime > 7 * 86400
    if stale:   # read-only audit; refresh weekly
        sh(["lynis", "audit", "system", "--quick", "--cronjob", "--no-colors"], timeout=1200)
    try:
        r = parse_lynis(LYNIS_REPORT.read_text(errors="ignore"))
    except OSError:
        return []
    hi, w = r["hardening_index"], r["warnings"]
    sev = S.WARNING if w or (hi is not None and hi < 60) else S.INFO
    return [Finding("lynis", sev, f"Lynis hardening index {hi}/100, {len(w)} warning(s), {len(r['suggestions'])} suggestion(s)",
                    {"warnings": [f"{i}: {t}" for i, t in w[:15]],
                     "suggestions": [f"{i}: {t}" for i, t in r["suggestions"][:25]],
                     "report": str(LYNIS_REPORT)})]


def ck_debsums(cfg) -> list[Finding]:
    """Installed package files whose checksum no longer matches (tampering or corruption)."""
    if not shutil.which("debsums") or not A.is_root():
        return []
    try:
        cp = subprocess.run(["debsums", "-c"], capture_output=True, text=True, timeout=1800, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return [Finding("debsums", S.INFO, "debsums timed out")]
    changed = [l.strip() for l in cp.stdout.splitlines() if l.startswith("/")]
    missing = re.findall(r"missing file (\S+)", cp.stderr)
    if not changed and not missing:
        return [Finding("debsums", S.INFO, "all package files match their checksums")]
    return [Finding("debsums", S.WARNING,
                    f"{len(changed)} package file(s) modified, {len(missing)} missing - verify they were changed on purpose",
                    {"changed": changed[:40], "missing": missing[:40],
                     "hint": "dpkg -S <file> to find the package; apt install --reinstall <pkg> to restore"})]


CHECKUP: list[Callable] = [ck_updates, ck_needrestart, ck_oom_protection, ck_kernels, ck_autoremove, ck_residual, ck_broken,
                           ck_space_hygiene, ck_stale_dev_artifacts, ck_old_downloads, ck_large_old_files,
                           ck_duplicates, ck_smart, ck_battery, ck_firmware, ck_security_posture, ck_lynis,
                           ck_debsums, ck_boot]


def run_checks(fns: list[Callable], cfg, on_error=None) -> list[Finding]:
    findings: list[Finding] = []
    for fn in fns:
        try:
            findings.extend(fn(cfg))
        except Exception as e:  # one broken check must never stop the rest
            findings.append(Finding(fn.__name__, S.INFO, f"check {fn.__name__} errored: {e}"))
            if on_error:
                on_error(fn, e)
    return findings


def system_snapshot() -> dict:
    """Compact host context for the AI."""
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    return {
        "host": os.uname().nodename, "kernel": os.uname().release,
        "uptime_days": round((time.time() - psutil.boot_time()) / 86400, 1),
        "cpu_cores": psutil.cpu_count(), "load": [round(x, 2) for x in os.getloadavg()],
        "mem": {"total": human_bytes(vm.total), "used_pct": vm.percent, "available": human_bytes(vm.available)},
        "swap_used_pct": sw.percent,
        "disks": [{"mount": p.mountpoint, "pct": psutil.disk_usage(p.mountpoint).percent,
                   "free": human_bytes(psutil.disk_usage(p.mountpoint).free)} for p in real_mounts()],
        "running_as_root": A.is_root(),
    }

"""Configuration loading with safe defaults. Every key is optional in the YAML file."""
from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    # observe  = detect + report only, never act
    # approve  = ask on the terminal before each action (watch mode falls back to observe)
    # auto     = run actions up to policy.max_auto_risk without asking
    "mode": "approve",
    "state_dir": "/var/lib/hostmedic",       # falls back to ~/.local/state/hostmedic when not root
    "log_file": None,                         # defaults to <state_dir>/audit.jsonl
    "inbox_dir": "/var/lib/hostmedic/inbox",  # drop-box (mode 1733) for Netdata / OnFailure= triggers

    "thresholds": {
        "disk_warn_pct": 85,
        "disk_crit_pct": 93,
        "inode_warn_pct": 85,
        "inode_crit_pct": 95,
        "mem_warn_pct": 88,
        "mem_crit_pct": 95,
        "swap_warn_pct": 60,
        "swap_crit_pct": 85,
        "load_per_core_warn": 2.0,
        "load_per_core_crit": 4.0,
        "proc_cpu_pct": 90,            # single process sustained CPU (% of one core)
        "proc_cpu_sustain_s": 120,     # must stay above proc_cpu_pct this long
        "proc_mem_pct": 30,            # single process RSS as % of total RAM
        "journal_max_mb": 1024,
        "apt_cache_max_mb": 500,
        "tmp_max_age_days": 10,
        "zombie_warn": 5,
        "temp_warn_c": 90,
    },

    "policy": {
        "max_auto_risk": "safe",       # safe | moderate | destructive
        "allow_ai_actions": True,      # let AI propose actions (still policy-gated)
        "ai_min_confidence": 0.6,
        "cooldown_s": 900,             # don't repeat the same action within this window
        "max_actions_per_cycle": 5,
        "kill_grace_s": 10,            # SIGTERM -> wait -> SIGKILL
        # Processes that are never killed/reniced, matched against process name or exe basename.
        "protected_processes": [
            "systemd", "init", "sshd", "dbus-daemon", "dbus-broker", "journald",
            "systemd-journald", "systemd-logind", "systemd-udevd", "networkmanager",
            "NetworkManager", "polkitd", "Xorg", "Xwayland", "gnome-shell", "kwin_wayland",
            "gdm", "gdm3", "sddm", "lightdm", "containerd", "dockerd", "mysqld", "mariadbd",
            "postgres", "hostmedic", "login", "agetty", "cron", "rsyslogd", "auditd",
        ],
        "protected_users": [],         # e.g. ["postgres"] - processes owned by these are never touched
        "protected_services": ["ssh.service", "sshd.service", "systemd-journald.service",
                               "dbus.service", "NetworkManager.service"],
        "restartable_services": [],    # services the engine may restart when failed (empty = any non-protected)
    },

    "cleanup": {
        "journal_target_mb": 500,
        "tmp_dirs": ["/tmp", "/var/tmp"],
        "large_log_mb": 1024,          # /var/log files larger than this become truncate candidates
        "docker_prune": True,          # dangling images/build cache only, never volumes
        "snap_disabled_revisions": True,
        "user_caches": True,           # ~/.cache/thumbnails, pip cache, trash for each human user
    },

    "ai": {
        "enabled": True,
        "provider": "ollama",          # ollama | anthropic
        "ollama_url": "http://127.0.0.1:11434",
        "ollama_model": "qwen2.5:7b",
        "ollama_keep_alive": "1m",     # how long Ollama keeps the model loaded after a hostmedic call
        "anthropic_model": "claude-sonnet-5-5",
        "anthropic_api_key_env": "ANTHROPIC_API_KEY",
        "timeout_s": 300,
        "fallback_provider": None,     # e.g. "anthropic" if Ollama is unreachable
    },

    "rollback": {
        "snapshot": "auto",            # auto = Timeshift before package changes when it is set up | off
        "require_snapshot": False,     # true = refuse package changes if the snapshot fails
        "min_free_gb": 10,
        "timeout_s": 1800,
        "keep_days": 30,               # undo records older than this are pruned
    },

    "notify": {
        "desktop": True,               # notify-send to logged-in users
        "webhook_url": None,           # POST JSON (Slack/Teams/Discord-compatible text field)
        "min_severity": "warning",
    },

    "watch": {
        "interval_s": 60,
        "ai_on_severity": "critical",  # invoke AI triage only when a finding reaches this level
    },
}

SEARCH_PATHS = [
    Path(os.environ.get("HOSTMEDIC_CONFIG", "")) if os.environ.get("HOSTMEDIC_CONFIG") else None,
    Path("/etc/hostmedic/config.yaml"),
    Path.home() / ".config/hostmedic/config.yaml",
]


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Config(dict):
    path: Path | None = None

    def section(self, name: str) -> dict:
        return self.get(name, {})

    @property
    def state_dir(self) -> Path:
        p = Path(self["state_dir"])
        if os.geteuid() != 0:
            p = Path.home() / ".local/state/hostmedic"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def inbox_dir(self) -> Path:
        p = Path(self["inbox_dir"])
        if os.geteuid() == 0:
            p.mkdir(parents=True, exist_ok=True)
            os.chmod(p, 0o1733)       # anyone may drop a file, nobody else may read/delete it
            return p
        if p.is_dir() and os.access(p, os.W_OK | os.X_OK):
            return p                  # system watcher installed: post to it
        q = self.state_dir / "inbox"
        q.mkdir(exist_ok=True)
        return q

    @property
    def audit_log(self) -> Path:
        return Path(self["log_file"]) if self.get("log_file") else self.state_dir / "audit.jsonl"


def load_config(path: str | Path | None = None) -> Config:
    candidates = [Path(path)] if path else [p for p in SEARCH_PATHS if p]
    data: dict = {}
    used: Path | None = None
    for p in candidates:
        if p.is_file():
            with p.open() as fh:
                data = yaml.safe_load(fh) or {}
            used = p
            break
    else:
        if path:
            raise FileNotFoundError(path)
    cfg = Config(_merge(DEFAULTS, data))
    cfg.path = used
    if cfg["mode"] not in ("observe", "approve", "auto"):
        raise ValueError(f"mode must be observe|approve|auto, got {cfg['mode']!r}")
    return cfg

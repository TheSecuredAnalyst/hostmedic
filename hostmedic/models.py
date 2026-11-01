"""Core data types shared by checks, actions, the AI planner and the engine."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    CRITICAL = 2

    def __str__(self) -> str:
        return self.name.lower()


class Risk(IntEnum):
    """How dangerous an action is. Policy caps what may run unattended."""
    SAFE = 0          # regenerable data only (caches, vacuuming journals)
    MODERATE = 1      # changes state but recoverable (restart a service, renice)
    DESTRUCTIVE = 2   # loses work or data (kill a process, truncate a log)

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str | int | "Risk") -> "Risk":
        if isinstance(value, Risk):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[value.strip().upper()]


@dataclass
class ActionRequest:
    """A concrete, parameterised request to run a registered action."""
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    source: str = "rule"          # "rule" | "ai" | "user"
    confidence: float = 1.0

    def key(self) -> str:
        """Stable identity used for cooldowns and de-duplication."""
        parts = ",".join(f"{k}={self.params[k]}" for k in sorted(self.params))
        return f"{self.action}({parts})"


@dataclass
class Finding:
    check: str
    severity: Severity
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    suggestions: list[ActionRequest] = field(default_factory=list)
    ts: float = field(default_factory=time.time)
    subject: str = ""             # what the finding is about (mount, unit, process name) - for ack/snooze

    @property
    def fingerprint(self) -> str:
        return f"{self.check}:{self.subject}" if self.subject else self.check

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class ActionResult:
    request: ActionRequest
    ok: bool
    dry_run: bool
    message: str
    freed_bytes: int = 0
    output: str = ""
    duration_s: float = 0.0
    undo_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


def human_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} TiB"

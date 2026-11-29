"""Simple JSON-lines audit log.

Each line in the log file is one JSON object:

    {"timestamp": "...", "action": "encrypt", "filename": "...",
     "success": true, "detail": "..."}

Passwords and keys are never written to the log.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_LOG = Path.home() / ".securefile_lite" / "audit.jsonl"


def log_path() -> Path:
    """Return the audit log path (overridable via SECUREFILE_LITE_LOG)."""
    override = os.environ.get("SECUREFILE_LITE_LOG")
    return Path(override) if override else DEFAULT_LOG


def log_event(action: str, filename: str, success: bool, detail: str = "") -> None:
    """Append one event to the audit log."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": action,
        "filename": str(filename),
        "success": success,
        "detail": detail,
    }
    path = log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def read_events() -> list[dict]:
    """Read all events from the log, newest last. Malformed lines are skipped."""
    path = log_path()
    if not path.exists():
        return []
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def clear_log() -> None:
    """Delete all entries from the audit log."""
    path = log_path()
    if path.exists():
        path.unlink()

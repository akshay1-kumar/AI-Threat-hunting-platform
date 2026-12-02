"""Append-only JSON Lines audit log for security-relevant actions.

Entries record who/what/when for actions such as sending indicators to an
external threat-intelligence service. Secrets are never accepted: values
under keys that look like credentials are rejected before writing.
"""

from __future__ import annotations

import getpass
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_AUDIT_PATH = Path(
    os.environ.get("AUDIT_LOG_PATH")
    or Path(__file__).resolve().parents[1] / "results" / "audit" / "audit_log.jsonl"
)
_SECRET_MARKERS = ("key", "token", "secret", "password", "authorization")
_lock = threading.Lock()


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - platform dependent
        return "unknown"


def write_audit_event(action: str, details: dict | None = None, *, path: str | Path = DEFAULT_AUDIT_PATH) -> dict:
    details = dict(details or {})
    for name in details:
        if any(marker in str(name).lower() for marker in _SECRET_MARKERS):
            raise ValueError(f"Refusing to write credential-like field '{name}' to the audit log.")
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": _actor(),
        "action": str(action),
        "details": details,
    }
    audit_path = Path(path)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with _lock, audit_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")
    return entry


def read_audit_events(limit: int = 200, *, path: str | Path = DEFAULT_AUDIT_PATH) -> list[dict]:
    audit_path = Path(path)
    if not audit_path.exists():
        return []
    lines = audit_path.read_text(encoding="utf-8").splitlines()[-int(limit):]
    events = []
    for line in reversed(lines):
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events

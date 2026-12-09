"""Incident records: creation from detections, status workflow, audited changes.

Incidents are stored as JSON in SQLite (results/incidents/incidents.sqlite3,
override with INCIDENT_DB_PATH). Every change appends a timeline event and an
audit-log entry. Recommended actions are records only: approving one means an
analyst approved it, never that this platform executed it.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from src.audit_log import write_audit_event
from src.genai.safety import sanitize_untrusted

SEVERITIES = ("Critical", "High", "Medium", "Low")
STATUSES = ("Open", "Investigating", "Contained", "Resolved", "Closed", "False positive")
TRANSITIONS = {
    "Open": {"Investigating", "False positive"},
    "Investigating": {"Contained", "Resolved", "False positive"},
    "Contained": {"Investigating", "Resolved"},
    "Resolved": {"Closed", "Investigating"},
    "Closed": {"Investigating"},
    "False positive": {"Investigating"},
}
ACTION_STATES = ("Proposed", "Approved", "Rejected", "Completed")
LEVELS = ("Low", "Medium", "High")
# Analyst-assessed likelihood x impact. Documented so reports can show it.
RISK_MATRIX = {
    ("Low", "Low"): "Low", ("Low", "Medium"): "Low", ("Low", "High"): "Medium",
    ("Medium", "Low"): "Low", ("Medium", "Medium"): "Medium", ("Medium", "High"): "High",
    ("High", "Low"): "Medium", ("High", "Medium"): "High", ("High", "High"): "Critical",
}
MAX_TEXT = 4_000
DEFAULT_DB = Path(__file__).resolve().parents[2] / "results" / "incidents" / "incidents.sqlite3"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(text, limit: int = MAX_TEXT) -> str:
    return sanitize_untrusted(text, limit=limit)[0]


@dataclass
class Incident:
    id: str
    title: str
    severity: str
    status: str
    created_at: str
    updated_at: str
    created_by: str
    dataset: dict = field(default_factory=dict)
    record_ids: list = field(default_factory=list)
    evidence: list = field(default_factory=list)        # list of dicts (EvidenceCollector)
    iocs: list = field(default_factory=list)            # {value, type, public, verdict, sources}
    techniques: list = field(default_factory=list)      # {id, name, tactics, confidence, records, evidence}
    defenses: list = field(default_factory=list)        # {technique, d3fend_id, name, tactic}
    actions: list = field(default_factory=list)         # {id, description, source, state, decided_by, decided_at, note}
    timeline: list = field(default_factory=list)        # {time, actor, type, description}
    notes: list = field(default_factory=list)           # {time, actor, text}
    executive_summary: str = ""
    risk: dict = field(default_factory=dict)            # {likelihood, impact, rating, rationale}

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)

    @classmethod
    def from_json(cls, text: str) -> "Incident":
        return cls(**json.loads(text))


def _actor() -> str:
    import getpass

    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "analyst"


class IncidentStore:
    def __init__(self, path: str | Path | None = None, *, audit_path=None) -> None:
        resolved = path or os.environ.get("INCIDENT_DB_PATH") or DEFAULT_DB
        if str(resolved) != ":memory:":
            Path(resolved).parent.mkdir(parents=True, exist_ok=True)
        self._audit = {"path": audit_path} if audit_path else {}
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(resolved), check_same_thread=False)
        with self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, created_at TEXT, body TEXT)"
            )

    # ---- persistence -------------------------------------------------
    def _save(self, incident: Incident) -> None:
        incident.updated_at = _now()
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?)",
                (incident.id, incident.created_at, incident.to_json()),
            )

    def get(self, incident_id: str) -> Incident:
        with self._lock:
            row = self._db.execute("SELECT body FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError(f"Incident {incident_id} not found.")
        return Incident.from_json(row[0])

    def list(self) -> list[Incident]:
        with self._lock:
            rows = self._db.execute("SELECT body FROM incidents ORDER BY created_at DESC, id DESC").fetchall()
        return [Incident.from_json(row[0]) for row in rows]

    def _insert_new(self, incident: Incident) -> None:
        """Give a new incident the next free ID for today and insert it.

        A plain INSERT (not INSERT OR REPLACE) means two sessions creating an
        incident at the same moment can never overwrite each other: a clash
        raises IntegrityError and the next number is tried.
        """
        prefix = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-"
        incident.updated_at = _now()
        with self._lock, self._db:
            number = self._db.execute(
                "SELECT COUNT(*) FROM incidents WHERE id LIKE ?", (prefix + "%",)
            ).fetchone()[0] + 1
            for _attempt in range(1_000):
                incident.id = f"{prefix}{number:04d}"
                try:
                    self._db.execute(
                        "INSERT INTO incidents VALUES (?, ?, ?)",
                        (incident.id, incident.created_at, incident.to_json()),
                    )
                    return
                except sqlite3.IntegrityError:
                    number += 1
        raise RuntimeError("Could not allocate a unique incident ID.")

    def _event(self, incident: Incident, kind: str, description: str, actor: str | None = None) -> None:
        actor = actor or _actor()
        incident.timeline.append({"time": _now(), "actor": actor, "type": kind, "description": description})
        write_audit_event(f"incident.{kind}", {"incident": incident.id, "description": description}, **self._audit)

    # ---- operations ----------------------------------------------------
    def create(self, *, title: str, severity: str, collected: dict, dataset: dict) -> Incident:
        if severity not in SEVERITIES:
            raise ValueError(f"Severity must be one of {', '.join(SEVERITIES)}.")
        title = _clean(title, 200)
        if not title:
            raise ValueError("Give the incident a title.")
        if not collected.get("record_ids"):
            raise ValueError("Select at least one flagged record as evidence.")
        now = _now()
        incident = Incident(
            id="", title=title, severity=severity, status="Open",
            created_at=now, updated_at=now, created_by=_actor(), dataset=dataset,
            record_ids=list(collected["record_ids"]), evidence=collected.get("evidence", []),
            iocs=collected.get("iocs", []), techniques=collected.get("techniques", []),
            defenses=collected.get("defenses", []),
        )
        for item in collected.get("timeline", []):
            incident.timeline.append(item)
        created = f"Incident created with {len(incident.record_ids)} record(s); severity {severity}."
        incident.timeline.append({"time": now, "actor": incident.created_by, "type": "created", "description": created})
        for position, defense in enumerate(incident.defenses, start=1):
            incident.actions.append({
                "id": f"A{position}",
                "description": f"Apply D3FEND {defense['d3fend_id']} {defense['name']} ({defense['tactic']}) "
                               f"against {defense['technique']}",
                "source": "D3FEND recommendation", "state": "Proposed",
                "decided_by": None, "decided_at": None, "note": "",
            })
        self._insert_new(incident)
        # Audit after the insert so the entry carries the final incident ID.
        write_audit_event("incident.created", {"incident": incident.id, "description": created}, **self._audit)
        return incident

    def set_status(self, incident_id: str, status: str, *, note: str = "") -> Incident:
        incident = self.get(incident_id)
        if status not in TRANSITIONS.get(incident.status, set()):
            raise ValueError(f"Cannot move from {incident.status} to {status}.")
        note = _clean(note, 1000)
        if status == "False positive" and not note:
            raise ValueError("Explain why the incident is a false positive.")
        previous, incident.status = incident.status, status
        self._event(incident, "status", f"Status {previous} -> {status}" + (f": {note}" if note else ""))
        self._save(incident)
        return incident

    def set_severity(self, incident_id: str, severity: str, *, justification: str) -> Incident:
        if severity not in SEVERITIES:
            raise ValueError(f"Severity must be one of {', '.join(SEVERITIES)}.")
        justification = _clean(justification, 1000)
        if not justification:
            raise ValueError("Give a justification for the severity change.")
        incident = self.get(incident_id)
        previous, incident.severity = incident.severity, severity
        self._event(incident, "severity", f"Severity {previous} -> {severity}: {justification}")
        self._save(incident)
        return incident

    def add_note(self, incident_id: str, text: str) -> Incident:
        text = _clean(text)
        if not text:
            raise ValueError("The note is empty.")
        incident = self.get(incident_id)
        incident.notes.append({"time": _now(), "actor": _actor(), "text": text})
        self._event(incident, "note", "Analyst note added.")
        self._save(incident)
        return incident

    def add_ioc(self, incident_id: str, ioc: dict) -> Incident:
        incident = self.get(incident_id)
        if any(item["value"] == ioc["value"] for item in incident.iocs):
            raise ValueError(f"{ioc['value']} is already associated.")
        incident.iocs.append(ioc)
        self._event(incident, "ioc", f"IOC associated: {ioc['value']} ({ioc['type']}).")
        self._save(incident)
        return incident

    def add_action(self, incident_id: str, description: str) -> Incident:
        description = _clean(description, 500)
        if not description:
            raise ValueError("Describe the action.")
        incident = self.get(incident_id)
        incident.actions.append({
            "id": f"A{len(incident.actions) + 1}", "description": description,
            "source": "Analyst", "state": "Proposed", "decided_by": None, "decided_at": None, "note": "",
        })
        self._event(incident, "action", f"Action proposed: {description}")
        self._save(incident)
        return incident

    def decide_action(self, incident_id: str, action_id: str, state: str, *, note: str = "") -> Incident:
        if state not in ACTION_STATES[1:]:
            raise ValueError("An action can be approved, rejected, or marked completed.")
        incident = self.get(incident_id)
        action = next((item for item in incident.actions if item["id"] == action_id), None)
        if action is None:
            raise KeyError(f"Action {action_id} not found.")
        if state == "Completed" and action["state"] != "Approved":
            raise ValueError("Only approved actions can be marked completed.")
        action.update(state=state, decided_by=_actor(), decided_at=_now(), note=_clean(note, 500))
        self._event(
            incident, "action",
            f"Action {action_id} {state.lower()} by analyst"
            + (" (performed outside this platform)" if state == "Completed" else "")
            + (f": {action['note']}" if action["note"] else ""),
        )
        self._save(incident)
        return incident

    def set_risk(self, incident_id: str, *, likelihood: str, impact: str, rationale: str) -> Incident:
        if likelihood not in LEVELS or impact not in LEVELS:
            raise ValueError("Likelihood and impact must be Low, Medium, or High.")
        rationale = _clean(rationale, 1500)
        if not rationale:
            raise ValueError("Explain the risk assessment.")
        incident = self.get(incident_id)
        incident.risk = {
            "likelihood": likelihood, "impact": impact,
            "rating": RISK_MATRIX[(likelihood, impact)], "rationale": rationale,
            "assessed_by": _actor(), "assessed_at": _now(),
        }
        self._event(incident, "risk", f"Risk assessed: {incident.risk['rating']} (likelihood {likelihood}, impact {impact}).")
        self._save(incident)
        return incident

    def set_summary(self, incident_id: str, summary: str) -> Incident:
        incident = self.get(incident_id)
        incident.executive_summary = _clean(summary)
        self._event(incident, "summary", "Executive summary updated.")
        self._save(incident)
        return incident

    def close(self) -> None:
        self._db.close()

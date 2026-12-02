"""Evidence-based mapping of flagged records to MITRE ATT&CK techniques.

Only flagged (suspicious) records are mapped, and only when there is
evidence beyond the anomaly score:

1. Dataset label evidence: the record's attack label matches a rule in
   label_mappings.LABEL_RULES (confidence high or medium, with rationale).
2. Behavioural evidence (needs source IP and destination port columns):
   * T1046 Network Service Discovery: one source reaches at least
     PORT_SCAN_MIN_PORTS distinct destination ports among flagged flows.
   * T1110 Brute Force: one source sends at least BRUTE_FORCE_MIN_FLOWS
     flagged flows to a single authentication-service port.
   Both are "medium": they describe a traffic pattern, not a confirmed attack.

An anomaly score alone never produces a mapping; such records are counted
as "anomaly only, no ATT&CK evidence".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from src.mitre.label_mappings import (
    BENIGN_LABELS,
    LABEL_RULES,
    UNMAPPED_LABELS,
    normalize_attack_label,
)
from src.mitre.technique_database import MitreKnowledgeBase


PORT_SCAN_MIN_PORTS = 20
BRUTE_FORCE_MIN_FLOWS = 20
AUTH_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
    389: "LDAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC",
}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
OBSERVATION_COLUMNS = [
    "record_index", "technique_id", "technique", "tactics", "confidence",
    "evidence_source", "evidence", "severity", "anomaly_score", "timestamp",
]


@dataclass
class MappingReport:
    observations: pd.DataFrame
    unmapped_labels: pd.DataFrame
    flagged_total: int
    benign_labelled_flagged: int
    anomaly_only_flagged: int
    notes: list[str] = field(default_factory=list)

    @property
    def mapped_records(self) -> int:
        return int(self.observations["record_index"].nunique()) if not self.observations.empty else 0

    def technique_summary(self) -> pd.DataFrame:
        if self.observations.empty:
            return pd.DataFrame(columns=[
                "technique_id", "technique", "tactics", "records", "confidence",
                "evidence_sources", "first_seen", "last_seen",
            ])
        rows = []
        for technique_id, group in self.observations.groupby("technique_id", sort=False):
            confidence = min(group["confidence"], key=CONFIDENCE_RANK.__getitem__)
            times = group["timestamp"].dropna()
            rows.append({
                "technique_id": technique_id,
                "technique": group["technique"].iloc[0],
                "tactics": group["tactics"].iloc[0],
                "records": int(group["record_index"].nunique()),
                "confidence": confidence,
                "evidence_sources": ", ".join(sorted(group["evidence_source"].unique())),
                "first_seen": times.min() if not times.empty else pd.NaT,
                "last_seen": times.max() if not times.empty else pd.NaT,
            })
        return (
            pd.DataFrame(rows)
            .sort_values(["confidence", "records"], key=lambda column: (
                column.map(CONFIDENCE_RANK) if column.name == "confidence" else -column
            ))
            .reset_index(drop=True)
        )


def parse_timestamps(series: pd.Series) -> pd.Series:
    """Parse dataset timestamps; use day-first when a value proves it (e.g. 14/02/2018)."""
    text = series.astype("string")
    sample = text.dropna().head(2000)
    first_fields = sample.str.extract(r"^\s*(\d{1,2})[/.-](\d{1,2})[/.-]\d{2,4}")[0].dropna()
    dayfirst = bool(len(first_fields)) and (pd.to_numeric(first_fields, errors="coerce") > 12).any()
    return pd.to_datetime(text, errors="coerce", utc=True, dayfirst=dayfirst, format="mixed")


def _technique_fields(kb: MitreKnowledgeBase, technique_id: str) -> dict:
    return {
        "technique_id": technique_id,
        "technique": kb.display_name(technique_id),
        "tactics": ", ".join(kb.tactic_names(technique_id)),
    }


def map_detections(
    dataset: pd.DataFrame,
    results: pd.DataFrame,
    kb: MitreKnowledgeBase,
    *,
    attack_type_column: str | None = None,
    source_ip_column: str | None = None,
    destination_port_column: str | None = None,
    timestamp_column: str | None = None,
) -> MappingReport:
    flagged = results.loc[results["prediction"] == -1]
    flagged_index = flagged.index.intersection(dataset.index)
    notes: list[str] = []
    timestamps = (
        parse_timestamps(dataset.loc[flagged_index, timestamp_column])
        if timestamp_column and timestamp_column in dataset else pd.Series(pd.NaT, index=flagged_index)
    )

    def context(index) -> dict:
        row = flagged.loc[index]
        return {
            "record_index": index,
            "severity": row.get("severity"),
            "anomaly_score": row.get("anomaly_score"),
            "timestamp": timestamps.get(index, pd.NaT),
        }

    observations: list[dict] = []
    unmapped: dict[str, dict] = {}
    benign_flagged = 0
    labelled = pd.Series(False, index=flagged_index)

    if attack_type_column and attack_type_column in dataset:
        raw_labels = dataset.loc[flagged_index, attack_type_column]
        for index, raw in raw_labels.items():
            if raw is None or pd.isna(raw) or not str(raw).strip():
                continue
            label = normalize_attack_label(raw)
            if label in BENIGN_LABELS:
                benign_flagged += 1
                labelled.loc[index] = True
                continue
            rule = LABEL_RULES.get(label)
            if rule is None or kb.technique(rule.technique_id) is None:
                entry = unmapped.setdefault(label, {
                    "dataset_label": str(raw).strip(),
                    "flagged_records": 0,
                    "reason": UNMAPPED_LABELS.get(
                        label, "No evidence-based ATT&CK rule exists for this label."
                    ),
                })
                entry["flagged_records"] += 1
                labelled.loc[index] = True
                continue
            labelled.loc[index] = True
            observations.append({
                **context(index),
                **_technique_fields(kb, rule.technique_id),
                "confidence": rule.confidence,
                "evidence_source": "Dataset label",
                "evidence": f"Dataset label '{str(raw).strip()}': {rule.rationale}",
            })
    else:
        notes.append("No attack-label column: mappings can only come from behavioural evidence.")

    if source_ip_column and destination_port_column and not flagged_index.empty:
        traffic = pd.DataFrame({
            "source": dataset.loc[flagged_index, source_ip_column].astype("string"),
            "port": pd.to_numeric(dataset.loc[flagged_index, destination_port_column], errors="coerce"),
        }).dropna()
        for source, group in traffic.groupby("source"):
            ports = group["port"].nunique()
            if ports >= PORT_SCAN_MIN_PORTS:
                for index in group.index:
                    observations.append({
                        **context(index),
                        **_technique_fields(kb, "T1046"),
                        "confidence": "medium",
                        "evidence_source": "Traffic pattern",
                        "evidence": (
                            f"Source {source} reached {ports} distinct destination ports "
                            f"in flagged flows (threshold {PORT_SCAN_MIN_PORTS})."
                        ),
                    })
            for port, port_group in group.groupby("port"):
                service = AUTH_PORTS.get(int(port))
                if service and len(port_group) >= BRUTE_FORCE_MIN_FLOWS:
                    for index in port_group.index:
                        observations.append({
                            **context(index),
                            **_technique_fields(kb, "T1110"),
                            "confidence": "medium",
                            "evidence_source": "Traffic pattern",
                            "evidence": (
                                f"Source {source} sent {len(port_group)} flagged flows to "
                                f"{service} port {int(port)} (threshold {BRUTE_FORCE_MIN_FLOWS})."
                            ),
                        })
    else:
        notes.append(
            "Behavioural rules (port scanning, repeated authentication attempts) need "
            "source IP and destination port columns; they were not applied."
        )

    frame = pd.DataFrame(observations, columns=OBSERVATION_COLUMNS)
    if not frame.empty:
        frame["_rank"] = frame["confidence"].map(CONFIDENCE_RANK)
        frame = (
            frame.sort_values("_rank", kind="stable")
            .drop_duplicates(["record_index", "technique_id"])
            .drop(columns="_rank")
            .reset_index(drop=True)
        )
    mapped = set(frame["record_index"]) if not frame.empty else set()
    anomaly_only = int(sum(
        1 for index in flagged_index
        if index not in mapped and not labelled.get(index, False)
    ))
    unmapped_frame = pd.DataFrame(
        list(unmapped.values()), columns=["dataset_label", "flagged_records", "reason"]
    ).sort_values("flagged_records", ascending=False, ignore_index=True)
    return MappingReport(
        observations=frame,
        unmapped_labels=unmapped_frame,
        flagged_total=int(len(flagged_index)),
        benign_labelled_flagged=benign_flagged,
        anomaly_only_flagged=anomaly_only,
        notes=notes,
    )


def build_timeline(observations: pd.DataFrame, *, freq: str | None = None) -> pd.DataFrame:
    """Counts of mapped records per technique per time bucket (timestamped rows only)."""
    timed = observations.dropna(subset=["timestamp"]) if not observations.empty else observations
    if timed.empty:
        return pd.DataFrame(columns=["time", "technique_id", "technique", "records"])
    span = timed["timestamp"].max() - timed["timestamp"].min()
    if freq is None:
        freq = "1min" if span <= pd.Timedelta(hours=2) else "1h" if span <= pd.Timedelta(days=3) else "1D"
    grouped = (
        timed.assign(time=timed["timestamp"].dt.floor(freq))
        .groupby(["time", "technique_id", "technique"])["record_index"].nunique()
        .rename("records").reset_index()
    )
    return grouped.sort_values("time", ignore_index=True)


def label_mapping(raw_label):
    """(rule, reason) for one dataset label; rule is None when unmapped."""
    if raw_label is None or pd.isna(raw_label) or not str(raw_label).strip():
        return None, "The record has no dataset attack label."
    label = normalize_attack_label(raw_label)
    if label in BENIGN_LABELS:
        return None, "The dataset labels this record as benign traffic."
    rule = LABEL_RULES.get(label)
    if rule is None:
        return None, UNMAPPED_LABELS.get(label, "No evidence-based ATT&CK rule exists for this label.")
    return rule, rule.rationale


_SAFE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def is_technique_id(value: str) -> bool:
    return bool(_SAFE_ID.match(str(value)))

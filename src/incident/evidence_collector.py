"""Collect incident evidence from detection results for selected records.

Only facts already present in the session are collected: dataset fields,
model scores, ATT&CK observations, MITRE D3FEND mappings, and any
threat-intelligence verdicts already looked up. IOCs that have not been
checked are marked "not checked", never assumed malicious.
"""

from __future__ import annotations

import pandas as pd

from src.genai.safety import sanitize_untrusted
from src.threat_intelligence.ioc_matcher import extract_indicators
from src.timestamps import infer_dayfirst, parse_timestamps

MAX_RECORDS = 500
DEFENSES_PER_TECHNIQUE = 3
PREFERRED_D3FEND_TACTICS = ("Detect", "Harden", "Isolate", "Evict", "Restore", "Deceive", "Model")


def _field(record: pd.Series, column) -> str:
    if not column or column not in record.index:
        return "Not in dataset"
    value = record[column]
    if value is None or (not isinstance(value, str) and pd.isna(value)) or not str(value).strip():
        return "Missing"
    return sanitize_untrusted(value, limit=200)[0]


def collect_evidence(
    dataset: pd.DataFrame,
    results: pd.DataFrame,
    record_ids,
    *,
    columns: dict | None = None,
    mitre_report=None,
    kb=None,
    enrichments=None,
) -> dict:
    columns = columns or {}
    record_ids = [index for index in list(record_ids)[:MAX_RECORDS] if index in results.index]
    if not record_ids:
        return {"record_ids": [], "evidence": [], "iocs": [], "techniques": [], "defenses": [], "timeline": []}

    timestamp_column = columns.get("timestamp")
    times = (
        parse_timestamps(dataset.loc[record_ids, timestamp_column],
                         dayfirst=infer_dayfirst(dataset[timestamp_column]))
        if timestamp_column and timestamp_column in dataset else pd.Series(pd.NaT, index=record_ids)
    )
    observations = (
        mitre_report.observations.loc[mitre_report.observations["record_index"].isin(record_ids)]
        if mitre_report is not None and not mitre_report.observations.empty else pd.DataFrame()
    )

    evidence, timeline = [], []
    for index in record_ids:
        record, detection = dataset.loc[index], results.loc[index]
        mapped = (
            ", ".join(f"{row.technique_id} ({row.confidence})"
                      for row in observations.loc[observations["record_index"] == index].itertuples())
            if not observations.empty else ""
        )
        reference = detection.get("reference_percentile")
        item = {
            "record": index if isinstance(index, (int, str)) else str(index),
            "severity": str(detection.get("severity", "")),
            "anomaly_score": float(detection["anomaly_score"]),
            "reference_percentile": float(reference) if reference is not None and pd.notna(reference) else None,
            "signal_strength": detection.get("signal_strength"),
            "dataset_label": _field(record, columns.get("attack_type")),
            "source_ip": _field(record, columns.get("source_ip")),
            "destination_ip": _field(record, columns.get("destination_ip")),
            "destination_port": _field(record, columns.get("destination_port")),
            "time": _field(record, timestamp_column),
            "attack_mapping": mapped or "None (no evidence beyond the anomaly score)",
        }
        evidence.append(item)
        moment = times.get(index, pd.NaT)
        if pd.notna(moment):
            timeline.append({
                "time": moment.isoformat(),
                "actor": "dataset",
                "type": "observed",
                "description": f"Record {item['record']} ({item['severity']}, label {item['dataset_label']}) "
                               f"{item['source_ip']} -> {item['destination_ip']}",
            })
    timeline.sort(key=lambda event: event["time"])

    known = {enrichment.indicator.value: enrichment for enrichment in enrichments or []}
    iocs, seen = [], set()
    for item in evidence:
        for field_name in ("source_ip", "destination_ip"):
            for indicator in extract_indicators(item[field_name], source=f"record {item['record']}"):
                if indicator.value in seen:
                    continue
                seen.add(indicator.value)
                enrichment = known.get(indicator.value)
                iocs.append({
                    "value": indicator.value,
                    "type": indicator.type.value,
                    "public": indicator.is_public,
                    "role": field_name.replace("_", " "),
                    "verdict": enrichment.verdict.value if enrichment else "not checked",
                    "sources": (
                        "; ".join(f"{result.provider}: {result.verdict.value}" for result in enrichment.results)
                        if enrichment else ""
                    ),
                })

    techniques = []
    if not observations.empty:
        rank = {"high": 0, "medium": 1, "low": 2}
        for technique_id, group in observations.groupby("technique_id"):
            techniques.append({
                "id": technique_id,
                "name": group["technique"].iloc[0],
                "tactics": group["tactics"].iloc[0],
                "confidence": min(group["confidence"], key=rank.__getitem__),
                "records": int(group["record_index"].nunique()),
                "evidence": str(group["evidence"].iloc[0]),
            })
        techniques.sort(key=lambda item: (rank[item["confidence"]], -item["records"]))

    defenses = []
    if kb is not None:
        for technique in techniques:
            mappings = sorted(
                kb.d3fend_mappings.get(technique["id"], []),
                key=lambda item: PREFERRED_D3FEND_TACTICS.index(item["tactic"])
                if item["tactic"] in PREFERRED_D3FEND_TACTICS else 99,
            )
            for item in mappings[:DEFENSES_PER_TECHNIQUE]:
                defenses.append({
                    "technique": technique["id"], "d3fend_id": item["d3fend_id"],
                    "name": item["name"], "tactic": item["tactic"],
                })

    return {
        "record_ids": [item["record"] for item in evidence],
        "evidence": evidence,
        "iocs": iocs,
        "techniques": techniques,
        "defenses": defenses,
        "timeline": timeline,
    }


def suggested_severity(results: pd.DataFrame, record_ids) -> str:
    """Highest relative severity among the selected records (analyst can change it)."""
    order = ["Critical", "High", "Medium", "Low"]
    present = set(results.loc[[index for index in record_ids if index in results.index], "severity"])
    return next((level for level in order if level in present), "Low")

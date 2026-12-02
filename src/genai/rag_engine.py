"""Evidence corpus and retrieval for the AI analyst (retrieval-augmented generation).

The corpus is built only from this session's actual results: the detection
summary, flagged records, ATT&CK mappings with MITRE descriptions, D3FEND
countermeasures, threat-intelligence lookups, and analyst notes. Each item
gets an evidence ID ([D1], [D2], ...) that answers must cite. Retrieval is
TF-IDF cosine similarity (scikit-learn), so no embedding model is needed.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from src.genai.safety import sanitize_untrusted

MAX_RECORDS = 40
MAX_COUNTERMEASURES = 8
DESCRIPTION_CHARS = 500


@dataclass
class EvidenceItem:
    id: str
    kind: str
    title: str
    text: str
    untrusted_instructions_removed: bool = False
    pinned: bool = False

    def render(self) -> str:
        return f"[{self.id}] ({self.kind}) {self.title}\n{self.text}"


class EvidenceCorpus:
    def __init__(self) -> None:
        self.items: list[EvidenceItem] = []
        self._by_key: dict[str, EvidenceItem] = {}

    def add(self, kind: str, title: str, lines, *, key: str | None = None,
            untrusted: bool = False, pinned: bool = False) -> EvidenceItem:
        flagged = False
        rendered = []
        for line in lines:
            if line is None:
                continue
            if untrusted:
                line, removed = sanitize_untrusted(line)
                flagged = flagged or removed
            rendered.append(str(line))
        item = EvidenceItem(
            id=f"D{len(self.items) + 1}", kind=kind, title=title,
            text="\n".join(rendered), untrusted_instructions_removed=flagged, pinned=pinned,
        )
        self.items.append(item)
        if key:
            self._by_key[key] = item
        return item

    def get(self, key: str) -> EvidenceItem | None:
        return self._by_key.get(key)

    @property
    def ids(self) -> list[str]:
        return [item.id for item in self.items]

    def retrieve(self, query: str, *, top_k: int = 8, include: list[EvidenceItem] | None = None) -> list[EvidenceItem]:
        """Pinned items, explicitly included items, then the top-k most similar."""
        chosen: dict[str, EvidenceItem] = {item.id: item for item in self.items if item.pinned}
        for item in include or []:
            chosen[item.id] = item
        candidates = [item for item in self.items if item.id not in chosen]
        if candidates and query.strip():
            texts = [f"{item.title} {item.text}" for item in candidates]
            vectorizer = TfidfVectorizer(token_pattern=r"(?u)\b[\w.:-]+\b", sublinear_tf=True)
            matrix = vectorizer.fit_transform(texts + [query])
            scores = cosine_similarity(matrix[-1], matrix[:-1]).ravel()
            order = np.argsort(-scores, kind="stable")
            for position in order[:top_k]:
                if scores[position] > 0:
                    chosen[candidates[position].id] = candidates[position]
        return sorted(chosen.values(), key=lambda item: int(item.id[1:]))


def _value(record, column):
    if column is None or column not in record.index:
        return "not in dataset"
    value = record[column]
    if value is None or (not isinstance(value, str) and pd.isna(value)):
        return "missing"
    return str(value).strip() or "missing"


def build_corpus(context: dict) -> EvidenceCorpus:
    """Build the evidence corpus from session results (all keys optional)."""
    corpus = EvidenceCorpus()
    dataset: pd.DataFrame | None = context.get("dataset")
    results: pd.DataFrame | None = context.get("results")
    info = context.get("info") or {}
    report = context.get("mitre_report")
    kb = context.get("kb")

    if results is None or dataset is None:
        corpus.add("detection summary", "No detection run", [
            "No threat detection has been run in this session, so there are no flagged records, "
            "scores, or mappings to discuss.",
        ], key="summary", pinned=True)
    else:
        flagged = results.loc[results["prediction"] == -1]
        severity = flagged["severity"].value_counts() if "severity" in flagged else pd.Series(dtype=int)
        signal = flagged["signal_strength"].value_counts() if "signal_strength" in flagged else pd.Series(dtype=int)
        lines = [
            f"Dataset: {sanitize_untrusted(info.get('dataset_name', 'uploaded CSV'))[0]}; "
            f"{len(dataset):,} records, {len(dataset.columns)} columns. Dataset analysis, not live telemetry.",
            f"Detection model: {info.get('model_name', 'unknown')}; reference: {info.get('reference_mode', 'unknown')} "
            f"({info.get('training_records', 'unknown')} fit rows).",
            f"Flagged as suspicious: {len(flagged):,} of {len(results):,} "
            f"(prediction rate {len(flagged) / max(len(results), 1) * 100:.2f}%). "
            "The prediction rate is not an accuracy figure.",
            "Severity tiers (relative to this dataset): "
            + ", ".join(f"{name} {int(severity.get(name, 0)):,}" for name in ("Critical", "High", "Medium", "Low")),
        ]
        if not signal.empty:
            lines.append(
                "Signal strength vs reference traffic: "
                + ", ".join(f"{name} {int(count):,}" for name, count in signal.items())
                + ". Signal strength is a triage indicator, not a probability of attack."
            )
        accuracy = context.get("heldout_accuracy")
        lines.append(
            f"Held-out accuracy (separate supervised evaluation): {accuracy}"
            if accuracy else "No held-out accuracy has been measured for this run."
        )
        if context.get("label_column"):
            lines.append(f"Dataset label column: {context['label_column']} (ground truth supplied by the dataset).")
        corpus.add("detection summary", "Detection run summary", lines, key="summary", pinned=True)

        mapped_by_record: dict = {}
        if report is not None and not report.observations.empty:
            for row in report.observations.itertuples(index=False):
                mapped_by_record.setdefault(row.record_index, []).append(f"{row.technique_id} ({row.confidence})")

        columns = context.get("columns") or {}
        selected = context.get("selected_record")
        ranked = flagged.sort_values("anomaly_score", ascending=False).index[:MAX_RECORDS].tolist()
        if selected is not None and selected in results.index and selected not in ranked:
            ranked.append(selected)
        for index in ranked:
            record = dataset.loc[index]
            detection = results.loc[index]
            reference = detection.get("reference_percentile")
            corpus.add("flagged record", f"Record {index}", [
                f"Record {index}: {'flagged' if detection['prediction'] == -1 else 'not flagged'}, "
                f"severity {detection.get('severity', 'unknown')}, anomaly score {float(detection['anomaly_score']):.6g}"
                + (f", more unusual than {reference:.2f}% of reference traffic ({detection.get('signal_strength')})"
                   if reference is not None and pd.notna(reference) else ""),
                f"Dataset label: {_value(record, columns.get('attack_type'))}",
                f"Source IP: {_value(record, columns.get('source_ip'))}; destination IP: "
                f"{_value(record, columns.get('destination_ip'))}; destination port: "
                f"{_value(record, columns.get('destination_port'))}",
                f"Time: {_value(record, columns.get('timestamp'))}",
                "ATT&CK mapping: " + (", ".join(mapped_by_record.get(index, [])) or "none (no evidence beyond the score)"),
            ], key=f"record:{index}", untrusted=True, pinned=(index == selected))

    if report is not None:
        summary = report.technique_summary()
        corpus.add("ATT&CK mapping summary", "ATT&CK mapping coverage", [
            f"Flagged {report.flagged_total:,}; mapped to ATT&CK {report.mapped_records:,}; "
            f"labelled benign {report.benign_labelled_flagged:,}; anomaly only with no evidence "
            f"{report.anomaly_only_flagged:,}.",
            *report.notes,
            *(f"Unmapped dataset label '{row.dataset_label}' ({row.flagged_records:,} records): {row.reason}"
              for row in report.unmapped_labels.itertuples(index=False)),
        ], key="mitre_coverage", untrusted=True)
        for row in summary.itertuples(index=False):
            technique = kb.technique(row.technique_id) if kb else None
            evidence = report.observations.loc[report.observations["technique_id"] == row.technique_id, "evidence"]
            corpus.add("ATT&CK technique", f"{row.technique_id} {row.technique}", [
                f"{row.technique_id} {row.technique} (tactics: {row.tactics}); {row.records:,} mapped "
                f"flagged records; strongest confidence {row.confidence}; evidence sources: {row.evidence_sources}.",
                f"Example evidence: {evidence.iloc[0]}" if not evidence.empty else None,
                f"MITRE description: {technique.description[:DESCRIPTION_CHARS]}" if technique else None,
            ], key=f"technique:{row.technique_id}", untrusted=True)
            if kb is not None:
                mappings = kb.d3fend_mappings.get(row.technique_id, [])
                if mappings:
                    corpus.add("D3FEND countermeasures", f"D3FEND for {row.technique_id}", [
                        f"MITRE D3FEND countermeasures mapped to {row.technique_id}:",
                        *(
                            f"{item['d3fend_id']} {item['name']} ({item['tactic']}): "
                            f"{kb.d3fend_techniques.get(item['ontology_id'], {}).get('definition', '')[:220]}"
                            for item in mappings[:MAX_COUNTERMEASURES]
                        ),
                    ], key=f"d3fend:{row.technique_id}")
                else:
                    corpus.add("D3FEND countermeasures", f"D3FEND for {row.technique_id}", [
                        f"MITRE D3FEND {kb.d3fend_version} has no countermeasures mapped to {row.technique_id}.",
                    ], key=f"d3fend:{row.technique_id}")

    for enrichment in context.get("cti_enrichments") or []:
        corpus.add("threat intelligence", f"Reputation of {enrichment.indicator.value}", [
            f"Indicator {enrichment.indicator.value} ({enrichment.indicator.type.value}, "
            f"{'public' if enrichment.indicator.is_public else 'private/internal'}): aggregate verdict "
            f"{enrichment.verdict.value}. 'unknown' means no source had data; it is not malicious.",
            *(
                f"{result.provider}: {result.verdict.value}"
                + (f", confidence {result.confidence:.0%} ({result.confidence_basis})" if result.confidence is not None else "")
                + (f"; evidence: {'; '.join(result.evidence[:3])}" if result.evidence else "")
                for result in enrichment.results
            ),
        ], key=f"cti:{enrichment.indicator.key()}", untrusted=True)

    for case, note in (context.get("notes") or {}).items():
        if str(note).strip():
            corpus.add("analyst note", f"Analyst note for {case}", [note], key=f"note:{case}", untrusted=True)
    return corpus

"""D3FEND countermeasures for observed ATT&CK techniques.

Recommendations come only from MITRE's own ATT&CK-to-D3FEND mappings in the
bundled extract. When D3FEND has no mapping for a technique, the result says
so instead of borrowing countermeasures from another technique. Every
recommendation is a candidate control for analyst review; nothing here is
applied automatically.
"""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

from src.mitre.technique_database import MitreKnowledgeBase


D3FEND_TACTIC_ORDER = ["Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"]


@dataclass
class DefenseRecommendation:
    technique_id: str
    technique: str
    countermeasures: pd.DataFrame
    note: str | None = None


def recommendations_for(
    technique_ids,
    kb: MitreKnowledgeBase,
    *,
    tactics: list[str] | None = None,
) -> list[DefenseRecommendation]:
    recommendations = []
    for technique_id in dict.fromkeys(technique_ids):
        rows = []
        for mapping in kb.d3fend_mappings.get(technique_id, []):
            if tactics and mapping.get("tactic") not in tactics:
                continue
            details = kb.d3fend_techniques.get(mapping["ontology_id"], {})
            rows.append({
                "d3fend_id": mapping["d3fend_id"],
                "countermeasure": mapping["name"],
                "d3fend_tactic": mapping.get("tactic"),
                "category": mapping.get("parent"),
                "definition": details.get("definition", ""),
                "guidance": details.get("guidance", ""),
                "relationships": "; ".join(mapping.get("relationships", [])),
                "url": details.get("url"),
            })
        frame = pd.DataFrame(rows, columns=[
            "d3fend_id", "countermeasure", "d3fend_tactic", "category",
            "definition", "guidance", "relationships", "url",
        ])
        if not frame.empty:
            order = {name: position for position, name in enumerate(D3FEND_TACTIC_ORDER)}
            frame = frame.sort_values(
                ["d3fend_tactic", "countermeasure"],
                key=lambda column: column.map(order).fillna(99) if column.name == "d3fend_tactic" else column,
                ignore_index=True,
            )
        note = None
        if technique_id not in kb.d3fend_mappings:
            note = "D3FEND mappings for this technique were not included in the bundled data."
        elif frame.empty and not tactics:
            note = (
                f"MITRE D3FEND {kb.d3fend_version} has no countermeasures mapped to "
                f"{technique_id}. Use the general response guidance and organisational policy."
            )
        elif frame.empty:
            note = "No countermeasures in the selected D3FEND tactics."
        recommendations.append(DefenseRecommendation(
            technique_id=technique_id,
            technique=kb.display_name(technique_id),
            countermeasures=frame,
            note=note,
        ))
    return recommendations

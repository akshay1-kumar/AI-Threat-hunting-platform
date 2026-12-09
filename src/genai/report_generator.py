"""Incident-report drafting: an evidence-only draft and an optional AI narrative.

``evidence_report`` assembles the facts directly from the evidence corpus and
needs no model. ``ai_report`` asks the local model for a narrative grounded
in the same evidence, then verifies it. Either draft is for analyst review.
"""

from __future__ import annotations

from datetime import datetime, timezone

from src.audit_log import write_audit_event
from src.genai.llm_client import LLMUnavailable, OllamaClient
from src.genai.rag_engine import EvidenceCorpus
from src.genai.safety import verify_answer
from src.genai.threat_analyzer import SYSTEM_PROMPT, evidence_block

REPORT_SECTIONS = (
    "Executive summary",
    "Scope and data",
    "Findings and evidence",
    "Threat intelligence",
    "Risk assessment",
    "Recommended actions (require analyst approval)",
    "Limitations and uncertainties",
)
KIND_SECTIONS = {
    "detection summary": "Scope and data",
    "flagged record": "Findings and evidence",
    "ATT&CK mapping summary": "Findings and evidence",
    "ATT&CK technique": "Findings and evidence",
    "D3FEND countermeasures": "Recommended actions (require analyst approval)",
    "threat intelligence": "Threat intelligence",
    "analyst note": "Findings and evidence",
}
MAX_RECORDS_IN_REPORT = 10


def evidence_report(corpus: EvidenceCorpus, *, title: str = "Incident report draft") -> str:
    """Facts-only markdown report; no model, no interpretation."""
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    grouped: dict[str, list[str]] = {section: [] for section in REPORT_SECTIONS}
    records = 0
    for item in corpus.items:
        section = KIND_SECTIONS.get(item.kind, "Findings and evidence")
        if item.kind == "flagged record":
            records += 1
            if records > MAX_RECORDS_IN_REPORT:
                continue
        grouped[section].append(f"**[{item.id}] {item.title}**\n\n" + item.text.replace("\n", "  \n"))
    grouped["Executive summary"].append(
        "Evidence-only draft generated without a language model. It lists recorded facts; "
        "an analyst must write the assessment."
    )
    grouped["Risk assessment"].append(
        "Not assessed automatically. Severity tiers and signal strength rank unusualness within "
        "this dataset; they do not measure business impact."
    )
    grouped["Limitations and uncertainties"].append(
        "Offline analysis of an uploaded dataset, not live telemetry. Model alerts are leads, not "
        "proof of compromise. No containment action has been taken by this platform."
    )
    if records > MAX_RECORDS_IN_REPORT:
        grouped["Findings and evidence"].append(
            f"{records - MAX_RECORDS_IN_REPORT} further flagged records are omitted from this draft."
        )
    body = [f"# {title}", f"_Generated {created}_"]
    for section in REPORT_SECTIONS:
        body.append(f"## {section}")
        body.extend(grouped[section] or ["No evidence recorded for this section."])
    return "\n\n".join(body)


def ai_report(client: OllamaClient, corpus: EvidenceCorpus, *, top_k: int = 14):
    """Model-written narrative grounded in the evidence; returns (text, verification, items)."""
    items = corpus.retrieve(
        "summary flagged record severity technique D3FEND threat intelligence note", top_k=top_k
    )
    instruction = (
        "Write an incident report in markdown with exactly these sections: "
        + "; ".join(REPORT_SECTIONS)
        + ". Cite evidence IDs for every fact. In 'Risk assessment', state the evidence and the "
        "uncertainty rather than inventing impact. In 'Recommended actions', recommend steps for "
        "a human analyst and say that containment requires analyst approval."
    )
    audit = {"provider": getattr(client, "provider", "unknown"), "model": client.model,
             "task": "incident report draft", "evidence_ids": [item.id for item in items]}
    try:
        text = client.chat([
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"{evidence_block(items)}\n\nTask: {instruction}"},
        ], max_tokens=1600)
    except LLMUnavailable:
        write_audit_event("genai.report", {**audit, "outcome": "unavailable"})
        raise
    write_audit_event("genai.report", {**audit, "outcome": "answered"})
    return text, verify_answer(text, evidence_block(items), [item.id for item in items]), items


__all__ = ["LLMUnavailable", "ai_report", "evidence_report"]

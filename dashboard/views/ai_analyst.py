"""AI Security Analyst page: grounded answers from a local Ollama model."""

from __future__ import annotations

import streamlit as st

from dashboard.views.mitre_attack import knowledge_base, mapping_report
from src.genai.llm_client import LLMUnavailable, available_clients
from src.genai.rag_engine import build_corpus
from src.genai.report_generator import ai_report, evidence_report
from src.genai.threat_analyzer import TASKS, run_analysis
from src.safe_output import escape_markdown

MAX_HISTORY = 10


def _choose_client():
    """Pick the model provider; hosted providers need per-session consent first.

    Returns (client, may_send). ``may_send`` is False until the analyst allows
    a hosted provider to receive evidence; local Ollama never needs consent.
    """
    clients = {client.provider: client for client in available_clients()}
    if len(clients) > 1:
        provider = st.radio(
            "Model provider", list(clients), horizontal=True, key="ai_provider",
            help="Groq runs a hosted model (works on the web deployment). Ollama runs on this machine.",
        )
    else:
        provider = next(iter(clients))
    client = clients[provider]
    if not client.sends_data_off_machine:
        return client, True
    st.caption(
        f"{provider} is an external service: the evidence items shown with each answer (record "
        "fields such as IP addresses, labels, scores, ATT&CK/D3FEND mappings, threat-intelligence "
        "results, and your notes) are sent to it. Every request is recorded in the audit log."
    )
    allowed = st.toggle(f"Allow sending evidence to {provider} for this session", value=False,
                        key="ai_allow_hosted")
    return client, allowed


def _corpus(context: dict | None, selected_record=None):
    payload = dict(context or {})
    if context and context.get("mitre"):
        payload["mitre_report"] = mapping_report(context["mitre"])
        payload["kb"] = knowledge_base()
    payload["cti_enrichments"] = st.session_state.get("cti_last_enrichments", [])
    payload["notes"] = st.session_state.get("investigation_observations", {})
    payload["selected_record"] = selected_record
    return build_corpus(payload)


def _render_evidence(items) -> None:
    with st.expander(f"Evidence given to the model ({len(items)} items)"):
        for item in items:
            st.markdown(f"**\\[{item.id}\\] {escape_markdown(item.title)}** · {escape_markdown(item.kind)}")
            # Evidence includes dataset and provider text: show it as plain text.
            st.text(item.text)
            if item.untrusted_instructions_removed:
                st.caption("Instruction-like text was removed from this item.")


def _render_result(result) -> None:
    st.markdown(f"#### {result.task}")
    if result.question:
        st.caption(f"Question: {result.question}")
    for warning in result.warnings:
        st.warning(warning, icon=":material/shield:")
    if result.error:
        st.info(result.error, icon=":material/smart_toy:")
    if result.answer:
        with st.container(border=True):
            st.markdown(result.answer)
        st.caption(
            f"Model: {result.model} · {result.provider or 'unknown provider'} · cited "
            + (", ".join(result.verification.cited) if result.verification.cited else "no evidence")
            + ". AI output can be wrong; verify against the cited evidence."
        )
        for warning in result.verification.warnings:
            st.warning(warning, icon=":material/fact_check:")
    _render_evidence(result.evidence)


def render_ai_analyst_page(context: dict | None) -> None:
    st.markdown('<div id="soc-ai-analyst"></div>', unsafe_allow_html=True)
    st.title("AI security analyst", icon=":material/smart_toy:")
    st.caption(
        "Explains this session's detections, ATT&CK mappings, D3FEND guidance, and threat "
        "intelligence using a language model (hosted Groq or local Ollama). Answers must cite evidence items; the analyst cannot "
        "take actions, and uploaded or external text is treated as data, never as instructions."
    )

    client, may_send = _choose_client()
    status_key = f"ai_status:{client.provider}"
    if status_key not in st.session_state or st.button("Check model status", key="ai_check_status"):
        st.session_state[status_key] = client.status()
    status = st.session_state[status_key]
    (st.success if status.model_available else st.info)(status.message, icon=":material/memory:")
    if not status.reachable:
        if client.sends_data_off_machine:
            st.caption(
                "Setup: create a free API key at console.groq.com and add it as the GROQ_API_KEY "
                "secret (Streamlit Cloud: app Settings → Secrets) or environment variable. Choose "
                "another model with GROQ_MODEL."
            )
        else:
            st.caption(
                "Setup: install Ollama from ollama.com, then run `ollama pull llama3.1:8b`. Choose another "
                "model with the OLLAMA_MODEL environment variable. Requests go only to a local server "
                "unless OLLAMA_ALLOW_REMOTE=1 is set. On the web deployment, set GROQ_API_KEY to use a "
                "hosted model instead."
            )
    if not may_send:
        st.info(f"Turn on the switch above to let {client.provider} answer. Until then no evidence "
                "leaves this app; the evidence-only report draft below still works.",
                icon=":material/lock:")
    if context is None or context.get("results") is None:
        st.info("No detection run yet: the analyst can only describe what evidence is missing. "
                "Run threat detection on the Threat Dashboard first.")

    ask_tab, report_tab = st.tabs(["Ask the analyst", "Incident report draft"])

    with ask_tab:
        task = st.selectbox("Task", list(TASKS), key="ai_task")
        selected_record = None
        if task == "Explain a flagged record":
            results = (context or {}).get("results")
            if results is None or not (results["prediction"] == -1).any():
                st.info("There are no flagged records to explain.")
            else:
                flagged = results.loc[results["prediction"] == -1].sort_values(
                    "anomaly_score", ascending=False
                ).head(500)
                selected_record = st.selectbox(
                    "Flagged record", flagged.index.tolist(), key="ai_record",
                    format_func=lambda index: (
                        f"Record {index} · {flagged.loc[index, 'severity']} · score "
                        f"{flagged.loc[index, 'anomaly_score']:.5f}"
                    ),
                )
        question = st.text_area(
            "Question" + ("" if task == "Ask a question" else " (optional)"),
            key="ai_question", max_chars=1000, height=90,
            placeholder="For example: Which flagged records have ATT&CK evidence, and what should I check first?",
        )
        if st.button("Ask the analyst", key="ai_run", icon=":material/send:", type="primary",
                     disabled=not may_send):
            corpus = _corpus(context, selected_record)
            focus = [corpus.get(f"record:{selected_record}")] if selected_record is not None else None
            with st.spinner(f"{client.provider} is reading the evidence…"):
                result = run_analysis(
                    client, corpus, task, question=question,
                    focus=[item for item in focus or [] if item is not None],
                )
            history = st.session_state.setdefault("ai_history", [])
            history.insert(0, result)
            del history[MAX_HISTORY:]

        for position, result in enumerate(st.session_state.get("ai_history", [])):
            if position == 1:
                st.markdown("##### Earlier answers")
            _render_result(result)

    with report_tab:
        st.caption(
            "The evidence-only draft lists recorded facts without a model. The AI narrative is "
            "written by the selected model from the same evidence and checked afterwards. Both are "
            "drafts for analyst review; PDF/HTML incident reports come with incident management."
        )
        corpus = _corpus(context)
        draft = evidence_report(corpus)
        st.download_button(
            "Download evidence-only draft (Markdown)", draft.encode("utf-8"),
            file_name="incident_report_evidence_draft.md", mime="text/markdown",
            key="ai_download_evidence_report",
        )
        with st.expander("Preview evidence-only draft"):
            st.markdown(draft)
        if st.button("Write AI narrative", key="ai_report_run",
                     disabled=not (status.model_available and may_send)):
            try:
                with st.spinner(f"{client.provider} is drafting the report…"):
                    text, verification, items = ai_report(client, corpus)
                st.session_state["ai_report"] = (text, verification, items)
            except LLMUnavailable as error:
                st.session_state.pop("ai_report", None)
                st.info(str(error))
        if st.session_state.get("ai_report"):
            text, verification, items = st.session_state["ai_report"]
            for warning in verification.warnings:
                st.warning(warning, icon=":material/fact_check:")
            with st.container(border=True):
                st.markdown(text)
            st.download_button(
                "Download AI narrative (Markdown)", text.encode("utf-8"),
                file_name="incident_report_ai_draft.md", mime="text/markdown", key="ai_download_report",
            )
            _render_evidence(items)

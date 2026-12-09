# AI Agent Removal Report

Date: 2026-12-09 · Checkpoint before removal: tag `pre-refactor-checkpoint` (commit `9831284`) · Removal commit: `2ee78a4`

## Scope

The only AI-agent feature in the platform was the **AI Security Analyst** page. It answered questions about a detection run with a language model: Groq (hosted) or Ollama (local), with TF-IDF retrieval, prompts, answer verification and an AI report draft. The owner confirmed permanent removal on 2026-12-09.

## Dependency audit

| Item | Used by | Decision |
|---|---|---|
| `dashboard/views/ai_analyst.py` | AI page only | Removed |
| `src/genai/llm_client.py` (Groq/Ollama clients) | AI page only | Removed |
| `src/genai/rag_engine.py`, `threat_analyzer.py`, `report_generator.py` | AI page only | Removed |
| `src/genai/safety.py` → `sanitize_untrusted` | **Incidents** (`evidence_collector.py`, `incident_manager.py`) | Kept: moved to `src/safe_output.py` |
| `src/genai/safety.py` → `verify_answer` | AI page only | Removed |
| `analyst_context()` in `dashboard/app.py` | AI page, **Incident Management**, **Security Overview** | Kept: renamed to `detection_run_context()` |
| Session keys `ai_history`, `ai_report`, `ai_status*`, `ai_*` widgets | AI page only | Removed from state reset |
| Nav entry "AI Security Analyst", Overview shortcut | UI | Removed; the shortcut now opens Incident Management |
| `tests/test_genai.py`, `tests/test_genai_hosted.py` | AI tests | Removed; the shared `detection_context` fixture was moved to `tests/fixtures.py`, and the sanitiser test to `tests/test_text_sanitizer.py` |
| README sections (AI analyst, Groq secrets, hosted limits) | Docs | Removed |
| Env vars `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL`, `OLLAMA_*` | AI clients only | No longer read anywhere |
| Python dependencies | `requests` (threat intelligence), `scikit-learn` (ML) | None removed: both are still needed by retained features |
| Database tables | None were AI-specific | Nothing to remove |
| Background tasks / API endpoints | None existed for the AI feature | Nothing to remove |

**Not changed on purpose:** `results/audit/audit_log.jsonl` keeps its three historical `genai.query` entries, because audit history must not be rewritten. The MITRE ATT&CK/D3FEND data files mention LLM *attack techniques*; that is threat content, not the feature.

## Files

- **Removed (9 files, 1,404 lines):** `dashboard/views/ai_analyst.py`, `src/genai/{__init__,llm_client,rag_engine,report_generator,safety,threat_analyzer}.py`, `tests/test_genai.py`, `tests/test_genai_hosted.py`
- **Modified:** `dashboard/app.py`, `dashboard/views/security_overview.py`, `src/safe_output.py`, `src/incident/evidence_collector.py`, `src/incident/incident_manager.py`, `tests/test_incidents.py`, `tests/test_stabilization_regressions.py`, `tests/test_dashboard_upgrade.py`, `README.md`
- **Added:** `tests/fixtures.py`, `tests/test_text_sanitizer.py`

## Verification

- `RemovedFeatureTests.test_no_ai_agent_remains`: `src.genai` cannot be imported, the page file is gone, and the dashboard, views, README and requirements contain no "AI Security Analyst", "Ollama", "Groq" or `src.genai`.
- A project-wide search (excluding `.venv`, `node_modules`, datasets and the historical reports) finds no references.
- Incidents still sanitise untrusted text (`tests/test_text_sanitizer.py`, `tests/test_incidents.py`).
- Full suite: 123 tests OK (see REGRESSION_TEST_REPORT.md).

## Follow-up for the owner

- The Groq API key shared in the conversation is no longer used. **Delete it at console.groq.com/keys**, and remove `GROQ_API_KEY` from Streamlit Cloud Secrets if you added it.
- Local runs now need nothing besides the Python environment.

## Remaining limitations

None known for the removal itself.

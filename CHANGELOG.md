# Changelog

## 2026-12-09 · UI/UX redesign (enterprise SOC design system)

### Added
- Design system: `dashboard/design_system.css` (tokens, nav, cards, tabs, alerts, badges, 120–220 ms interaction motion, reduced-motion support), `dashboard/chart_theme.py` (one Plotly template for every chart, scroll-zoom off), `dashboard/ui.py` (brand, top bar, page header, section, severity badge, chart helper).
- Bundled fonts in `dashboard/static/fonts/` with their SIL OFL licences, served through `[[theme.fontFaces]]`.
- Threat Hunting results: severity donut, protocol distribution (needs a validated protocol column), suspicious communication paths (source → destination Sankey; needs both validated IP columns), highest-risk detections table.
- Test helpers `open_hunt_tab` / `visit_hunt_tabs` in `tests/fixtures.py`.

### Changed
- Sidebar: brand, a navigation list with labels Overview, Threat Hunting, Investigations, Incidents, Threat Intelligence, MITRE ATT&CK, MITRE D3FEND, Detection Models, Reports. Internal page values are unchanged.
- Hero banner replaced by a top bar: breadcrumb, dataset status, model status.
- Threat Hunting results: a six-metric KPI row, then Overview / Events / Network / Model / Data & export tabs that render only when open.
- Alert filters show only for fields the dataset has; "Show acknowledged" moved next to them.
- The CSV uploader keeps the loaded file on every page (main drop zone on Threat Hunting, compact control in the sidebar elsewhere).
- Every page uses the shared page header; section icons removed.
- Severity palette per the brief: Critical #FF405B, High #FF9F43, Medium #FACC15, Low #22D3A6 (was blue), Informational #60A5FA. Applied to charts, badges and the React control room, which was also flattened (10 px radius, no glows) and rebuilt.
- Attack-type chart coloured by category (benign labels neutral) instead of Critical red.

### Removed
- `dashboard/soc_theme.css`, the sidebar section links (replaced by tabs), the "Compact sidebar" toggle.

## 2026-12-09 · Refactor: AI agent removed, CSV-aware dashboard, performance

### Removed
- AI Security Analyst page and `src/genai` (Groq/Ollama clients, retrieval, prompts, AI report draft) with their tests and docs. The untrusted-text sanitiser used by incidents moved to `src/safe_output.py`. See AI_AGENT_REMOVAL_REPORT.md.
- Pre-upload placeholder dashboard (empty metrics, empty world map, stub sections) and the empty "Anomaly Score Distribution" column.
- Eight continuous CSS animations and four of five backdrop blurs.

### Added
- `src/dataset_profile.py` and `config/column_aliases.json`: value-validated capability profile per upload, a capability panel, and a detection gate for files without usable features.
- `tests/test_dataset_profile.py` (21 tests: 12 CSV scenarios, dynamic rendering, dataset switching, AI agent absent, no terminal UI), `tests/fixtures.py`, `tests/test_text_sanitizer.py`.

### Changed
- Map, timeline, source-IP and country charts, attack distribution, ATT&CK inputs, alert cards and sidebar links use only validated columns, and render only when supported.
- Timestamp parsing: one inferred format with a per-value fallback (identical results, about 27x faster on 100k rows), and parsed once per upload.
- Label-derived alert fields are computed once per distinct value; the component bundle hash is cached.
- User-facing errors no longer show raw exception text; `showErrorDetails = "none"`, `toolbarMode = "viewer"`.
- The React event board is titled "Threat operations board".
- New upload clears dataset-specific widget state (filters, scatter axes, per-record notes, extracted IOCs).

### Fixed
- Text in a coordinate column crashed the range check (found by the new tests).

## 2026-12-09 · Web AI analyst

### Added
- `src/genai/llm_client.py`: `GroqClient` (hosted, OpenAI-compatible; `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL`) and `available_clients()`. Both clients expose `provider` and `sends_data_off_machine`.
- AI Security Analyst page: provider choice (Groq or Ollama). For Groq, a per-session **Allow sending evidence** switch; the ask and report buttons stay disabled until it is on.
- `tests/test_genai_hosted.py`: 7 tests (request format, error messages, key never leaked, HTTPS only, consent gate, audit provider).

### Changed
- AI audit entries (`genai.query`, new `genai.report`) record the provider. Answers show which provider wrote them.
- `.streamlit/config.toml` no longer pins server settings, so it is safe on Streamlit Community Cloud. Localhost binding and the 500 MB upload limit moved to the per-user `~/.streamlit/config.toml`.
- README: Streamlit Cloud deployment, Groq setup, hosted limits.

## 2026-12-09 · Stabilization

Baseline checkpoint: `65dbb5d`. No feature removed, no model file changed, no dataset modified. Details: `BUG_FIX_REPORT.md`, `SECURITY_AUDIT.md`, `REMOVED_FEATURES.md`.

### Added
- `src/safe_output.py`: `escape_markdown()` for showing untrusted values in Streamlit Markdown; `csv_export_bytes()` / `neutralize_formula()` for formula-safe CSV exports.
- `src/evaluator.py`: `MIN_HELDOUT_RECORDS_PER_CLASS = 5` and `heldout_size_problem()`, used by both held-out evaluations.
- `dashboard/app.py`: `render_heldout_sample_note()`, which shows the test-set class counts and a caution at ≥ 99.5% accuracy. Adds the `ai_threat_hunting.dashboard` logger.
- `tests/test_stabilization_regressions.py`: 12 regression tests (held-out guard, Markdown escaping, CSV formulas, dashboard behaviour, incident ID allocation).
- `research/__init__.py`, plus the reports `PROJECT_AUDIT.md`, `BUG_FIX_REPORT.md`, `REMOVED_FEATURES.md`, `TEST_REPORT.md`, `SECURITY_AUDIT.md`, `FINAL_STATUS.md`, and this file.

### Changed
- `dashboard/app.py`:
  - escapes dataset values in the investigation record, alert cards, and ATT&CK evidence
  - all four CSV downloads are formula-safe
  - 8 exception handlers log tracebacks
  - upload hashing no longer copies the file
  - alert summary grammar fixed
- `dashboard/views/ai_analyst.py`, `incident_management.py`, `threat_intelligence.py`: escape untrusted titles, action text, and indicator values. `reports.py`: formula-safe incident register.
- `src/incident/incident_manager.py`: new incidents get their ID inside the insert. A plain `INSERT` with retry replaces the count-then-`INSERT OR REPLACE` sequence, which could overwrite another session's incident. The "created" audit entry is written after the insert, so it carries the final ID.
- `.streamlit/config.toml`: `server.address = "localhost"` (was all interfaces); `maxUploadSize` 1024 → 500.
- `src/data_loader.py`, `src/threat_intelligence/ioc_matcher.py`: exception chaining (`raise … from`).
- `tests/test_evaluator.py`, `tests/test_unsw_evaluator.py`: wrapped in `main()` with a `__main__` guard (command line unchanged).
- `research/create_ids2018_sample.py`: refuses to overwrite an existing sample without `--force`.
- `README.md`, `dataset/README.md`:
  - runtime limits and security defaults
  - single `unittest discover` test command
  - `research/` folder
  - `python -m research.create_ids2018_sample`

### Moved
- 30 research scripts: `tests/` → `research/` (with `git mv`).

### Removed
- Dead code only: an unused `numpy` import (`src/mitre/attack_mapper.py`), an unused variable (`src/soc_visualizations.py`), an unused exception binding (`src/threat_intelligence/base.py`), and 6 unused imports in test and research files.

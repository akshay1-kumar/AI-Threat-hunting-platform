# Changelog

## 2026-12-10 · Visual effects layer (v3.1)

### Added
- `dashboard/effects/`: one centralised effects layer. `design_system.css` keeps layout; this layer adds light and motion.
  - `ambient.js` is a single canvas particle engine mounted once per page as a Streamlit Components v2 module.
    - **Particles:** three depth layers (dim far dust, drifting cyan and blue particles, rare large glows), with violet as an occasional accent. Particles fade in and out and drift on gently curved paths, with faint links between nearby mid-layer particles.
    - **Performance:** glow is drawn from pre-rendered sprites; device pixel ratio is capped at 1.5; resize handling is debounced.
    - **Lifecycle:** one global engine whatever the number of reruns, so there is never a duplicate canvas or loop. The loop stops while the tab is hidden. Under reduced motion it draws one static frame.
    - **Placement:** fewer particles and no links on phones. The canvas sits behind the app at z-index −1 and never takes pointer events.
  - `effects.css`:
    - motion tokens (hover 150 ms, buttons 180 ms, navigation 220 ms, modal 220 ms, charts 600 ms, ambient 26 s)
    - four glow levels in cyan, plus blue, violet, critical and high glows, and particle tokens read by the engine
    - an ambient background of drifting light spots and a faint edge-faded grid
    - resting glow on panels, metric bands and alert lists
    - hover lift and glow on interactive cards
    - a one-time light sweep on the focused alert
    - primary buttons with a cyan-to-blue gradient, a hover sheen and a pressed state
    - a glowing navigation indicator that grows in, glowing tab highlights and focused inputs
    - status dots that glow; the critical dot pulses three times only
    - section-header accents and empty-state constellations
    - **Alerts:** a fade, rise and scale entrance, and a one-time red or amber border flash for Critical and High alerts. The dialog frame carries the alert's severity light. Notification items arrive in a short stagger.
    - **Charts:** traces reveal left to right, bars grow, lines glow softly, pie slices and heatmaps fade in, and bars and slices light on hover.
    - **Network graph:** nodes glow blue. Paths with flagged flows show their source-to-destination direction for six cycles.
    - **Loading:** Streamlit's real spinner, progress bar (gradient with shimmer), skeleton and running status are restyled. No progress values are invented.
- Selected-host halo in the network graph, drawn from the actual selection. The default host is now chosen before drawing, and a click redraws once so the halo follows it.
- Chart theme: cyan-edged tooltips, cyan spike lines and dimmed unselected points.
- React event board aligned to the same glow levels and primary gradient. `dist/` was rebuilt.
- Tests:
  - `tests/test_effects.py`: tokens exist and durations stay in range; no keyframe animates a layout property; only ambient and loading animations loop; the canvas never takes pointer events; there are no `<` characters in either stylesheet.
  - `tests/test_ambient_fx.mjs`: particle budget, depth layers, violet share, drift speed, edge wrapping, fade range, and the no-window guard.

## 2026-12-10 · Design system v3 ("Command Center")

### Added
- One shared alert system, `dashboard/alerts.py`, used by every alert surface:
  - `alert_modal`: one width, 640 px, or the viewport minus 32 px on mobile; it scrolls internally
  - `alert_header_html`: icon, kicker, title and right-aligned badge
  - `metadata_grid_html`: an equal-cell 2-column grid that collapses to one column under 640 px; missing values show as "Not provided"
  - `alert_footer`: right-aligned buttons of equal height that fill the width on mobile
  - `severity_badge`
  - `notification_item_html` / `notification_list_html`

  It is used by the priority pop-up, the Security Events queue rows and inspector, the Overview findings and recent investigations, and the incident header. Long titles, IPv6 addresses and hashes wrap inside their cell, and no grid or flex child can widen its box.
- Routes for **Security Events**, **Network Analysis** and **Anomaly Detection**. These are the former Threat Hunting result tabs, now their own sidebar entries, so there are 12 routes in Monitor / Hunt / Respond / Intelligence / Analyse groups. Before detection runs, each one shows an empty state with a link to Threat Hunting.
- Threat Hunting keeps the upload, the run configuration, the results summary, shortcuts to the result routes and the Overview / Data & export tabs.
- Top bar: an **Alerts** segment with the number of Critical and High alerts not yet acknowledged in this session.
- Overview: an anomaly-score distribution (normal vs suspicious), the ingestion status, and shortcuts to the result routes.
- `tests/test_alerts.py`: alert markup (equal-cell rows, missing values, escaping, tones) and stylesheet contract (wrapping, the one-column collapse, dialog width and scroll, and no markup in CSS comments, because `st.html` parses it and drops the rest of the stylesheet).

### Changed
- Palette: canvas #070B13 / #0C1422; surfaces #111B2A / #132136 / #18283C; borders #20334B / #263B54; accents cyan #00D9FF, blue #397BFF, violet #9B6DFF. Severity colours: Critical #FF405B, High #FF9F43, Medium #FACC15, Low #22D3A6. There is no glow. Corners are 6 px.
- Type: headings in Space Grotesk, UI in Inter, technical values in JetBrains Mono.
- Metric values scale with the viewport. On phones, metric bands show two per row.

### Removed
- The React event board's own priority alert overlay, with its state and CSS. It duplicated the Streamlit pop-up; the event board's Investigate button still opens the investigation.
- `finding_rows_html`, `.ath-badge`, `.ath-row`, `.ath-list`, `.soc-alert-*` and the IBM Plex Sans font files.

## 2026-12-09 · Design overhaul v2 ("Graphite" analyst workstation)

### Added
- Threat Hunting · Events: a three-pane triage workspace with a filter rail, an alert queue and an inspector. The inspector shows the focused alert's model evidence (score, rank in file, reference percentile and signal strength) and its record fields. It also lists related events found by exact match on the file's fields (same source, destination or pair), with the other flagged records from the same source. Keyboard: J and K move through the queue, I opens the focused alert, and Ctrl+Enter starts detection.
- Threat Hunting · Network: an interactive host communication graph, built only when the file has both IP columns. The layout is a deterministic force-directed layout in numpy, with no new dependency. Node size shows flow count and colour shows flagged flows. Clicking a node, or choosing one from the list, opens a host inspector with flows sent and received and a connections table.
- Threat Hunting · Model: a normal-versus-suspicious score histogram with the alert cutoff marked, and run facts. Also a feature-deviation chart (standardised mean shift of flagged records from the reference, labelled descriptive rather than model attribution), a signal-strength chart, and a held-out confusion matrix when a labelled evaluation exists.
- Overview: an asymmetric layout with:
  - a headline statement and a ticker band
  - a suspicious-activity trend, detection confidence and ATT&CK technique evidence
  - critical findings, severity composition, dataset health and model state
  - recent investigations taken from the incident store
- Investigations: a case-file layout, with evidence and guidance on the left and the record's identity fields and all fields on the right.
- IBM Plex Sans (SIL OFL) for headings, bundled in `dashboard/static/fonts/`.

### Changed
- New visual system (`dashboard/design_system.css`, `.streamlit/config.toml`, `dashboard/chart_theme.py`):
  - graphite surfaces ruled by hairlines, square 2–4 px geometry
  - metric rows rendered as one ruled ticker band instead of separate cards
  - charts on the canvas rather than in cards
  - mono capitals for panel labels, tabs and technical metadata
  - an indexed, grouped sidebar (Monitor / Detect / Respond / Intelligence / Analyse)
  - a command-strip top bar
- Palette: cyan #22D3EE, cobalt #4C6FD6, violet #8B7CF6. Severity colours: Critical #EF4D5A, High #F08A3E, Medium #E8B33E, Low #3BB58A. These are used in Python, the CSS and the React event board, and the consistency test was updated to match.
- Threat Hunting set-up: the dataset profile, features and reference are on the left; a run-configuration pane holds the analysis mode, sample cap, model and the Start button.
- Severity donuts replaced by an exact stacked composition bar. The highest-risk table became a findings list, and the investigation queue table moved to Data & export.
- The React event board uses the new palette and square corners; `dist/` was rebuilt.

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

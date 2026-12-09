# UI Redesign Report: v2 "Graphite" analyst workstation

Date: 2026-12-09. This redesign was built inside Streamlit, as the user chose in the first redesign. The Python backend, models, CSV pipeline, tests and the Streamlit Cloud deployment are unchanged. It adds no new product features and no new dependencies, and it renders no invented data. The v1 report is in git history (commit 71e9451).

## Identity

The previous design was a generic dark dashboard: rounded cards, a KPI card row on every page, and donuts. v2 is a dense analyst workstation instead:

- **Surfaces:** graphite surfaces (#08090C canvas, #0E1014 panes) ruled by 1 px hairlines (#1C2027). Geometry is square (2–4 px), with no glow and no gradients.
- **Panes:** only workspaces get a surface: filter rails, queues, inspectors and run configuration. Charts sit directly on the canvas.
- **Metrics:** metric rows render as one ruled ticker band, with mono capital labels and Space Grotesk values, instead of separate cards.
- **Type:** headings in IBM Plex Sans; body in Inter; technical metadata (IPs, record ids, timestamps, run ids, scores, axis ticks, tabs, panel labels) in JetBrains Mono.
- **Colour carries meaning only:**
  - cyan #22D3EE for focus and selection
  - violet #8B7CF6 for model output (scores, signal strength, deviation)
  - cobalt #4C6FD6 for secondary analysis
  - severity: Critical #EF4D5A, High #F08A3E, Medium #E8B33E, Low #3BB58A, Normal #4A5160
- **Shell:**
  - The sidebar is an indexed list (01–09) grouped Monitor / Detect / Respond / Intelligence / Analyse.
  - The top bar is a command strip: route code, data, model and mode, all from session facts.
  - Page headers carry a mono route eyebrow.
- **Motion:** hover and focus 120 ms, content entry 180 ms, charts 240 ms. Nothing loops, and `prefers-reduced-motion` turns all of it off.

Files:
- `dashboard/design_system.css`
- `.streamlit/config.toml`
- `dashboard/chart_theme.py`: mono ticks, legends and tooltips
- `dashboard/ui.py`: `pane`, `pane_title`, `kv`, `severity_strip`, `finding_rows_html`, `situation`, `empty_state`, plus the shell helpers
- `dashboard/static/fonts/`: four OFL fonts with their licences

## Page compositions

| Route | Composition |
|---|---|
| Overview | Headline statement (flagged of total, critical count) and ticker band. A wide column holds the suspicious-activity trend (stacked area by severity), detection confidence and ATT&CK technique evidence, then recent investigations from the incident store. A narrow column holds critical findings (dense list), severity composition (exact stacked bar), dataset health and model state. Below: intelligence verdicts beside data coverage. |
| Threat Hunting · set-up | The dataset profile, capability panel, features and training reference are on the left. A run-configuration pane on the right holds analysis mode, sample cap, model, cutoff controls and Start (Ctrl+Enter). |
| Threat Hunting · results | Headline statement, ticker band and severity summary, then lazy tabs. |
| · Overview tab | Timeline and score distribution (cutoff marked), with severity composition, signal strength and highest-risk findings beside them. Attack types below. |
| · Events tab | Three panes. The filter rail shows only the filters the file supports. The alert queue (J / K, Inspect / Investigate / Acknowledge) sits in the middle. The inspector shows model evidence, record fields, related events by exact match, peer flagged records from the same source, and Open investigation (I). The React event board follows. |
| · Network tab | Host communication graph (needs both IP columns) with a host inspector. Then paths and protocols beside top sources and countries; map (needs coordinates); feature scatter. |
| · Model tab | Normal-versus-suspicious separation with the cutoff, beside run facts and signal strength. Feature deviation below. Evaluation metrics follow, with a confusion matrix when held-out results exist. |
| · Data & export tab | Flagged-records table with a severity filter, all results, export, data scope. |
| Investigations | Case file: case metrics, evidence chart and table, pattern checks, documentation and guidance on the left; the record pane (identity fields, all fields, open incident) on the right. |
| Incidents, Threat Intelligence, ATT&CK, D3FEND, Detection Models, Reports | Restyled by the new system: ruled sections, ticker bands, square panes, a tactic-column ATT&CK matrix with evidence cells. Their internal layouts are unchanged from v1. |

## Data rules kept

- **Host graph:** drawn only with validated source and destination IP columns. It shows up to 60 hosts, keeping the strongest suspicious paths first, and states how many hosts exist in total.
- **Feature deviation:** labelled as descriptive evidence (mean shift in reference standard deviations), not model attribution. Features with no spread in the reference are left out.
- **Cutoff line:** uses the stored detection threshold (autoencoder), or else the lowest flagged score, and says which one it is.
- **Confusion matrix:** shown only from a held-out labelled evaluation.
- **Related events:** exact matches on the file's own fields.

## Performance

- Lazy tabs are unchanged, so only the open tab is built.
- The graph layout (O(n²) over at most 60 nodes, 140 iterations) and the per-run edge list and feature deviation are memoised per detection run in session state, so they are not recomputed or re-hashed on each rerun.
- No speed benchmark was re-run for v2, so this report makes no speed claim.

## Verification

- ruff (F, E9): clean.
- Python tests: 123 run, OK. The only test change was the severity hex values in `ConsistencyTests`.
- JS tests: 6 pass. React `dist/` rebuilt.
- Browser QA (headless Chrome, 1440×900, 600-row labelled sample):
  - covered: empty state, upload, set-up panes, detection, priority alert, all five result tabs, all eight other pages
  - no page errors and no exceptions
  - fixed during QA: alert-row text overlap; graph components drifting apart (gravity term added); inline SVG brand mark stripped by `st.html` (now drawn in CSS)

## Known limits

- Streamlit cannot provide custom context menus or draggable split panes. Panes use fixed column ratios that stack on narrow screens.
- Keyboard shortcuts are Streamlit button shortcuts. Streamlit decides how they behave while focus is in a text input.
- The Investigations explanation still prints "deviation inf" for features whose reference IQR is zero, such as coordinate columns. This comes from backend explanation logic and is not changed here. The new evidence chart drops those infinite values.
- The other pages keep their v1 internal structure.

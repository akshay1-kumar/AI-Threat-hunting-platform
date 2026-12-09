# UI/UX Redesign Report

Date: 2026-12-09 · Approach chosen: redesign inside Streamlit (keep the Python backend, tests and Streamlit Cloud deployment; CSS-only motion).

## Design system

| Layer | File | Contents |
|---|---|---|
| Tokens and base theme | `.streamlit/config.toml` | Backgrounds #080B12 / #111827, borders #253247, accent #00D9FF, type sizes (28 / 19 px headings, 30 px metrics, 14 px body), chart colour order, font faces |
| Fonts | `dashboard/static/fonts/` | Inter (body), Space Grotesk (display), JetBrains Mono (technical); latin variable WOFF2, SIL OFL licences alongside |
| Components | `dashboard/design_system.css` | Sidebar nav, top bar, page header, metric cards, chart frames, tabs, alerts (quiet panel with severity edge), buttons, inputs, severity badges, ATT&CK matrix, alert pop-up |
| Charts | `dashboard/chart_theme.py` | One Plotly template (transparent background, Inter, #1A2536 grid, #111827 tooltip, brand colourway), set as default; rendered with `theme=None` so Streamlit does not override it |
| Python helpers | `dashboard/ui.py` | `render_brand`, `topbar_html`, `page_header`, `section`, `severity_badge`, `chart`, `chart_view` |

Severity: Critical #FF405B, High #FF9F43, Medium #FACC15, Low #22D3A6, Informational #60A5FA, Normal #475569. The same values are used in `src/soc_visualizations.py`, the CSS and the React control room; `ConsistencyTests` checks all three.

Motion: hover/focus transitions 140–200 ms, content entry 200 ms, charts 420 ms fade, priority pop-up 180 ms. No continuous animation. `prefers-reduced-motion` disables all of it.

## Structure

- **Sidebar:** brand, the nine real routes, and a data-scope note. On pages other than Threat Hunting it also holds the dataset uploader, which keeps the same file because it uses the same widget key.
- **Top bar:** breadcrumb (Workspace / group / page), the dataset pill (file name and rows), the model pill (model and flagged count), and an "Offline dataset analysis" pill. All values come from session state, so nothing is invented.
- **Threat Hunting:** upload, capability check, feature and reference set-up, detection, then:
  - KPI row: Events analysed, Suspicious, Critical, High, Prediction rate, Held-out accuracy ("Not run" or "Unavailable" until measured).
  - Severity summary.
  - Tabs, of which only the open one is built:
    - **Overview:** severity donut, anomaly score distribution, timeline (needs a timestamp column), attack types (needs a label column), highest-risk detections table.
    - **Events:** alert queue with dataset-aware filters, the React operations board, and the investigation queue.
    - **Network:** map (needs coordinates), source → destination paths (needs both IP columns), top sources, countries, protocol distribution (needs a protocol column), feature scatter.
    - **Model:** held-out accuracy, precision, recall and F1 (only when measured), fit details, PyTorch curves.
    - **Data & export:** results table, CSV export, data scope.
- **Other pages:** each uses the shared page header (eyebrow, title, one-line purpose); section icons were removed and their content is unchanged.

New charts follow the "no fake data" rule. Each appears only when the dataset profile has validated the columns behind it; otherwise it is omitted. The Network tab explains this when only the scatter is possible.

## Verification

- Python: 123 tests pass (`python -m unittest discover -s tests`). The JS control room tests pass (6/6).
- Tests changed on purpose:
  - Page options are now the new labels; internal values are unchanged.
  - Sidebar section-link checks became tab checks.
  - Content checks now open the tab that holds the content.
  - Absence checks (numeric-only CSV, no code blocks) now cover every tab.
  - The colour consistency test asserts the new palette in Python, the design-system CSS and the React CSS.
- Browser QA: headless Chrome via Playwright against `streamlit run`, using a 600-row sample.
  - Covered: empty state, upload, detection, the priority pop-up, all five tabs, and all eight other pages.
  - No page errors and no exception elements. Fonts are served at `/app/static/fonts/*` (HTTP 200).
- Problems found and fixed during QA:
  - The nav and tab CSS targeted the wrong DOM nodes.
  - The top-bar pills overlapped the app menu.
  - A KPI value was truncated.
  - Mouse-wheel scrolling zoomed the map; scroll-zoom is now off and the zoom buttons remain.
  - Attack-type bars were all Critical red, BENIGN included.

## Not done / known issues

- Performance of the tabbed layout was not re-benchmarked; no speed claim is made for it.
- Investigations "why flagged" text can report `deviation inf` for columns with zero spread in the benign reference (coordinates in the sample data). This is pre-existing backend behaviour and unchanged here.
- Streamlit cannot render a true collapsible icon rail; the sidebar uses Streamlit's own collapse control.

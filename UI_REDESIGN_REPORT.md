# UI Redesign Report: v3 "Command Center"

Date: 2026-12-10. This version is still built inside Streamlit. The Python backend, models, CSV pipeline and Streamlit Cloud deployment are unchanged. There are no new dependencies, and nothing on screen is invented: every number, alert and chart comes from the uploaded CSV and the detection run. Earlier reports are in git history (v1: 71e9451, v2: ee1f578).

## Identity

- **Palette:**
  - canvas #070B13 / #0C1422
  - surfaces #111B2A / #132136 / #18283C
  - borders #20334B / #263B54
  - cyan #00D9FF for interaction and focus
  - electric blue #397BFF for secondary analysis
  - violet #9B6DFF for model output (scores)
- **Severity:** Critical #FF405B, High #FF9F43, Medium #FACC15, Low #22D3A6. These colours are used only for classifications. There is no neon and no glow.
- **Type:** Space Grotesk for headings and metric values, Inter for UI text, and JetBrains Mono for IPs, hashes, record ids, timestamps, scores, labels and tabs.
- **Geometry and motion:**
  - 6 px corners and 1 px borders
  - hover 120 ms, content and dialog entry 200 ms; nothing loops
  - `prefers-reduced-motion` turns every animation and transition off
- **Tokens** live in one place for each technology: CSS custom properties at the top of `dashboard/design_system.css`, the theme in `.streamlit/config.toml`, and the Plotly template in `dashboard/chart_theme.py`.

## Shell

- **Sidebar:** collapsible with Streamlit's control. It holds 12 indexed routes in five groups:
  - Monitor: Overview
  - Hunt: Threat Hunting, Security Events, Network Analysis, Anomaly Detection
  - Respond: Investigations, Incidents
  - Intelligence: Threat Intelligence, MITRE ATT&CK, MITRE D3FEND
  - Analyse: Detection Models, Reports
- **Routes left out:** Settings and a user profile were left out because nothing backs them. The app has no accounts and no settings store.
- **Top bar:** breadcrumbs (route code, group, page), then the dataset (file, rows), the model (name, flagged count), **Alerts** (Critical and High alerts not yet acknowledged), and the mode ("offline snapshot").
- **Search** is the Security Events source-IP filter. There is no global search index, so no global search box is shown.

## Alert system (`dashboard/alerts.py`)

**Before v3,** every alert surface was built in its own way:
- The priority dialog used markdown labels with `st.text`. That text is preformatted and never wraps, so long IPv6 addresses and hashes widened the dialog.
- Queue rows used `st.columns` ratios that mixed element types and margins.
- The inspector and the incident header were ad hoc.
- The React event board drew a second, differently styled priority overlay.

These were structural problems, so v3 replaces them with one component set rather than CSS patches:

| Component | Role |
|---|---|
| `alert_modal` | `st.dialog` wrapper. One width: `min(640px, 100vw − 32px)`. Height is capped to the viewport, with internal scrolling. |
| `alert_header_html` | Grid `28px · minmax(0,1fr) · auto`: severity icon, kicker and title, right-aligned badge. On mobile the badge drops under the title. |
| `metadata_grid_html` | Grid `repeat(2, minmax(0,1fr))` with equal-height cells. An odd count gets an invisible filler cell, so every row has two equal cells. Under 640 px it becomes one column. Values wrap with `overflow-wrap: anywhere`. None, "", "nan" and NaN render as a muted "Not provided". |
| `alert_footer` | Separator, optional note, then right-aligned buttons of one height (34 px). On mobile they fill the width in the same order. |
| `severity_badge` | One badge style for every severity. |
| `notification_item_html` / `notification_list_html` | Icon, title (single line, ellipsis, full title in the tooltip), mono metadata line, then score, badge and status. On mobile the side block moves under the text. |

**Where it is used:**
- the priority pop-up
- Security Events queue rows and inspector
- Overview critical findings and recent investigations
- the incident detail header

The React priority overlay was removed, so the Streamlit pop-up is the only one.

**Tested** with a QA page of variants:
- short and long titles and descriptions
- missing fields
- IPv6 addresses and a 96-character hash
- 1, 2 and 3 actions

At 1440, 1280, 1024, 768 and 390 px:
- no box is wider than its container
- every button in a footer has the same height
- metadata cells are equal width
- badges stay inside the header
- the dialog stays inside the viewport and scrolls internally at 390 px

`tests/test_alerts.py` covers the markup and the stylesheet contract.

## Page compositions

| Route | Composition |
|---|---|
| Overview | Headline (flagged of total, critical count) and ticker band. Suspicious-activity trend, anomaly-score distribution, detection confidence and ATT&CK evidence, then recent investigations. Beside them: critical findings (notification list), severity composition, ingestion status and model state. Then investigation shortcuts. |
| Threat Hunting | Before detection: dataset profile and features on the left, run configuration on the right (mode, sample cap, model, Start with Ctrl+Enter). After detection: results summary, shortcuts to the result routes, then lazy tabs Overview and Data & export. |
| Security Events | Results ticker band. Then three panes: filter rail, alert queue (J / K, Inspect / Acknowledge / Investigate) and inspector (evidence grid, related events, peers, Open investigation with I). Then the React event board. |
| Network Analysis | Host communication graph with host inspector (needs both IP columns), paths, protocols, sources, map (needs coordinates). |
| Anomaly Detection | Score separation with the cutoff, run facts, signal strength, feature deviation, evaluation and a held-out confusion matrix when one exists. |
| Investigations · Incidents · Intelligence · ATT&CK · D3FEND · Detection Models · Reports | Restyled by the system; the incident header uses the alert card. |

Before detection, each result route shows an empty state that links to Threat Hunting.

## Verification

- ruff (F, E9): clean. Python tests: 131 run, OK; this includes the 8 new tests in `tests/test_alerts.py`. JS tests: 6 pass. React `dist/` was rebuilt.
- **Browser QA:** headless Chrome on a 600-row labelled sample. After upload and detection, every route was measured at 1440, 1280, 1024, 768 and 390 px.
  - **Result:** no horizontal scroll, no element past the viewport, no exceptions, no page or console errors.
- **Found and fixed during QA:**
  - The dialog width rule targeted `div[role=dialog]`, but Streamlit renders a `section` inside a sized wrapper.
  - A CSS comment containing `<section>` made `st.html` truncate the stylesheet. A test now guards against this.
  - Metric values such as "Not measured" were clipped in 5-column bands at 1024 px.
  - On phones, metric bands stacked six rows tall, and the sidebar toggle overlapped the top bar.

## Known limits

- Streamlit sets the sidebar collapse behaviour and the dialog's close button. Pane ratios are fixed and stack on narrow screens.
- Range sliders contain a zero-opacity native input that Streamlit positions at the thumb. It can extend a few pixels past the slider but causes no scroll.
- During a rerun, Streamlit briefly keeps the previous run's elements as hidden zero-height duplicates. They are not visible.
- Investigations still prints "deviation inf" for features whose reference IQR is zero. This comes from backend logic and is unchanged here.

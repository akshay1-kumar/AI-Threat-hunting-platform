# UI Redesign Report: v3 "Command Center" with the v3.1 effects layer

Date: 2026-12-10. This version is still built inside Streamlit. The Python backend, models, CSV pipeline and Streamlit Cloud deployment are unchanged. There are no new dependencies, and nothing on screen is invented: every number, alert and chart comes from the uploaded CSV and the detection run. Earlier reports are in git history (v1: 71e9451, v2: ee1f578).

## Identity

- **Palette:**
  - canvas #070B13 / #0C1422
  - surfaces #111B2A / #132136 / #18283C
  - borders #20334B / #263B54
  - cyan #00D9FF for interaction and focus
  - electric blue #397BFF for secondary analysis
  - violet #9B6DFF for model output (scores)
- **Severity:** Critical #FF405B, High #FF9F43, Medium #FACC15, Low #22D3A6. These colours are used only for classifications.
- **Type:** Space Grotesk for headings and metric values, Inter for UI text, and JetBrains Mono for IPs, hashes, record ids, timestamps, scores, labels and tabs.
- **Geometry:** 6 px corners and 1 px borders. Light and motion come from the effects layer described below.
- **Tokens** live in one place for each technology:
  - colours and geometry: CSS custom properties at the top of `dashboard/design_system.css`
  - motion, glow and particles: the top of `dashboard/effects/effects.css`
  - the Streamlit theme: `.streamlit/config.toml`
  - the Plotly template: `dashboard/chart_theme.py`

## Effects layer (v3.1, `dashboard/effects/`)

The effects are kept apart from layout. `design_system.css` decides where things are and how big they are. `effects.css` and `ambient.js` only add light and motion. Every effect uses transform, opacity, box-shadow, background layers or a filter on small SVG paths. No effect changes an element's box, and a test fails if any keyframe animates a layout property.

| System | Implementation |
|---|---|
| GlobalParticleBackground | `ambient.js`: one fixed canvas at z-index −1 with pointer-events off, mounted by a 0 px Components v2 module. It has three depth layers: about 46 far, 22 mid and 4 near particles at 1440×900, scaled by area, cut to about 0.7× on phones, and switched off by `--fx-particle-density: 0`. Glow comes from pre-rendered radial sprites, never `shadowBlur`. The DPR is capped at 1.5 and resize is debounced. Faint links join nearby mid-layer particles on desktop. A page-level singleton means reruns refresh the engine rather than create one. The loop stops on hidden tabs, and reduced motion gives one static frame. |
| AmbientGlowLayer | Two fixed layers behind the canvas: cyan, blue and violet light spots drifting over 26 s, and a 56 px grid faded at the edges. Sidebar and top bar are slightly translucent; data surfaces stay opaque for readability. |
| MotionTokens / glow tokens | Hover 150 ms, button 180 ms, navigation 220 ms, modal 220 ms, chart 600 ms, ambient 26 s. Glow comes in four levels: 1 ambient, 2 hover, 3 focus, 4 active. Cyan is used for interaction, blue for analytical panes, violet for model values, and red and amber for alerts. |
| GlowCard | Panels, metric bands and alert lists carry the level 1 glow and a top-edge highlight. Only interactive cards (alert rows, expanders) light up and lift by 1 px on hover. The focused alert has level 3 and a light sweep that runs once. |
| GlowButton | Primary buttons have a cyan-to-blue gradient, a resting glow, a level 4 hover with a single sheen, and a pressed sink. Secondary buttons are dark with a cyan hover glow. A `danger` key style exists for critical actions; the app has no destructive buttons today. |
| AnimatedNavigationIndicator | The selected item has a cyan wash, the indicator grows in and glows, and the index number glows. Streamlit's sliding tab highlight is lit, the brand mark glows, and the collapse control lights on hover. |
| GlowingStatusIndicator | Top-bar dots glow in their state colour. The critical dot pulses three times and stops. Severity legend dots and metric values carry a faint glow. |
| AnimatedAlert | Entrance is a fade, a 6 px rise and a scale from 0.992. Critical and High alerts flash their border light once. The dialog frame takes the alert's severity glow. Notification items stagger in, 30 ms apart. Dimensions and grids are untouched: the measured modal geometry is identical to v3 at all five widths. |
| ChartGlowTheme | Python side: cyan tooltip border and spikes, and dimmed unselected points. CSS side: traces reveal left to right, bars grow, lines glow softly, pies and heatmaps fade in, and bars and slices light on hover. The network graph's nodes glow blue, and the selected host has a halo trace. Flagged paths run their source-to-destination dash for six cycles. Entrances only run when Plotly draws new traces, and no rerun is added for effects. |
| CyberLoadingIndicator | Restyles Streamlit's own spinner, progress bar (gradient with shimmer on the filled part only), skeleton, running status and `st.status` box. Progress values always come from the app. |
| Floating elements | Section headers have a glowing accent line, and empty states show a small floating constellation. Tables and text-heavy areas get none. |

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

### Effects verification

- **Engine (headless Chrome, 1440×900):**
  - one canvas and one engine after upload, detection and five route changes
  - the mounting component takes 0 px
  - the element hit at the centre of the Start button is still the button
  - the loop stops on a hidden tab and restarts when the tab is visible
  - with reduced motion emulated: 36 particles and a static frame, with the ambient drift turned off
  - the page renders at 144 fps with the layer running
- **Layout:** all 12 routes at 1440, 1280, 1024, 768 and 390 px show no horizontal scroll, no element past the viewport, equal button heights and no exceptions. The console is clean.
- **Tests:** ruff clean. 139 Python tests OK, including `tests/test_effects.py`. 11 JS tests pass, including `tests/test_ambient_fx.mjs`.

## Known limits

- Streamlit removes a dialog from the page the moment it closes, so alerts have an entrance animation but no exit animation. Adding one would need a delayed close and an extra rerun.
- A Plotly chart replays its entrance when Plotly redraws it, for example after a zoom.
- Streamlit sets the sidebar collapse behaviour and the dialog's close button. Pane ratios are fixed and stack on narrow screens.
- Range sliders contain a zero-opacity native input that Streamlit positions at the thumb. It can extend a few pixels past the slider but causes no scroll.
- During a rerun, Streamlit briefly keeps the previous run's elements as hidden zero-height duplicates. They are not visible.
- Investigations still prints "deviation inf" for features whose reference IQR is zero. This comes from backend logic and is unchanged here.

# UI Cleanup Report

Date: 2026-12-09

## Command-line / terminal-style interface audit

I searched `dashboard/app.py`, `dashboard/views/*.py`, `dashboard/soc_theme.css` and the React component source for `st.code`, `st.exception`, `st.echo`, shell/command inputs, terminal panels, tracebacks and monospace "console" output.

| Finding | Action |
|---|---|
| No embedded terminal, shell input, command widget or `st.code`/`st.exception` output exists | Nothing to remove; a regression test now asserts that no code or exception elements appear (`RemovedFeatureTests.test_no_terminal_style_interface`) |
| Uncaught errors showed full Python tracebacks to users (Streamlit default `client.showErrorDetails = "full"`) | `.streamlit/config.toml`: `showErrorDetails = "none"`; tracebacks go to the server log only |
| Developer menu (rerun, settings, clear cache) visible to viewers | `.streamlit/config.toml`: `toolbarMode = "viewer"` |
| 8 handled errors displayed raw exception text (`f"... failed: {error}"`) | New `failure_message()` shows our own validation messages (`ValueError`), a memory hint for `MemoryError`, and otherwise a generic message. All are logged with `LOGGER.exception` |
| Dataset load errors echoed any exception | `ValueError` from `load_csv` (written for users) is shown; anything else gives a generic "could not be read as a CSV" message |
| React event board was titled "Threat operations console" | Renamed "Threat operations board" (source and built bundle); it is a graphical board, not a console |
| Monospace font in the event board | Kept: it is used only for aligned numeric scores, not as a terminal |

Every operation was already graphical: CSV upload, Start Threat Detection, evaluation choice, report preparation/download, model choice and settings. Backend scripts in `scripts/` and `research/` are developer tooling and are not reachable from the UI, so they were kept, as the brief requires.

## Visual performance cleanup (`dashboard/soc_theme.css`, component CSS)

The theme keeps the dark SOC look with cyan/red accents. Removed or reduced:

| Effect | Before | Now |
|---|---|---|
| Continuous (`infinite`) animations | 8: hero sheen, hero scan line, title gradient flow, alert-popup glow, button gradient on hover, critical-badge pulse, two pulsing status dots in the event board | **0**; the elements stay, drawn statically |
| `backdrop-filter: blur(...)` | 5 rules: hero, every metric card, every bordered container, every chart, alerts | **1** (hero banner only: "liquid glass used selectively") |
| Entrance animation | Translate + scale + `filter: blur(3px)` (blur repaints every frame) | Translate + opacity only |
| Short transitions (hover lift, border colour), chart/metric entrance, alert entrance | Present | Kept: lightweight, run once |
| `prefers-reduced-motion` support | Present | Kept |

Unused `@keyframes` (6) were deleted. The original stylesheet stays available in git (`git show pre-refactor-checkpoint:dashboard/soc_theme.css`).

## Other UI changes

- No placeholder dashboard before upload (see FEATURE_RENDERING_REPORT.md).
- Capability panel: one caption line plus a collapsed expander, instead of scattered info boxes.
- Removed the empty half-width "Anomaly Score Distribution" column.
- Sidebar section links match the sections on the page, in page order.

## Files

- **Modified:** `.streamlit/config.toml`, `dashboard/app.py`, `dashboard/soc_theme.css`, `dashboard/components/soc_control_room/src/index.jsx`, `src/styles.css`, `dist/soc-control-room.js`, `dist/soc-control-room.css`
- **Tests:** JS component tests 6/6 pass after the bundle edits; Python suite in REGRESSION_TEST_REPORT.md

## Remaining limitations

- The built bundle (`dist/`) was edited directly (two text strings, two CSS declarations) rather than rebuilt with Vite. `src/` carries the same changes, so a future `npm run build` reproduces them.
- The visual changes were checked by tests and source inspection, not by a manual review in a browser. Please look at the dashboard once and say if any static effect should go further.

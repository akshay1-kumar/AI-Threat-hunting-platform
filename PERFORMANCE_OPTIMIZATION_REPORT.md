# Performance Optimization Report

Date: 2026-12-09

## Method

- **Benchmark:** a script drives `dashboard/app.py` with Streamlit's AppTest: cold start, upload, Isolation Forest detection, one dashboard re-render, then switching to Overview, ATT&CK and Investigate and back.
- **Runs:** each stage was run 3 times; the tables show the median. Same machine, same files, no other load.
- **Files:** a UNSW-NB15 random 20k-row file and the CIC-IDS2018 Wednesday 100k-row sample.
- **Profiling:** `cProfile` over single re-renders and detection runs found the hotspots.

## Results (median seconds)

| Stage | UNSW 20k before | after | CIC-2018 100k before | after |
|---|---|---|---|---|
| Cold start (no upload) | 0.37 | 0.31 | 0.39 | 0.30 |
| Upload + parse | 0.48 | 0.56 | 1.18 | **1.94** (slower, see below) |
| Detection run (incl. rendering results) | 0.94 | 0.83 | 12.80 | **2.21** |
| Dashboard re-render (any interaction) | 0.59 | 0.49 | 11.38 | **0.69** |
| Back to dashboard from another page | 0.66 | 0.56 | 11.75 | **0.73** |
| Security Overview | 0.59 | 0.64 | 1.07 | 0.50 |
| MITRE ATT&CK | 0.18 | 0.17 | 0.15 | 0.14 |
| Investigate | 0.38 | 0.39 | 0.60 | 0.55 |

On the 100k-row file, every widget interaction on the dashboard went from about 11.4 s to 0.7 s, about 16× faster. Small files were already fast and stay within noise.

**Upload is slower:** +0.8 s on 100k rows. This is the new capability profile: content checks, duplicate-row count and feature screening, run once per upload. It is what lets the dashboard hide unsupported sections.

## Changes and their measured effect

| # | Hotspot (profiled) | Change | Measured |
|---|---|---|---|
| 1 | `parse_timestamps` used per-value `format="mixed"` parsing: about 5 s per 100k rows, called twice per re-render | Guess one format from the column, parse vectorised, and fall back to `format="mixed"` only for non-matching values | 5.15 s → 0.19 s per 100k rows. Output **identical** on the CIC-2018 sample, ISO, US-style, mixed/garbage and epoch-text cases |
| 2 | The same column was parsed again on every re-render | `dataset_times()` parses each timestamp column once per upload (cleared on new upload) | Second parse removed |
| 3 | `is_benign_label` / `describe_dataset_label` / `display_record_value` ran once per row (≈ 500k Python calls per re-render) | `map_by_unique()` evaluates once per distinct label | Identical output (tested), ≈ 1 s less in profiled runs |
| 4 | React bundle (JS+CSS) read and SHA-256-hashed on every re-render | Hash cached, keyed by file modification time | Small; avoids reading ≈ 0.4 MB per re-render |
| 5 | Unsupported sections still built charts (empty map, placeholder stubs) | Not rendered (see FEATURE_RENDERING_REPORT.md) | Fewer elements; numeric-only files skip the map entirely |
| 6 | CSS: 8 infinite animations, 5 backdrop blurs, blur-filter entrance | Static effects, 1 blur, opacity/translate entrance (see UI_CLEANUP_REPORT.md) | Browser paint cost was not measured here; the change removes continuous repaints by construction |

## Accuracy preserved

The same CSVs were run through the pre-refactor checkpoint (a git worktree of `pre-refactor-checkpoint`) and the new code: upload, Isolation Forest detection, then supervised held-out evaluation.

| File | Flagged before / after | Hash of prediction + score + severity | Supervised accuracy / F1 before = after |
|---|---|---|---|
| UNSW-NB15 random 20k | 6,742 / 6,742 | `fd0cdc734ed6fd06` both | 0.948263 / 0.962507 |
| CIC-IDS2018 random 20k | 1,268 / 1,268 | `504fd1b129c12c62` both | 1.000000 / 1.000000* |
| dataset/sample/test_network_traffic.csv | 4 / 4 | `576631ac35759cb8` both | (no labels) |
| CIC-IDS2018 Wednesday 100k | 6,368 / 6,368 | `108ef0cbba7cc0c4` both | 1.000000 / 1.000000* |

\*The 100% on CIC-IDS2018 is a known property of that dataset (near-duplicate flows across splits), investigated during stabilization. The app shows held-out class counts and a caution for it. It is unchanged by this work.

No model files, training code or preprocessing were modified. Models are trained only when the user clicks a run button and are kept in session state for reuse. Feature compatibility is checked before inference by the existing `prepare_features`, and now also by the profile's detection gate.

## Not changed (and why)

- **Model training/prediction time** (≈ 1.2 s of a 100k detection run) is unchanged, to keep accuracy.
- **CSV reading:** every column may be needed by some view, so all columns are read.
- **Async processing:** Streamlit reruns are synchronous; the existing progress status boxes stay.
- No new dependencies were added.

## Files

- **Modified:** `src/timestamps.py`, `dashboard/app.py` (`dataset_times`, `map_by_unique`, `_component_asset_hash`), `dashboard/soc_theme.css`, component CSS
- **Benchmark and profiler scripts** are scratch tools outside the repository.

## Remaining limitations

- Upload costs about +0.8 s per 100k rows for profiling. It could be reduced by sampling the duplicate-row check, at the cost of an approximate count.
- The timings come from AppTest (server-side script time). Browser rendering time was not measured.

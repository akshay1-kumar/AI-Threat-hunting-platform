# Regression Test Report

Date: 2026-12-09 · Environment: Windows 11, Python 3.12 (`.venv`), Streamlit 1.67, Node for component tests

## Commands and results (all executed)

| Suite | Command | Result |
|---|---|---|
| Python unit + AppTest | `python -m unittest discover -s tests -t .` | **123 tests, OK** (57.7 s) |
| React component | `node --test tests/test_soc_control_room_mount.mjs` / `..._sorting.mjs` | **2 + 4 pass, 0 fail** |
| Lint | `ruff check --select F,E9,B904 src dashboard tests` | All checks passed |
| Before/after equivalence | Upload → IF detection → supervised evaluation on 4 real CSVs, old checkpoint vs new code | Identical predictions, scores, severities and metrics (PERFORMANCE_OPTIMIZATION_REPORT.md) |
| Benchmark | AppTest timing script, 3 runs, 2 files | PERFORMANCE_OPTIMIZATION_REPORT.md |

Test count went from 118 to 123:
- **removed (2 files):** the AI tests
- **added:** 21 in `test_dataset_profile.py` and 2 in `test_text_sanitizer.py`

The sanitiser assertions from the removed AI tests are kept in the new file.

## New tests (tests/test_dataset_profile.py)

| Brief scenario | Test |
|---|---|
| 1 Network dataset with IPs | `test_1_network_dataset_...`, `DynamicDashboardTests.test_network_dataset_shows_endpoint_charts_but_no_map` |
| 2 Valid coordinates | `test_2_valid_coordinates_enable_the_map`, `test_geo_dataset_shows_map_timeline_and_attack_distribution` |
| 3 No geographic info | `test_3_no_geographic_information_...` |
| 4/5 With / without timestamps | `test_4_and_5_timeline_follows_valid_timestamps` |
| 6 Numeric ML features | `test_6_numeric_features_...`, `test_numeric_only_dataset_shows_no_unsupported_sections` |
| 7 Attack labels | `test_7_attack_labels` (named vs binary labels) |
| 8 Missing values | `test_8_missing_values_...` |
| 9 Malformed coordinates | `test_9_...` (out of range, text, 0,0 placeholders, missing partner) |
| 10 Insufficient ML features | `test_10_...`, `test_insufficient_features_hide_detection` |
| 11 Empty CSV | `test_11_...`, `test_empty_csv_shows_a_message_not_a_traceback` |
| 12 Large CSV (250k rows) | `test_12_large_csv_profiles_on_a_sample` |
| Dataset switching, no stale data | `test_switching_datasets_leaves_no_stale_results` |
| No AI agent remains | `RemovedFeatureTests.test_no_ai_agent_remains` |
| No terminal-style UI | `RemovedFeatureTests.test_no_terminal_style_interface` |
| Content, not names | `test_names_alone_never_classify_a_column` |
| Configurable mapping | `test_aliases_are_configurable` |

## Tests changed to match intended behaviour (none disabled or loosened)

| Test | Old expectation | New expectation | Reason |
|---|---|---|---|
| `test_soc_dashboard_app.test_dashboard_sections_and_neutral_map_render_before_upload` → `test_no_empty_charts_or_map_before_upload` | An empty map renders before upload | No charts or map before upload | Brief §2C: no empty charts or misleading default maps |
| `test_dashboard_upgrade...section_links_are_page_aware` | Links on the dashboard before upload | No links before upload; links after detection; map link only with coordinates | Links must not point to sections that don't render |
| `test_soc_dashboard_regressions` (2 tests) | "Source: Not provided" / "Source IP: not in this CSV" | "Source IP: not available in this CSV" | A column that is 0.5% filled is no longer accepted as an IP field |
| `test_dashboard_upgrade.PAGES` | Included "AI Security Analyst" | Page removed | Feature removal |

## Failures found during the work and how they were resolved

1. **Name clash** in `build_geospatial_threats`: a new helper called `column` was shadowed by a loop variable, so every map call failed. Renamed to `role_column`; the map tests pass.
2. **Crash on text in a coordinate column** (`pd.NA` in the range check). Fixed in `_numeric`; covered by `test_9`.
3. **Wrong test expectation (mine):** the numeric-only file does support network analysis (duration/packet columns), so the test now checks what must be hidden rather than an exact caption.

## Not tested

- Browser rendering and visual appearance: no manual check in a browser in this session.
- Streamlit Community Cloud deployment of this version: it is pushed, but whether the hosted app rebuilds successfully was not observed.

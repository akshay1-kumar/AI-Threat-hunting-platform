# Feature Rendering Report

Date: 2026-12-09

## Rule

Every data-driven section asks the capability profile (`src/dataset_profile.py`) whether it may render. If the data can't support a section, it is **not drawn at all**: no empty chart, no neutral map, no placeholder numbers. The reasons are collected in one place, the **Data capabilities** expander under *Dataset overview*, so the page isn't filled with warnings.

## Section matrix

| Section | Condition | Before this change | Now |
|---|---|---|---|
| Pre-upload dashboard | Never; there is no data yet | Placeholder metrics ("—"), an empty world map, and stub sections | One info line explaining that sections follow the data |
| Dataset overview | Always after upload | Records, columns, missing values | Adds duplicate rows, a "Supported for this file" line and the capability expander |
| Detection controls, supervised & PyTorch evaluation | `supports_anomaly_detection` (≥ 2 usable numeric features, ≥ 10 rows) | Shown; failed later with an error | Hidden; one warning with the feature/row counts |
| Global threat map | `supports_geographical_analysis` (validated coordinate pair) | Always rendered, empty when there were no coordinates | Rendered only with valid coordinates; if filters leave no points, an info line replaces the map |
| Map time filter | `supports_timeline_analysis` | Always shown; a caption said it didn't apply | Shown only with valid timestamps |
| Flagged activity over time | Validated timestamp column | Name-matched column | Validated column only |
| Most frequent source IPs | Validated source IP column | Name-matched column | Validated column only |
| Source/destination countries | Validated country column | Name-matched | Validated |
| Attack distribution (3 views: anomaly, supervised, PyTorch) | `supports_attack_distribution` | Heading always shown, plus an info box when no category existed | Heading and chart only with an attack category (explicit, or a label naming attacks) |
| "Anomaly Score Distribution" half-column | n/a | Empty column with a caption pointing elsewhere | Removed; the severity chart uses the full width |
| ATT&CK mapping | Evidence-based in `src/mitre/attack_mapper.py`: label rules, or port-scan/brute-force rules that need source IP **and** destination port | Name-matched columns | Validated columns only; still never inferred from arbitrary values |
| Alert cards: source IP | Validated source IP column | "Source: Not provided" for a mostly-empty column | "Source IP: not available in this CSV" when the column fails validation |
| Sidebar section links | Exist only after detection, on the Threat Dashboard | Always listed, including links to sections that might not exist | Built from the sections that actually render (map link only with coordinates) |
| Settings: Geolocation | Profile | Separate hard-coded alias check | `supports_geographical_analysis` |
| Security Overview coverage panel | Profile | Its own alias lookups | Validated columns and coordinate pairs |

## Dataset examples (from `tests/test_dataset_profile.py::DynamicDashboardTests`, run through the real app)

- **Dataset A, network (IPs, ports, protocol, bytes, timestamps):** source-IP chart and timeline shown; no map and no map link.
- **Dataset B, geographic (lat/lon, event_time, attack_category):** map, timeline and attack distribution shown.
- **Dataset C, numeric features only:**
  - shown: detection, severity, score histogram, scatter
  - hidden: map, timeline, source IPs, attack distribution
  - the "Supported for this file" line names neither map nor timeline
- **Thin file (1 numeric column):** a warning appears and there is no "Start Threat Detection" button.
- **Switching datasets:**
  - uploading a second file removes the first file's results and map-filter state
  - no map is drawn for the second file
  - after detection, the results have the second file's row count

## Files

- **Modified:** `dashboard/app.py` (`render_global_threat_map`, `render_attack_type_distribution`, `render_capability_panel`, `render_section_links`, the detection gate, pre-upload branch, settings panel, `data_coverage`), `src/soc_visualizations.py`
- **Removed function:** `render_dashboard_placeholder` (its stub sections showed no data)
- **Tests updated to the new behaviour (not weakened):**
  - `test_soc_dashboard_app.test_no_empty_charts_or_map_before_upload` now asserts *no* chart before upload; previously it asserted the empty map
  - `test_dashboard_upgrade.test_every_page_renders_without_upload_and_section_links_are_page_aware` now checks no links before upload, links after detection, and the map link only with coordinates
  - `test_soc_dashboard_regressions` expects the new "not available in this CSV" wording

## Remaining limitations

- The MITRE ATT&CK and D3FEND pages stay in the navigation for every dataset. They also offer reference browsing (matrix, countermeasures) that doesn't depend on the CSV, and their mapping sections already state when no evidence exists.
- Severity is the model's relative triage tier, derived from anomaly scores. A severity column in the CSV is recognised in the profile but not yet charted separately.

# Removed Features

**No user-facing feature, page, widget, chart, or module was removed.** The audit found no fake or hardcoded functionality, duplicate widgets, dead navigation items, or placeholder buttons that did nothing (see `PROJECT_AUDIT.md` §3.6). Every page and analysis mode was exercised end to end with real datasets before any decision.

## Feature review

| Feature / item | Classification | Decision |
| --- | --- | --- |
| Threat Dashboard (upload, detection, alerts, traffic analysis, map) | KEEP | Works on all tested datasets |
| Security Overview, Investigate, Threat Intelligence, MITRE ATT&CK, MITRE D3FEND, AI Security Analyst, Model Performance, Incident Management, Reports & Analytics | KEEP | All render without exceptions, before and after detection |
| Supervised and PyTorch held-out evaluations | FIX | Size guard and metric context added (M1, M2) |
| CSV exports (5) | FIX | Formula neutralisation (M4) |
| Alert cards, investigation record | FIX | Markdown escaping (M3) |
| Pre-upload empty state (10 section stubs) | REVIEW → KEEP | Your decision: honest ("—", no invented values) and previews the layout |
| Sidebar "Compact sidebar" and "Show acknowledged alerts" toggles | KEEP | Both work |
| `src/preprocessor.py` | KEEP | Not used by the app, but used by 20 research scripts and 6 script-style checks; documented in the README |
| `src/anomaly_detector.detect_anomalies` | KEEP | Small compatibility wrapper with its own check |

## Relocated (not deleted)

30 research scripts moved from `tests/` to `research/` (your decision). They are not tests and the app does not import them; they record the CIC-IDS2018 investigations. History is kept with `git mv`.

| Group | Files |
| --- | --- |
| Port-zero investigation | `analyze_ids2018_port_zero*.py` (9), `inspect_ids2018_port_zero_records.py`, `compare_ids2018_port_zero_train_test.py` |
| Attack / false-positive analysis | `analyze_ids2018_attacks.py`, `analyze_ids2018_improved_attacks.py`, `analyze_ids2018_false_positives.py`, `analyze_ids2018_false_positive_patterns.py`, `analyze_ids2018_features.py`, `analyze_ids2018_port_protocol_relationship.py`, `visualize_ids2018_false_positives.py` |
| Experiments | `experiment_ids2018_feature_ablation.py`, `experiment_ids2018_feature_improvement.py`, `experiment_ids2018_port_protocol_ablation.py` |
| Thresholds and training | `compare_ids2018_thresholds.py`, `compare_ids2018_benign_score_groups.py`, `tune_ids2018_threshold.py`, `threshold_analysis.py`, `train_ids2018_isolation_forest.py` |
| Dataset utilities | `create_ids2018_sample.py`, `inspect_datasets.py`, `inspect_ids2018.py`, `inspect_ids2018_sample.py`, `label_summary.py` |

**Affected references updated:** `README.md` and `dataset/README.md` now say `python -m research.create_ids2018_sample` (was `tests.create_ids2018_sample`). All 30 scripts compile. They resolve the project root with `Path(__file__).parents[1]`, which is unchanged at the new depth.

## Removed code (dead code only)

| Removed | File | Reason |
| --- | --- | --- |
| `import numpy as np` | `src/mitre/attack_mapper.py` | Unused (ruff F401) |
| `empty = pd.DataFrame()` | `src/soc_visualizations.py` | Assigned, never used (F841) |
| `as error` binding | `src/threat_intelligence/base.py` | Unused (F841) |
| 6 unused imports | `tests/test_dashboard_upgrade.py`, `tests/test_preprocessor.py`, `tests/test_soc_dashboard_regressions.py`, 3 research scripts | Unused (F401) |

## Dependencies

No package was removed from `requirements.txt`. It is a complete pinned freeze; `pip check` reports no conflicts, and the transitive packages (`starlette`, `uvicorn`, `altair`, `pydeck`, …) are Streamlit's runtime dependencies.

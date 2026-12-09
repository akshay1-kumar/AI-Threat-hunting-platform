# Project Audit: AI Threat Hunting Platform

Audit date: 2026-12-09 · Git checkpoint before any change: `65dbb5d` ("checkpoint before platform stabilization")

This audit was done before any code was modified. Every finding below was found either by reading the code or by running it; how each was verified is stated. Nothing was assumed to work without being executed.

## 1. How the audit was done

| Check | Method | Result |
| --- | --- | --- |
| Documented unit tests (15 modules) | `python -m unittest …` (README command) | **99 tests, all passed** (60 s) |
| Script-style checks not in the README list (9 files) | `python -m tests.<name>` each | All 9 completed successfully |
| React component tests | `node --test tests/*.mjs` | **6/6 passed** |
| End-to-end app runs | Scratch harness driving `dashboard/app.py` through Streamlit `AppTest`: upload → Isolation Forest → autoencoder → every one of the 10 pages → supervised and PyTorch held-out evaluations | No exception on any page for 6 datasets: bundled sample (10 rows), UNSW-NB15 (first 20k and random 20k), CIC-IDS2018 100k sample (first 20k and random 20k), CIC-IDS2017 WebAttacks (20k) |
| Static analysis | `ruff` (pyflakes, error, bugbear and bandit-security rules) | 15 findings, all minor (listed in §4) |
| Dependency vulnerabilities | `pip-audit -r requirements.txt` | No known vulnerability in project dependencies; `setuptools 81.0.0` in the venv has 2 advisories (fixed in 84.1.0). `torch 2.11.0+cpu` cannot be audited (not on PyPI) |
| Dependency consistency | `pip check` | No broken requirements |
| Leakage investigation | Re-ran supervised evaluation on the full 100k CIC-IDS2018 sample with and without port/protocol features; per-feature AUC; duplicate analysis | See §3.1 |

## 2. Architecture

| Layer | Location | Notes |
| --- | --- | --- |
| Frontend / app | `dashboard/app.py` (3,835 lines) + 8 page modules in `dashboard/views/` | Streamlit, single-process. Page routing via a sidebar radio (`app_page`) |
| Custom component | `dashboard/components/soc_control_room/` (React + Vite; built `dist/` is committed) | Event table with filtering/sorting, mounted with `st.components.v2` |
| Data ingestion | `src/data_loader.py`, `src/feature_selector.py`, `src/timestamps.py` | CSV upload, numeric feature selection, median imputation |
| Detection models | `src/anomaly_detector.py` (Isolation Forest), `src/torch_autoencoder.py` (PyTorch) | Trained per run on the uploaded file; no pickled models |
| Evaluation | `src/evaluator.py` | Supervised (ExtraTrees) and autoencoder held-out evaluation with grouped, duplicate-isolated splits |
| Model comparison and reproducibility | `src/model_comparison.py`, `src/run_registry.py` | Run configs in `models/runs/<id>/config.json`; autoencoder weights loaded with `weights_only=True` |
| Threat intelligence | `src/threat_intelligence/` | OTX, AbuseIPDB, VirusTotal clients; SQLite cache; STIX 2.1 export; local watchlist |
| MITRE | `src/mitre/`, `assets/mitre/` | ATT&CK v20.1 and D3FEND v1.6.0 extracts with checksums |
| AI analyst | `src/genai/` | Local Ollama only by default; prompt-injection sanitiser; answer verifier |
| Incidents and reports | `src/incident/`, `dashboard/views/incident_management.py`, `reports.py` | SQLite store, audit log, HTML/PDF/JSON exports |
| Persistence | `results/` (SQLite, audit log), `models/runs/` | All git-ignored |
| APIs / backend server | **None.** There is no REST API, no separate backend service and no authentication; Streamlit is the whole server | Items in the brief about "API endpoints" and "authentication" are not applicable |

No circular imports, broken imports or incorrect paths were found: every module imports in the test runs and the app runs end to end.

## 3. Findings

### 3.1 Critical bugs

**None found.** No crash, data loss, fabricated metric or train/test leakage in the code was reproduced.

The 100% held-out accuracy on CIC-IDS2018 was investigated as possible leakage:
- duplicate feature rows are already kept in one fold (`StratifiedGroupKFold` on row hashes), and no duplicate group has conflicting labels
- removing `Dst Port` and `Protocol` still gives 100% on 21,175 test rows
- a single feature, `Fwd Seg Size Min`, separates attacks with ROC AUC 0.998

This is a known artifact of the CIC-IDS2018 brute-force captures, not a code leak. It is still a **reporting problem**: the app shows "100.00%" without context (see M2).

### 3.2 Major bugs

| ID | Finding | Evidence | Impact |
| --- | --- | --- | --- |
| M1 | **Held-out metrics are reported on tiny or degenerate test sets.** `evaluate_supervised_model` has no minimum-size or class-coverage check on the test/validation folds | The bundled 10-row sample produced "Accuracy 100.00%, Precision 100.00%, Recall 100.00%" from about 2 test rows. CIC-IDS2017 first 20k rows: 100% on roughly 14 attack rows | Misleading accuracy figures shown as if meaningful |
| M2 | **No caveat when held-out metrics are perfect or near-perfect**, and no test-set size or class counts shown next to them | CIC-IDS2018: 100% shown plainly | Invites over-claiming in a final-year report or demo |
| M3 | **Markdown injection from CSV values.** Raw dataset values are interpolated into `st.markdown`/`st.caption` | `app.py` lines 407–408 (source/destination IP), 897 (event type), 907, 909, 1591; `views/ai_analyst.py:34` | A crafted CSV value such as `![x](https://host/beacon.png)` renders an external image (beacons the analyst's IP) or fakes formatted text in alerts |
| M4 | **CSV formula injection in exports.** Detection report, held-out reports and the incident register are written with `to_csv` without neutralising cells that start with `=`, `+`, `-`, `@` | `app.py` 450, 2219, 2424, 3791; `views/reports.py:98` | Opening an export in Excel can execute a formula from an attacker-controlled field |
| M5 | **Exceptions are shown but never logged.** The 8 broad `except Exception` handlers in `app.py` display `str(error)` and discard the traceback; no module uses `logging` | grep: zero `import logging` in `src/` or `dashboard/` | Failures are hard to diagnose; raw exception text (which can include local paths) is shown in the UI |
| M6 | *(Found after the audit, during security verification.)* Incident IDs were allocated as "count + 1" and saved with `INSERT OR REPLACE` outside any lock, so a clash silently overwrote an existing incident | Read `src/incident/incident_manager.py`; reproduced with a test against the original code | Loss of an incident record |

### 3.3 Minor bugs

| ID | Finding | Location |
| --- | --- | --- |
| m1 | Alert summary grammar: "…, and 3 Medium, and 0 Low" (doubled "and") | `app.py:3560-3562` |
| m2 | `raise ... from` missing in `except` blocks, so the original exception context is lost | `src/data_loader.py:44,47,52`, `src/threat_intelligence/ioc_matcher.py:98` |
| m3 | Unused variables and imports: `numpy` in `attack_mapper.py`, `empty` in `soc_visualizations.py:224`, `error` in `threat_intelligence/base.py:245`, plus 6 unused imports in test/research files | ruff F401/F841 |
| m4 | `tests/test_evaluator.py` and `tests/test_unsw_evaluator.py` run heavy evaluations at import time (no `__main__` guard, no `TestCase`). `python -m unittest discover` would execute them, and fails if the local datasets are missing | both files |
| m5 | Unsupervised feature imputation (`select_features`) computes medians over all uploaded rows, attacks included, while the model reference may be benign-only. This is minor, and documented here rather than as leakage, because no held-out metric is reported on that path | `src/feature_selector.py` |

### 3.4 Performance issues

| ID | Finding | Notes |
| --- | --- | --- |
| P1 | Upload limit is 1,024 MB (`.streamlit/config.toml`). Hashing uses `uploaded_file.getvalue()`, which makes a transient full copy of the file, on top of the parsed DataFrame and the numeric feature frame. (Correction made during fixing: `uploaded_dataset` and `original_dataset` refer to the same DataFrame object, so they are not two copies.) | A 1 GB upload needs several GB of RAM. Recommend a lower, documented limit and hashing without the copy |
| P2 | Measured run times (20k rows): Isolation Forest about 3–5 s, autoencoder about 10–20 s, full page tour 19–51 s | Acceptable; scoring is already batched with progress bars |
| P3 | Training is already capped (10k–100k reference rows, deterministic sample) and models are not retrained on page navigation | Already good, no change needed |

### 3.5 Security weaknesses

See `SECURITY_AUDIT.md` (written after fixes) for status. Summary of what was checked:

| Area | Status found |
| --- | --- |
| Hardcoded credentials | None. API keys come only from environment variables; providers hide keys from `repr`; the audit log refuses credential-like fields |
| Unsafe deserialisation | None. No pickle or joblib loading; `torch.load(..., weights_only=True)` |
| Command injection / `eval` / `subprocess` | None in `src/` or `dashboard/` |
| Path traversal | Run IDs are validated by a strict regex; uploads are read in memory, never written to a user-chosen path |
| Unsafe HTML | All `unsafe_allow_html` sites use static strings or escaped values (`html.escape` in the ATT&CK matrix); React does not use `dangerouslySetInnerHTML` |
| Markdown injection | **Weakness M3** |
| CSV/formula injection | **Weakness M4** |
| SSRF / data exfiltration | Ollama limited to loopback unless `OLLAMA_ALLOW_REMOTE=1`; threat-intel lookups off by default; private IPs never sent |
| Prompt injection | Sanitiser plus answer verifier in `src/genai/safety.py` |
| Authentication | Not implemented. The app is a local single-user tool. **Do not expose it on a network**; this must be documented. *(During final verification the server turned out to listen on all interfaces; see SECURITY_AUDIT S1.)* |
| Debug exposure | No debug flags; Streamlit `showErrorDetails` is default. Raw exception strings are shown to the user (M5) |
| Dependencies | `setuptools 81.0.0` in the venv (2 advisories, fixed in 84.1.0); not a runtime dependency of the app |

### 3.6 Unnecessary features, unused files and dead code

| Item | Evidence | Proposed classification |
| --- | --- | --- |
| 30 research and experiment scripts inside `tests/` (`analyze_ids2018_*` ×14, `experiment_*` ×3, `compare_*` ×3, `inspect_*` ×4, `tune_*`, `train_*`, `threshold_analysis`, `label_summary`, `create_ids2018_sample`, `visualize_*`) | Not tests; not imported by the app; they hold the project's CIC-IDS2018 investigation history | **REVIEW**: move to `research/`, do not delete (they document experiments a final-year report may cite) |
| `src/preprocessor.py` (`prepare_preprocessor`, a second feature pipeline with one-hot encoding) | Not used by the app; used by 20 research scripts and 6 script-style tests | **KEEP** (research pipeline); document that the app uses `feature_selector.py` |
| `src/anomaly_detector.detect_anomalies` | Compatibility wrapper used only by `tests/test_anomaly_detector.py` | **KEEP** (tiny, documented as compatibility API) |
| Pre-upload placeholder (`render_dashboard_placeholder`): 10 empty section stubs before any upload | Shows only "—" values and captions | **REVIEW**: honest (no fake numbers) but long; could be reduced to a short "getting started" panel |
| Sidebar "Compact sidebar" toggle | Works; cosmetic only | **KEEP** |
| `dashboard/components/soc_control_room/.gitignore` entry `dashboard/` | No such folder | Harmless; **KEEP** |

No fake or hardcoded threat statistics were found. Every metric shown is computed from the uploaded data. The pre-upload screen shows "—" instead of invented values, and "Live Threat Monitoring" is labelled "dataset alerts; not live telemetry".

### 3.7 Broken integrations

None found. The React component mounts and its tests pass. Threat-intel providers report "not configured" when keys are absent. The AI analyst page degrades to evidence-only mode without Ollama. MITRE assets load. Incidents, reports and the PDF/HTML/JSON exports are exercised by the existing tests.

## 4. Core capability check (Phase 4)

| Capability | Status | Evidence |
| --- | --- | --- |
| Network traffic analysis | Works | E2E: traffic charts render for all datasets |
| Threat / anomaly detection | Works | Isolation Forest and autoencoder scored 20k-row files |
| Isolation Forest inference | Works | Batched scoring; reproducible with `random_state=42` |
| PyTorch functionality | Works | Autoencoder detection and held-out evaluation (UNSW random 20k: F1 60.8%; CIC-IDS2018: F1 96.0%) |
| UNSW-NB15 processing | Works | Supervised held-out: accuracy 94.83%, F1 96.25% (random 20k) |
| Severity classification | Works, by design **relative** | Tiers are percentiles among flagged rows (top 5% Critical), not absolute risk. One flagged record is always "Critical". Documented in UI |
| Suspicious activity identification | Works | |
| Attack statistics | Works | From dataset labels only when present |
| Threat intelligence | Works (needs API keys for external providers) | 19 tests with mocked HTTP; real lookups not exercised (no keys, and sending data externally needs your consent) |
| MITRE ATT&CK / D3FEND mapping | Works | Evidence-based only (labels or port-scan/brute-force patterns) |
| Security event visualisation | Works | |
| Real-time monitoring | **Not implemented**, correctly labelled as dataset analysis, not live | |
| Investigation and reporting | Works | |
| Known model limitation (not a bug) | Isolation Forest with a benign reference flagged **0 of 7,308** CIC-IDS2018 brute-force flows; the app warns about this explicitly | Real behaviour of unsupervised detection on that attack type |

## 5. Prioritised implementation plan

| Priority | Stage | Work | Risk |
| --- | --- | --- | --- |
| 1 | Fix | M1: minimum test-fold size and both-classes guard for supervised and autoencoder held-out evaluation; regression test with the 10-row sample | Low |
| 2 | Fix | M2: show test-set size and class counts next to held-out metrics, plus a caveat when accuracy ≥ 99.5% | Low |
| 3 | Fix | M3: escape Markdown in every dataset-derived value shown via `st.markdown`/`st.caption`; regression test with an injected CSV | Low |
| 4 | Fix | M4: neutralise formula-leading cells in every CSV export; regression test | Low |
| 5 | Fix | M5: add `logging`; log tracebacks in the 8 handlers; keep user messages short | Low |
| 6 | Fix | m1–m4: grammar, `raise … from`, unused names; give the two import-time evaluator scripts a `__main__` guard | Very low |
| 7 | Cleanup (needs your decision) | Move the 30 research scripts out of `tests/`; optionally shorten the pre-upload placeholder | Medium (changes documented commands) |
| 8 | Optimise | P1: lower the upload limit to a documented value; drop redundant session-state copies of the dataset | Low–medium |
| 9 | Test | Full suite + JS tests + E2E harness on real datasets after each stage | — |
| 10 | Document | README (test command, limits, security note), `BUG_FIX_REPORT.md`, `REMOVED_FEATURES.md`, `TEST_REPORT.md`, `SECURITY_AUDIT.md`, `CHANGELOG.md`, `FINAL_STATUS.md` | — |

Not planned, because nothing is broken and the brief says not to redesign without need: rewriting `app.py` into modules, changing the visual design, changing the relative-severity model, adding authentication or an API.

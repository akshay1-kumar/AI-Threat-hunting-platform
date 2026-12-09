# Bug Fix Report

Baseline: commit `65dbb5d`. IDs match `PROJECT_AUDIT.md`. Each fix lists the root cause, the change, and how it was verified. "Reproduced on original" means the bug was shown on the checkpoint code in a temporary git worktree before the fix was trusted.

## Major

### M1: Held-out metrics reported from a handful of records
- **Symptom:** the bundled 10-row sample showed "Accuracy 100.00%, Precision 100.00%, Recall 100.00%" from about 2 test rows. On the same file, the autoencoder held-out evaluation failed with a raw threshold error.
- **Root cause:** `evaluate_supervised_model` and `evaluate_torch_autoencoder` split with `StratifiedGroupKFold(5)` but never checked how many records of each class landed in the validation and test folds.
- **Fix:** `src/evaluator.py` adds `MIN_HELDOUT_RECORDS_PER_CLASS = 5` and `heldout_size_problem()`. Both evaluations return `available: False` with a reason naming the short partition and its class counts. The dashboard already shows that reason as a warning.
- **Verified:** reproduced on original (`tiny-sample shows 100.00% metric: True`); after the fix `False`. Tests: `HeldOutSizeGuardTests` (3), `DashboardRegressionTests.test_tiny_labelled_upload_shows_reason_instead_of_perfect_accuracy`.

### M2: Perfect scores shown without context
- **Symptom:** CIC-IDS2018 showed 100% accuracy/precision/recall with no test-set size and no caveat.
- **Root cause:** there was no code leak (see the audit: duplicates are grouped, and removing port/protocol still gives 100%). The attacks are separable by one feature (`Fwd Seg Size Min`, AUC 0.998). The UI gave no hint of this.
- **Fix:** `dashboard/app.py` `render_heldout_sample_note()` shows the test set's normal and attack counts under both held-out metric rows, plus a caution when accuracy is ≥ 99.5%. Metrics are unchanged; nothing is hidden.
- **Verified:** E2E harness on CIC-IDS2018 and UNSW-NB15 (see `TEST_REPORT.md`).

### M3: Markdown injection from dataset values
- **Symptom:** a CSV value such as `![x](https://attacker.example/b.png)` in an attack-type column was rendered as a remote image in the alert card and investigation record, beaconing the analyst's IP. `[text](url)` or `:red[...]` could fake links or alerts.
- **Root cause:** dataset values were interpolated into `st.markdown`/`st.caption` f-strings unescaped.
- **Fix:** new `src/safe_output.escape_markdown()` escapes inline Markdown characters, plus block markers at line start, and collapses newlines. IPs, timestamps, ports and labels stay unchanged. Applied to:
  - investigation record: source IP, destination IP, event type, time, flag reason
  - alert cards: event type, source, destination, time
  - the ATT&CK evidence caption
  - AI-analyst evidence titles
  - incident titles and action descriptions
  - threat-intel indicator expanders
- **Verified:** reproduced on original (`raw image markdown rendered: True`); after the fix `False`. Tests: `MarkdownEscapingTests` (3), `test_injected_dataset_label_is_escaped_and_summary_grammar_fixed`.
- **Follow-up during fixing:** the first version also escaped `.`, `-` and `:`. That broke the existing test `test_investigation_record_shows_destination_ip`, because it turned `198.51.100.151` into `198\.51…` in the Markdown source. The escaper was narrowed to the characters that actually form links, images, emphasis, code, math or HTML. The existing test was not changed and passes.

### M4: Spreadsheet formula injection in CSV exports
- **Symptom:** a field starting with `=`, `+`, `-`, `@` in an uploaded CSV, or in an incident title, was written as-is to the exports. Opening one in Excel can run the formula.
- **Fix:** `src/safe_output.csv_export_bytes()` prefixes formula-like text cells and headers with `'` (OWASP guidance). Numeric columns and plain-number text such as `-5` are not changed. It is used for all 5 exports:
  - the anomaly investigation report
  - the supervised held-out report
  - the PyTorch held-out report
  - the complete detection report
  - the incident register
- **Verified:** `CsvFormulaInjectionTests` (2), including a round trip through `pandas.read_csv`.

### M5: Exceptions displayed but never logged
- **Root cause:** no module used `logging`. The 8 broad `except Exception` handlers in `dashboard/app.py` showed `str(error)` and discarded the traceback.
- **Fix:** `LOGGER = logging.getLogger("ai_threat_hunting.dashboard")`; each handler calls `LOGGER.exception(...)` before showing the user message. Behaviour seen by the user is unchanged; no exception is swallowed.
- **Verified:** full suite passes; lint is clean.

### M6: Incident could be silently overwritten (found during security verification)
- **Symptom:** `IncidentStore.create` computed the next ID as "today's count + 1", built the incident, and saved it later with `INSERT OR REPLACE`, outside any lock. Two sessions creating incidents at the same time, or any gap in numbering (for example when today's rows are 0001 and 0003), produced an ID that already existed. That incident was then replaced without warning.
- **Root cause:** ID allocation and insertion were not atomic, and `INSERT OR REPLACE` turned a key clash into an overwrite.
- **Fix:** `_insert_new()` allocates the number and inserts with a plain `INSERT` in one locked transaction. On `IntegrityError` it tries the next number. The "created" audit entry is written after the insert, so it always names the stored ID. Updates still use `_save()` (`INSERT OR REPLACE` on the incident's own ID).
- **Verified:** `IncidentIdAllocationTests` (2). The race test fails on the pre-fix code (`'INC-…-0003' != 'INC-…-0004'`, meaning it overwrote the other incident) and passes after the fix. The existing 7 incident tests pass.

## Minor

| ID | Fix | File |
| --- | --- | --- |
| m1 | Alert summary "…High, and 3 Medium, and 0 Low" → "…High, 3 Medium, and 0 Low" (asserted by a regression test) | `dashboard/app.py` |
| m2 | `raise … from error` / `from None` so the original exception context is kept | `src/data_loader.py`, `src/threat_intelligence/ioc_matcher.py` |
| m3 | Removed unused `numpy` import, unused `empty` variable, unused `error` binding; 6 unused imports in test/research files | `src/mitre/attack_mapper.py`, `src/soc_visualizations.py`, `src/threat_intelligence/base.py`, tests, research |
| m4 | `tests/test_evaluator.py` and `tests/test_unsw_evaluator.py` ran a full benchmark evaluation on import. Wrapped in `main()` with a `__main__` guard, so `unittest discover` works; `python -m tests.test_evaluator` behaves as before | both files |
| — | `research/create_ids2018_sample.py` silently overwrote the existing 100k sample. It now refuses unless `--force` is given (verified: the existing file is unchanged) | `research/create_ids2018_sample.py` |

## Performance

| ID | Fix |
| --- | --- |
| P1 | Upload hashing used `uploaded_file.getvalue()`, a full transient copy of the file. It now hashes the buffer in place (`getbuffer()`); verified to give an identical SHA-256. The upload cap went from 1,024 MB to 500 MB (your decision). |

## Security hardening found during final verification

| ID | Fix |
| --- | --- |
| S1 | Streamlit listened on all interfaces (`:::8501`, with "Network URL" and "External URL" printed), and the app has no login. `.streamlit/config.toml` now sets `address = "localhost"`. Verified: `netstat` shows `127.0.0.1:8599 LISTENING` only. Override documented in the README. |

## Not changed, by design (documented instead)
- Severity tiers are **relative** among flagged records (top 5% Critical). This is a documented design choice shown in the UI, not a bug.
- `src/feature_selector.py` imputes medians over all uploaded rows on the unsupervised path (m5 in the audit). No held-out metric is reported on that path, so it was left unchanged and documented.
- Isolation Forest with a benign reference misses CIC-IDS2018 brute-force flows. That is real model behaviour, and the app already warns about it.

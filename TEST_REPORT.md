# Test Report

Environment: Windows 11, Python 3.12.10 (project `.venv`), Streamlit 1.67.0, scikit-learn 1.9.1, PyTorch 2.11.0+cpu, Node.js (built-in test runner). Date: 2026-12-09. Every result below was executed; nothing is reported from expectation.

## Summary

| Layer | Before (`65dbb5d`) | After |
| --- | --- | --- |
| Python unit tests | 99 run, **all passed** (README module list) | **111 run, all passed** (`python -m unittest discover -s tests -t .`): the original 99 plus 12 new |
| React component tests | 6/6 passed | **6/6 passed** |
| Script-style checks (`python -m tests.<name>`) | 9/9 completed | **11/11 completed** (includes the 2 benchmark evaluators, now guarded) |
| End-to-end app runs (AppTest, real data) | No exceptions; bugs M1 and M3 reproduced | **No exceptions; M1 and M3 no longer reproduce** |
| Real server startup | `/_stcore/health` ok, page HTTP 200, **listening on all interfaces** | `/_stcore/health` ok in 2 s, page HTTP 200, **listening on 127.0.0.1 only**, clean shutdown |
| Static analysis (ruff F, E9, B904) | 15 findings | **0** (2 bandit false positives remain, explained in `SECURITY_AUDIT.md`) |
| `pip-audit` | No vulnerable pinned requirement; venv `setuptools` advisories | Unchanged (upgrade is your action) |

No existing test was deleted, skipped, or weakened. One existing test (`test_investigation_record_shows_destination_ip`) failed against the first version of the Markdown escaper. The **escaper was corrected**; the test was not changed.

## New regression tests (`tests/test_stabilization_regressions.py`)

| Test | Bug | Fails on original code? |
| --- | --- | --- |
| `test_bundled_ten_row_sample_is_refused_by_both_evaluations` | M1 | Yes (the original returns 100% metrics) |
| `test_guard_reports_which_partition_is_short` | M1 | Helper is new |
| `test_adequately_sized_dataset_is_still_evaluated` | M1 (no over-blocking) | Passes on both, as intended |
| `test_tiny_labelled_upload_shows_reason_instead_of_perfect_accuracy` | M1 (UI) | Yes: original showed "100.00%" (worktree check) |
| `test_images_links_and_colour_directives_are_neutralised`, `test_ordinary_traffic_values_are_unchanged`, `test_newlines_cannot_open_new_markdown_blocks` | M3 | Helper is new |
| `test_injected_dataset_label_is_escaped_and_summary_grammar_fixed` | M3 + m1 (UI) | Yes: original rendered the raw image Markdown (worktree check) |
| `test_formula_cells_are_prefixed_and_numbers_untouched`, `test_export_round_trip` | M4 | Helper is new |
| `test_two_sessions_on_one_database_get_unique_ids_and_matching_audit` | M6 | Checks unique IDs and audit consistency |
| `test_preexisting_row_with_next_number_is_not_overwritten` | M6 | **Yes**: original fails with `'INC-…-0003' != 'INC-…-0004'` (overwrote another incident) |

## End-to-end results after the fixes

Harness: upload → Isolation Forest → PyTorch autoencoder → all 10 pages after each model → supervised held-out evaluation → PyTorch held-out evaluation → investigation page. Rows: the first 20,000 rows, or a random 20,000 (`random_state=1`).

| Dataset | Isolation Forest flagged | Autoencoder flagged | Supervised held-out | PyTorch held-out | Exceptions |
| --- | --- | --- | --- | --- | --- |
| Bundled sample (10 rows) | 4 / 10 | 4 / 10 | **Refused**: "partition has … at least 5 of each are needed" | **Refused**, same reason | 0 |
| UNSW-NB15 training set, random 20k | 6,742 | 392 | Acc 94.83%, Prec 94.89%, Rec 97.65%, F1 96.25% | Acc 60.78%, Bal-acc 69.82%, Prec 94.93%, Rec 44.73%, F1 60.80% | 0 |
| CIC-IDS2018 Wed-14-02 sample, random 20k | 1,268 | 1,327 | Acc 100.00% (test: 2,538 normal / 1,686 attack), **near-perfect caution shown** | Acc 96.69%, Bal-acc 97.24%, F1 96.01% | 0 |
| CIC-IDS2017 Thu WebAttacks, first 20k (70 attacks) | 1,999 | 185 | Acc 100.00%, caution shown | Acc 94.62%, **Bal-acc 47.48%, Recall 0.00%** | 0 |

UNSW-NB15 and CIC-IDS2018 metrics are identical before and after the changes, so the fixes did not alter model behaviour and results are reproducible with the fixed seeds.

## Remaining limitations (observed, not hidden)
- **Unsupervised detectors miss some attack types.** With a benign reference, Isolation Forest flagged none of the 7,308 CIC-IDS2018 brute-force flows, and the autoencoder caught none of the 70 CIC-IDS2017 web attacks. The app warns when flagged records contain no labelled attacks, and shows balanced accuracy next to accuracy.
- **CIC-IDS2018 100% supervised accuracy** is a dataset artifact (`Fwd Seg Size Min` alone gives AUC 0.998; still 100% with port and protocol removed; duplicates already grouped). It is not evidence of real-world performance; the app now says so.
- **Not tested live:** external threat-intelligence lookups (need your API keys, and send indicators to third parties) and the Ollama-backed AI analyst (needs a local model). Both are covered by mocked-HTTP tests.
- **Browser rendering** (CSS, responsive layout, the React component inside a real browser) was not checked visually; AppTest checks the element tree and server behaviour, not pixels.
- The 4 GB CIC-IDS2018 Tuesday file exceeds the new 500 MB upload cap by design.

## How to rerun
```powershell
python -m unittest discover -s tests -t .
node --test tests/test_soc_control_room_sorting.mjs tests/test_soc_control_room_mount.mjs
python -u -m tests.test_evaluator        # needs the local CIC-IDS2018 100k sample
python -u -m tests.test_unsw_evaluator   # needs the local UNSW-NB15 training CSV
```

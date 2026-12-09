# CSV Capability Detection Report

Date: 2026-12-09

## What was built

**`src/dataset_profile.py`** builds one **capability profile** per upload. The dashboard reads it instead of checking column names in each view. It is stored in `st.session_state["dataset_profile"]` and cleared with all other dataset state when a new file is uploaded.

**`config/column_aliases.json`** holds the editable column-name aliases per field role. Matching ignores case, spaces, `_` and `-`. Adding a column name needs no code change.

### How a column gets a role

1. **Name proposes:** a column whose normalised name is an alias of a role becomes the candidate.
2. **Values decide:** the candidate is accepted only if at least 50% of rows are filled and at least 90% of a sample of up to 5,000 non-empty values pass the role's check:

| Role | Content check |
|---|---|
| source_ip, destination_ip | Parses as IPv4/IPv6 (`ipaddress`) |
| source_port, destination_port | Whole number in 0–65535 |
| protocol | Categorical (≤ 200 distinct); if numeric, 0–255 |
| timestamp | Text that parses as date/time, with more than one distinct instant. Bare numbers are rejected because their unit/epoch can't be confirmed |
| latitude / longitude (generic, source, destination) | Numeric within ±90 / ±180. Both columns of the pair must be valid, and pairs that are mostly 0,0 are rejected as placeholders |
| attack_type, severity, country | Categorical (≤ 200 distinct values) |
| bytes, packets, duration | Numeric and ≥ 0 |

3. **Attack type from the label:** when no category column exists, a label column that *names* attacks (e.g. BENIGN/PortScan) counts as the attack type. A binary label (BENIGN/ATTACK, 0/1) does not. This is the platform's existing rule, now in one place.
4. **ML features:** the same rules as `src/feature_selector.select_features` (identifier/label columns excluded, ≥ 60% numeric, not constant). Anomaly detection needs **≥ 2 features and ≥ 10 records**.

### Capabilities produced

`has_timestamp`, `has_source_ip`, `has_destination_ip`, `has_destination_port`, `has_protocol`, `has_coordinates`, `has_network_metrics`, `has_attack_labels`, `has_attack_types`, `has_severity`, `supports_anomaly_detection`, `supports_geographical_analysis`, `supports_timeline_analysis`, `supports_source_destination_analysis`, `supports_network_analysis`, `supports_attack_distribution`

Every unsupported capability gets a one-line reason (e.g. "Geographical analysis unavailable: valid latitude and longitude fields were not detected"). The profile also reports dataset statistics:
- rows and columns
- numeric and categorical columns
- missing cells, and columns more than 40% empty
- duplicate rows

### Validation of the file itself

| Problem | Handling |
|---|---|
| Unsupported format | Uploader accepts `.csv` only |
| Empty file / header only / blank lines | `load_csv` raises `ValueError` → "Unable to load dataset: …" |
| Fewer than 2 columns, duplicate column names, nothing left after cleaning | `ValueError` with an explanation |
| Encoding or parse errors | `ValueError` with an explanation |
| Any other read failure | Generic message; traceback only in the server log |
| Too few usable features | Warning with counts; detection controls hidden |
| Excessive missing values, duplicate rows | Listed under "Data quality" in the capability panel |
| Malformed coordinates / timestamps / IPs | Field rejected with a reason; dependent views hidden |

## Results on real datasets

| Dataset (rows) | Fields accepted | Capabilities | Profile time |
|---|---|---|---|
| UNSW-NB15 random 20k | protocol, attack_cat, sbytes, spkts, dur | anomaly, network, attack distribution | 0.11 s |
| CIC-IDS2018 Wednesday 100k sample | Dst Port, Protocol, Timestamp, bytes/packets/duration | anomaly, network, timeline, attack distribution (label) | 0.69 s |
| CIC-IDS2017 Friday PortScan (286k) | Destination Port, bytes/packets/duration | anomaly, network, attack distribution (label) | 1.32 s |
| CIC-IDS2017 Monday (530k) | same | anomaly, network | 2.90 s |

None of these benchmark files contain IP addresses or coordinates. The map and source/destination views therefore no longer appear for them; before this change, an empty world map was always shown.

## Bugs found and fixed while testing

- A coordinate column containing text crashed the range check (pandas nullable string → `pd.NA`). Values are now converted through `object`; covered by `test_9_malformed_or_placeholder_coordinates_never_enable_the_map`.

## Files

- **Added:** `src/dataset_profile.py`, `config/column_aliases.json`, `tests/test_dataset_profile.py`
- **Modified:** `dashboard/app.py` (profile at upload; `current_profile`, `dataset_column` and `find_attack_type_column` read the profile), `src/soc_visualizations.py` (`build_geospatial_threats(columns=...)` takes validated columns)
- **Inspected:** `src/data_loader.py`, `src/feature_selector.py`, `src/preprocessor.py`, `src/evaluator.py`, `src/timestamps.py`, `src/mitre/attack_mapper.py`

## Tests

`tests/test_dataset_profile.py::CapabilityProfileTests` has 14 tests: the 12 scenarios from the brief, plus "names alone never classify a column" (a hostname in `src_ip`, a counter in `time`, port 70000) and "aliases are configurable".

## Remaining limitations

- Thresholds (90% valid, 50% filled, 200 categories, ≥ 2 features) are fixed constants in `src/dataset_profile.py`. They are documented there but not user-adjustable in the UI.
- Epoch-number timestamps are not accepted, because the unit can't be confirmed from the data.
- Record-detail fields in the investigation view (duration and forward/backward/total bytes) still use their original alias lookup. They display single values and draw no charts.

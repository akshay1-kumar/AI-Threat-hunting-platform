# AI Threat Hunting Platform

An AI Threat Hunting Platform that uses artificial intelligence and machine learning to identify unusual activity, suspicious patterns, and potential cyber threats in cybersecurity log data. This Streamlit SOC dashboard analyzes uploaded network-flow CSV files with unsupervised anomaly detection, an optional PyTorch autoencoder, a separate supervised evaluation path for recognized binary labels, threat triage and investigation, interactive charts, and report exports.

## What it does

- Upload and inspect a network traffic CSV.
- Run Isolation Forest or train a PyTorch deep autoencoder on the uploaded data.
- Review anomaly scores, ranked events, severity groups, and investigation/remedy guidance.
- Explore interactive charts and a world map when the upload contains supported geographic coordinates.
- Use supervised evaluation only when the label column and values match the project's explicit safe mappings. Unknown labels are not guessed; the app falls back to unsupervised analysis.
- Use the React SOC control-room component embedded in Streamlit for filtering and sorting detected events.
- Get a cross-module **Security Overview** (severity, detection confidence, anomaly trend, ATT&CK technique distribution, threat-intelligence statistics) with a data-coverage panel that explains which sections the uploaded CSV can support.
- Check indicators against threat-intelligence sources, map evidence to MITRE ATT&CK and D3FEND, ask a local AI analyst grounded in the results, and compare detectors on the Model Performance page (sections below).

Workspaces in the sidebar: Threat Dashboard (upload, detection, alerts, traffic analysis, map), Security Overview, Investigate Threats & Remedies, Threat Intelligence, MITRE ATT&CK, MITRE D3FEND, AI Security Analyst, Model Performance, Incident Management, and Reports & Analytics. Severity colours are consistent everywhere: Low blue, Medium yellow, High orange, Critical red.

Uploaded CSV analysis is an offline dataset analysis, not a live telemetry feed. Accuracy is shown only for a labeled held-out evaluation; the anomaly detection prediction rate is the fraction flagged by the selected detector and is not an accuracy score.

## Requirements

- Python 3.12
- Node.js 20.19+ or 22.12+, plus pnpm 9 for rebuilding the React component
- Windows PowerShell examples below; the Python and Streamlit commands also work on macOS/Linux with the usual virtual-environment path changes

## Install and run (Windows PowerShell)

From the project root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

npm install --global pnpm@9
Set-Location dashboard\components\soc_control_room
pnpm install --frozen-lockfile
pnpm run build
Set-Location ..\..\..

python -m streamlit run dashboard\app.py
```

Then open the local URL printed by Streamlit and upload a CSV. The source and built assets for the React component are both included; rebuilding requires the Node dependencies above.

### Runtime limits and security defaults

- **Local only.** The app has no login, so local runs should listen on this machine only. Create the per-user file `%USERPROFILE%\.streamlit\config.toml` (`~/.streamlit/config.toml` on macOS/Linux) with:

  ```toml
  [server]
  address = "localhost"
  maxUploadSize = 500
  ```

  This is kept out of the project's `.streamlit/config.toml` because that file is also used by Streamlit Community Cloud (see *Deploy on the web*). Only expose a local run on a trusted network, and only deliberately: `python -m streamlit run dashboard\app.py --server.address 0.0.0.0`.
- **Uploads:** 500 MB locally with the file above; Streamlit's default 200 MB on Community Cloud (about 1 GB of RAM). Parsing and feature selection need several times the file size in RAM. Every documented benchmark day file fits locally; the 4 GB CIC-IDS2018 Tuesday file does not.
- **Held-out metrics** are reported only when the validation and test partitions each hold at least 5 normal and 5 attack records. The test-set class counts are shown next to the metrics, with a caution when accuracy is 99.5% or higher (for example, CIC-IDS2018 brute-force flows are separable by a single feature such as `Fwd Seg Size Min`).
- **Untrusted values:** dataset text is escaped before it is shown, and every CSV export neutralises spreadsheet formulas (cells starting with `=`, `+`, `-`, `@`).
- **Errors** are shown briefly in the page; full tracebacks go to the terminal running Streamlit (logger `ai_threat_hunting.dashboard`).

## Deploy on the web (Streamlit Community Cloud)

1. Push this repository to GitHub.
2. Sign in at [share.streamlit.io](https://share.streamlit.io) with GitHub and choose **Create app → Deploy a public app from GitHub**. Select the repository, branch `main`, and main file `dashboard/app.py`. Under **Advanced settings** choose Python **3.12**.
3. In **Advanced settings → Secrets**, add keys as top-level entries (Community Cloud exposes them as environment variables). `GROQ_API_KEY` enables the AI Security Analyst on the web (free key from [console.groq.com](https://console.groq.com/keys)); the others are optional threat-intelligence keys:

   ```toml
   GROQ_API_KEY = "..."
   # GROQ_MODEL = "openai/gpt-oss-120b"   # optional; default shown
   OTX_API_KEY = "..."
   ABUSEIPDB_API_KEY = "..."
   VIRUSTOTAL_API_KEY = "..."
   ```
4. After deployment, open the app's **Settings → Sharing** and restrict viewers to the email addresses you invite. The app has no login of its own, so do not leave it public.

Limits on the hosted version:
- Uploads are capped at 200 MB (about 1 GB of RAM). Use sampled benchmark files.
- The **AI Security Analyst** uses Groq on the web (Ollama cannot run there). Answers only start after you turn on **Allow sending evidence to Groq** on the page, because the evidence (IP addresses, record fields, labels, mappings, threat-intelligence results, notes) is sent to Groq. Every request is audit-logged. Without a key, the page offers the evidence-only report draft. The free tier has rate limits; if you hit one, wait a minute.
- Incidents, the threat-intelligence cache, saved runs, and the audit log are stored on the app's disk, which is reset when the app restarts or redeploys. Export what you need.
- Everyone you invite shares the same incidents and audit log.

## Incident management and reports

The **Incident Management** page opens incidents from flagged records (picked records, a severity tier, or all records mapped to an ATT&CK technique; investigations also offer "Open an incident for this record"). Each incident collects the record evidence, associated IOCs (with threat-intelligence verdicts where already checked, otherwise "not checked"), evidence-backed ATT&CK techniques, and D3FEND countermeasures, which become proposed actions.

- Status workflow: Open → Investigating → Contained → Resolved → Closed, with False positive (reason required) and reopening. Severity changes need a justification.
- Actions are approved, rejected, or recorded as completed by an analyst. The platform executes nothing; "completed" means an analyst did it outside the platform.
- Risk is an analyst judgement of likelihood x impact (documented matrix); until assessed, reports say "Not assessed".
- Every change is time-stamped in the incident timeline and written to the audit log. Incidents are stored in `results/incidents/incidents.sqlite3` (override with `INCIDENT_DB_PATH`).
- Exports per incident: HTML (escaped, print-friendly), PDF (rendered with matplotlib, no extra dependency), and JSON. Reports contain the executive summary (or an automatic factual one), incident details, risk assessment, technical evidence, IOCs, ATT&CK, D3FEND, actions with approval state, timeline, notes, and limitations.

The **Reports & Analytics** page summarises incidents by severity, status, and ATT&CK technique, shows the median time to resolve, and exports the incident register as CSV or JSON.

## AI security analyst (local Ollama or hosted Groq)

The **AI Security Analyst** page answers questions about the current detection run, ATT&CK mappings, D3FEND guidance, and threat-intelligence results with a language model. Two providers are supported; when both are available, the page lets you choose:

- **Groq (hosted)**: set `GROQ_API_KEY` (optional `GROQ_MODEL`, default `openai/gpt-oss-120b`; the page lists Groq's available models if that one is retired). This is what the web deployment uses. Evidence is sent only after you turn on the per-session consent switch.
- **Ollama (local)**: runs on your own machine. Install [Ollama](https://ollama.com), then pull a model:

```powershell
ollama pull llama3.1:8b
```

Optional settings: `OLLAMA_MODEL` (default `llama3.1:8b`) and `OLLAMA_HOST` (default `http://127.0.0.1:11434`). Requests go only to a local server unless `OLLAMA_ALLOW_REMOTE=1` is set, so uploaded data stays on the machine.

How answers stay grounded:

- The model sees only evidence items built from this session's results, each with an ID such as `[D3]` that answers must cite. Retrieval uses scikit-learn TF-IDF; no embedding model is downloaded.
- Dataset values, threat-feed text, and analyst notes are untrusted: instruction-like text (for example "ignore previous instructions") is removed before the model sees it, and the page says when that happened.
- Each answer is checked for citations that do not exist, IP addresses, ATT&CK/D3FEND IDs, or record numbers that are not in the evidence, and claims of having taken an action. The analyst has no tools and cannot take actions.
- Every model request is recorded in the audit log (task, model, evidence IDs; not the content).

Without Ollama the page still shows the evidence and offers an evidence-only incident report draft.

## Threat intelligence (optional API keys)

The **Threat Intelligence** page checks IP addresses, domains, URLs, and MD5/SHA-1/SHA-256 hashes against AlienVault OTX, AbuseIPDB, VirusTotal, and a session-local watchlist, and exports results as a STIX 2.1 bundle. Keys are read only from environment variables on the server; set the ones you have before starting Streamlit:

```powershell
$env:OTX_API_KEY = "<your OTX key>"
$env:ABUSEIPDB_API_KEY = "<your AbuseIPDB key>"
$env:VIRUSTOTAL_API_KEY = "<your VirusTotal key>"
python -m streamlit run dashboard\app.py
```

External lookups stay off until you enable **Allow lookups to external services** on the page. Private, reserved, and internal indicators are never sent. Results are cached for 24 hours in `results/threat_intel/cti.sqlite3` (override with `THREAT_INTEL_DB_PATH`), and every request sent to a provider is recorded in `results/audit/audit_log.jsonl` (override with `AUDIT_LOG_PATH`). A missing reputation record is shown as *unknown* and is never treated as malicious.

## Model performance and reproducibility

- **Alert rate:** the Isolation Forest alert rate (contamination) is adjustable on the Threat Dashboard; the default stays at the original 10%.
- **Confidence indicator:** each scored record gets a *reference percentile* (the share of the model's reference traffic that scored at or below it) and a signal-strength band (Very strong ≥ 99.9%, Strong ≥ 99%, Moderate ≥ 95%, otherwise Weak). This is a triage indicator, not a probability of attack.
- **Model Performance page:** shows the confidence distribution, held-out results already run, an Isolation Forest vs autoencoder *agreement* comparison (overlap, Jaccard, Spearman rank correlation; no accuracy without labels), and model selection.
- **Saved runs:** every detection run saves its settings, seeds, reference sampling, features, threshold, dataset SHA-256, and library versions to `models/runs/<run_id>/config.json` (plus autoencoder weights, loaded with PyTorch's weights-only loader). Applying a saved configuration to the same dataset reproduces identical scores. Isolation Forest models are not pickled; they are reproduced by retraining with the recorded settings. Override the folder with `MODEL_RUNS_DIR`.

## MITRE ATT&CK and D3FEND

The **MITRE ATT&CK** page maps flagged records to techniques only when there is evidence: a recognised dataset attack label (rules and confidence levels in `src/mitre/label_mappings.py`) or a documented traffic pattern (port scanning or repeated authentication attempts, which need source IP and destination port columns). An anomaly score alone is never mapped. The page shows the potentially observed techniques, supporting evidence, an interactive matrix, and a timeline when timestamps exist. The **MITRE D3FEND** page lists MITRE's own countermeasure mappings for those techniques with definitions and implementation guidance; when D3FEND has no mapping (for example T1046), the page says so.

The app uses compact extracts in `assets/mitre/` (ATT&CK Enterprise v20.1, D3FEND v1.6.0) with versions and SHA-256 checksums in `assets/mitre/MANIFEST.json`. To refresh them from MITRE (about 61 MB of downloads into the gitignored `assets/mitre/raw/`):

```powershell
python -m scripts.fetch_mitre_data
```

MITRE ATT&CK® and MITRE D3FEND™ content © The MITRE Corporation. ATT&CK is reproduced and distributed with the permission of The MITRE Corporation; D3FEND is released under the MIT License.

## Datasets

The app accepts CSV uploads and has explicit binary label mappings for the benchmark families below. Only the tiny synthetic UI sample is included; benchmark CSVs stay local and must be downloaded from their official sources. Read [dataset/README.md](dataset/README.md) for representative files, download links, label notes, attribution, and local evaluation commands.

| Dataset family | Representative CSV | Included in this repository? |
| --- | --- | --- |
| CIC-IDS2017 | `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | No; download from the official CIC page |
| CSE-CIC-IDS2018 | `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv` | No; download locally and create the 100k evaluation sample |
| UNSW-NB15 | `UNSW_NB15_training-set.csv` | No; download from the official UNSW page |

Dataset use and redistribution terms are separate from the project source. Follow each provider's terms and citations in [dataset/README.md](dataset/README.md).

## Development checks

Run every unit test (no external benchmark CSVs needed) and the React component tests:

```powershell
python -m unittest discover -s tests -t .
node --test tests/test_soc_control_room_sorting.mjs tests/test_soc_control_room_mount.mjs
```

Test runs write run configurations, caches, incidents, and audit entries to a temporary folder (see `tests/__init__.py`), never to `models/` or `results/`. `tests/` also holds script-style checks that print results instead of using `unittest`; discovery imports them without running them. Run one with `python -m tests.test_model_pipeline` (several need the local benchmark CSVs).

`research/` holds the CIC-IDS2018 investigation scripts behind the design decisions (port-zero traffic, feature and port/protocol ablations, threshold tuning). They are not tests and the app does not use them. They also use `src/preprocessor.py`, a one-hot-encoding pipeline kept for those experiments; the dashboard uses `src/feature_selector.py`.

The full CIC-IDS2018 and UNSW-NB15 evaluator commands require their documented local files. For CIC-IDS2018, download the representative flow CSV and generate the evaluator's 100k sample with `python -m research.create_ids2018_sample` first (it refuses to overwrite an existing sample unless you add `--force`):

```powershell
python -u -m tests.test_evaluator
python -u -m tests.test_unsw_evaluator
```

## Project source license

This initial public release does not include a license for the project source code. Public visibility on GitHub does not by itself grant reuse rights. Dataset rights and attribution are documented separately.

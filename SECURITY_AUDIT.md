# Security Audit

Scope: the Streamlit application (`dashboard/`), library code (`src/`), scripts, configuration and dependencies. There is no separate API server and no authentication system. Methods: manual code review; `ruff` with bandit (`S`) and bugbear rules; `pip-audit -r requirements.txt`; `pip check`; live checks of the running server (`netstat`, HTTP); exploit scenarios run against the original and the fixed code.

## Findings and status

| ID | Area | Finding | Severity | Status |
| --- | --- | --- | --- | --- |
| S1 | Network exposure | Server listened on all interfaces (`:::8501`; Streamlit printed LAN and external URLs). The app has **no login**, so anyone on the same network could open it, upload data, and read incidents and the audit log | High | **Fixed**: localhost-only binding for local runs (verified only `127.0.0.1:8599` listens). It now lives in the per-user `~/.streamlit/config.toml` so the repo config stays deployable; on Streamlit Community Cloud, access is restricted to invited viewers |
| S2 | Markdown injection (M3) | CSV values rendered as Markdown could load remote images (IP beacon) or fake links and alerts | Medium | **Fixed**: `escape_markdown` at every site that shows dataset, analyst, or indicator text; exploit reproduced on original, blocked after the fix |
| S3 | CSV / formula injection (M4) | Exports could carry `=`/`+`/`-`/`@` formulas from uploaded data or incident text | Medium | **Fixed**: `csv_export_bytes` on all 5 exports |
| S4 | Information disclosure in errors (M5) | Raw exception text shown in the UI; tracebacks discarded | Low | **Mitigated**: tracebacks now logged server-side. Short messages are still shown because most are actionable validation messages (for example "The CSV file format is invalid.") |
| S5 | Resource exhaustion | 1,024 MB uploads plus a full in-memory copy for hashing | Low | **Fixed**: 500 MB cap; hashing without copying |
| S6 | Dependencies | `pip-audit`: no known vulnerabilities in the pinned requirements. The venv's `setuptools 81.0.0` has `PYSEC-2026-3447` and `GHSA-xmj3-9gf7-h52w` (fixed in 84.1.0); it is a packaging tool, not imported by the app. `torch 2.11.0+cpu` cannot be audited (not on PyPI) | Low | **Open, your action**: `python -m pip install --upgrade "setuptools>=84.1.0"` in the venv. Not done automatically because it changes your environment |
| S8 | Data integrity | Incident ID allocation raced with `INSERT OR REPLACE`, so a new incident could overwrite an existing one (BUG_FIX_REPORT M6) | Medium | **Fixed**: atomic allocation with plain `INSERT` and retry; regression test fails on the original code |
| S9 | Hosted AI provider (added for the web deployment) | Groq receives the retrieved evidence items when the analyst asks a question | Info | **Controlled**: off until the per-session consent switch is on; the key comes only from `GROQ_API_KEY`, never appears in messages, `repr`, or the audit log; HTTPS only; every request audit-logged with the provider; the existing prompt-injection sanitiser and answer verifier apply unchanged |
| S7 | Authentication / authorisation | None implemented; the actor is the OS user (`getpass`) in the audit log and incidents | Info | **Documented**: local single-user tool. Do not host it for several users without adding authentication in front of it |

## Checked and found sound (no change needed)

| Area | Evidence |
| --- | --- |
| Hardcoded credentials | None. Keys come only from environment variables (`OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`). Keys are name-mangled and excluded from `repr`. The audit log refuses credential-like field names. The two bandit hits are false positives (a TF-IDF `token_pattern` regex; a test fixture) |
| Unsafe deserialisation | No `pickle`/`joblib.load`. Isolation Forest models are reproduced, not unpickled. Autoencoder checkpoints use `torch.load(..., weights_only=True)` |
| Command injection | No `subprocess`, `os.system`, `eval`, or `exec` in `src/`, `dashboard/`, or `scripts/` |
| Path traversal | Run IDs validated with `^[0-9]{8}T[0-9]{6}Z-[a-z0-9-]{1,40}$` before any filesystem access. Uploads are parsed in memory and never written to a user-chosen path |
| Raw HTML | Every `unsafe_allow_html` block is a static string, or interpolates escaped (`html.escape`) or fixed-vocabulary values (severity class names). The React component does not use `dangerouslySetInnerHTML` |
| SSRF / data exfiltration | Ollama is limited to loopback unless `OLLAMA_ALLOW_REMOTE=1`; the hosted Groq provider needs explicit per-session consent (S9). Threat-intel lookups are off until enabled on the page. Private, reserved and internal indicators are never sent. Requests have timeouts and bounded retries |
| Prompt injection (AI analyst) | Untrusted text sanitised (`src/genai/safety.py`). Answers verified for unknown citations, invented IPs/IDs, and action claims. The model has no tools |
| Sensitive data in logs | The audit log records indicator values and metadata, not API keys or model prompts. New dashboard logging records exception tracebacks only |
| Debug exposure | No debug flags; default Streamlit error handling |
| Data integrity | The app never writes to `dataset/`. The research sampler now refuses to overwrite its output without `--force` |
| SQL | SQLite access uses parameterised queries (`?` placeholders) in the incident store and threat-intel cache |

## Residual risks
- Anyone who can run the app locally has full access, by design.
- Threat-intel providers were tested with mocked HTTP only. Live calls need your API keys and send indicators to third parties, so they were not exercised in this audit.
- The `setuptools` upgrade (S6) is pending your action.

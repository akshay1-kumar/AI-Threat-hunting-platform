# Final Status

**Overall health: stable.** All 111 Python tests, 6 React tests, and 11 script-style checks pass. The app starts cleanly, serves on localhost only, and completed every page and analysis mode on six real datasets with no exception.

## Readiness

| Use | Ready? | Notes |
| --- | --- | --- |
| Final-year project demo and report, on your own machine | **Yes** | Cite UNSW-NB15 figures with their test-set sizes. Treat the CIC-IDS2018 100% as a dataset artifact (the app now warns about it) |
| Local analyst tool for offline CSV analysis | **Yes** | Single user, localhost |
| Shared or multi-user deployment | **No** | No authentication. Put a login proxy in front first; do not just set `--server.address 0.0.0.0` |
| Live network monitoring | **Not implemented** | Offline CSV analysis, labelled as such in the app |

## What changed
See `CHANGELOG.md`. In short:
- 6 major and 5 minor bugs fixed (including the sampler overwrite guard) (`BUG_FIX_REPORT.md`)
- 5 security issues fixed (S1, S2, S3, S5, S8) and 1 mitigated (S4) (`SECURITY_AUDIT.md`)
- 30 research scripts moved out of `tests/`; no feature removed (`REMOVED_FEATURES.md`)
- 12 new regression tests; the key ones fail on the original code
- Commits: `a3b85ee` (stage 1), then the final stabilization commit

## Remaining issues and recommendations
1. **Upgrade setuptools in the venv** (2 advisories; not used at runtime): `python -m pip install --upgrade "setuptools>=84.1.0"`.
2. **Unsupervised detection misses brute-force and web-attack flows** on CIC datasets. This is a model limitation, not a bug. Possible next steps: compare against the supervised baseline in your report; try per-attack-family feature sets (`research/` already holds ablation scripts).
3. **`dashboard/app.py` is 3,875 lines.** It works and is covered by AppTest, but splitting the Threat Dashboard into `dashboard/views/threat_dashboard.py` would ease maintenance. Not done, because the brief said not to restructure without need.
4. **Severity is relative** (top 5% of flagged rows = Critical). Documented in the UI. An absolute option based on the existing reference-percentile "signal strength" would make severities comparable across uploads.
5. **Not verified live:** threat-intel API lookups, the Ollama analyst, and visual rendering in a browser. Mocked tests pass; a manual pass with your API keys and a local model is recommended before a demo.

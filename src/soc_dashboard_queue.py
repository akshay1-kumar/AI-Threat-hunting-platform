"""Bounded, severity-balanced queues for the interactive SOC dashboard."""

import pandas as pd


SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")


def select_ranked_events_per_severity(
    results: pd.DataFrame, *, per_severity: int = 60
) -> pd.DataFrame:
    """Return a bounded, score-ranked queue with coverage for every threat tier."""
    if not isinstance(results, pd.DataFrame) or results.empty or "severity" not in results:
        return results.iloc[0:0].copy() if isinstance(results, pd.DataFrame) else pd.DataFrame()
    if per_severity < 1:
        raise ValueError("per_severity must be a positive integer")

    selected = []
    normalized_severity = results["severity"].astype("string").str.strip().str.casefold()
    for severity in SEVERITY_ORDER:
        tier = results.loc[normalized_severity == severity.casefold()]
        if "anomaly_score" in tier.columns:
            tier = tier.sort_values(
                "anomaly_score", ascending=False, na_position="last", kind="stable"
            )
        selected.append(tier.head(per_severity))
    nonempty = [tier for tier in selected if not tier.empty]
    return pd.concat(nonempty) if nonempty else results.iloc[0:0].copy()

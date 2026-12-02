"""Model Performance page: confidence, comparison, saved runs, model selection."""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import streamlit as st

from src.model_comparison import MODEL_NAMES, SIGNAL_BANDS, compare_detectors_agreement
from src.run_registry import dashboard_settings, list_runs, load_run_config


SIGNAL_COLORS = {
    "Very strong": "#A855F7", "Strong": "#F97316", "Moderate": "#FACC15",
    "Weak": "#38BDF8", "Not available": "#64748B",
}


def _layout(figure, height=320):
    figure.update_layout(
        height=height, margin={"l": 8, "r": 8, "t": 8, "b": 8},
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#D7E4F5",
    )
    return figure


def _apply_settings(settings: dict, message: str) -> None:
    for key, value in settings.items():
        st.session_state[key] = value
    st.session_state["_soc_next_app_page"] = "Threat Dashboard"
    st.session_state["model_performance_notice"] = message
    st.rerun()


def _current_run(results: pd.DataFrame, info: dict) -> None:
    st.subheader("Current detection run", icon=":material/monitoring:")
    flagged = results.loc[results["prediction"] == -1]
    columns = st.columns(4)
    columns[0].metric("Model", info.get("model_name", "—"))
    columns[1].metric("Scored records", f"{len(results):,}")
    columns[2].metric("Flagged", f"{len(flagged):,}")
    columns[3].metric("Prediction rate", f"{len(flagged) / max(len(results), 1) * 100:.2f}%")
    if info.get("run_id"):
        st.caption(f"Saved configuration: {info['run_id']}")

    if "reference_percentile" not in results or flagged.empty:
        st.info("Run detection again to see the detection-confidence distribution.")
        return
    st.markdown("#### Detection confidence distribution")
    st.caption(
        "Reference percentile = share of the model's reference traffic that scored at or "
        "below the record. Bands: "
        + ", ".join(f"{label} ≥ {cutoff}%" for cutoff, label in SIGNAL_BANDS)
        + ", otherwise Weak. These indicate signal strength for triage; they are not "
        "probabilities of attack."
    )
    counts = flagged["signal_strength"].value_counts()
    band_columns = st.columns(len(SIGNAL_COLORS) - 1)
    for column, label in zip(band_columns, ["Very strong", "Strong", "Moderate", "Weak"]):
        column.metric(label, f"{int(counts.get(label, 0)):,}")
    figure = px.histogram(
        flagged, x="reference_percentile", color="signal_strength", nbins=40,
        color_discrete_map=SIGNAL_COLORS,
        category_orders={"signal_strength": list(SIGNAL_COLORS)},
        labels={"reference_percentile": "Reference percentile of flagged records (%)",
                "signal_strength": "Signal strength"},
    )
    st.plotly_chart(_layout(figure), width="stretch", key="model_confidence_distribution")


def _heldout_results() -> None:
    supervised = st.session_state.get("supervised_evaluation")
    torch_evaluation = st.session_state.get("torch_evaluation")
    if not supervised and not torch_evaluation:
        return
    st.subheader("Held-out evaluations already run", icon=":material/science:")
    rows = []
    for name, result in (
        ("ExtraTrees (supervised)", supervised),
        ("PyTorch autoencoder (validation-tuned)", torch_evaluation),
    ):
        if not result:
            continue
        metrics = result["metrics"]
        rows.append({
            "model": name,
            "test records": result.get("testing_records"),
            **{label: metrics.get(key) for key, label in (
                ("accuracy", "accuracy"), ("balanced_accuracy", "balanced accuracy"),
                ("precision", "precision"), ("recall", "recall"), ("f1_score", "F1"),
                ("false_positive_rate", "false-positive rate"),
            )},
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.caption(
        "These come from the separate evaluation modes on the Threat Dashboard. A supervised "
        "classifier and an unsupervised detector solve different problems, so these rows "
        "should not be read as a ranking. Missing values mean the metric was not computed."
    )


def _agreement(context: dict) -> None:
    st.subheader("Isolation Forest vs autoencoder · agreement", icon=":material/compare_arrows:")
    st.caption(
        "Trains both detectors on the same reference rows and scores every uploaded record. "
        "Without labels this measures agreement, not accuracy: neither model can be called "
        "more accurate from this view."
    )
    controls = st.columns(3)
    contamination = controls[0].select_slider(
        "Isolation Forest alert rate", options=[0.01, 0.02, 0.05, 0.10, 0.15, 0.20], value=0.10,
        format_func=lambda value: f"{value:.0%}", key="agreement_contamination",
    )
    percentile = controls[1].slider(
        "Autoencoder reference percentile", 90.0, 99.9, 99.0, 0.5, key="agreement_percentile",
    )
    epochs = controls[2].slider("Autoencoder epochs", 5, 40, 12, 5, key="agreement_epochs")
    if st.button("Compare detectors", key="run_model_agreement", icon=":material/play_arrow:"):
        progress = st.progress(0.0, text="Starting comparison…")
        result = compare_detectors_agreement(
            context["features"], context["reference_features"],
            contamination=contamination, autoencoder_percentile=percentile,
            autoencoder_max_epochs=epochs,
            progress_callback=lambda fraction, message: progress.progress(min(fraction, 1.0), text=message),
        )
        progress.empty()
        st.session_state["model_agreement"] = result

    result = st.session_state.get("model_agreement")
    if not result:
        return
    if not result.get("available"):
        st.warning(result.get("reason", "Comparison unavailable."))
        return
    metrics = st.columns(4)
    metrics[0].metric("Flagged by both", f"{result['both_flagged']:,}")
    metrics[1].metric("Isolation Forest only", f"{result['only_isolation_forest']:,}")
    metrics[2].metric("Autoencoder only", f"{result['only_autoencoder']:,}")
    metrics[3].metric("Jaccard overlap", f"{result['jaccard']:.3f}")
    st.caption(
        f"Spearman rank correlation of scores: {result['spearman_rank_correlation']:.3f} · "
        f"top-{result['top_k']} overlap: {result['top_k_overlap']} records · "
        f"flagged totals: Isolation Forest {result['flagged'][MODEL_NAMES[0]]:,}, "
        f"autoencoder {result['flagged'][MODEL_NAMES[1]]:,}. Records flagged by both detectors "
        "are a reasonable starting point for review; agreement is not confirmation."
    )
    figure = px.bar(
        pd.DataFrame({
            "group": ["Both", "Isolation Forest only", "Autoencoder only"],
            "records": [result["both_flagged"], result["only_isolation_forest"], result["only_autoencoder"]],
        }),
        x="group", y="records", color="group",
        color_discrete_sequence=["#A855F7", "#39D5FF", "#F97316"],
        labels={"group": "Flagged by", "records": "Records"},
    )
    figure.update_layout(showlegend=False)
    st.plotly_chart(_layout(figure, 280), width="stretch", key="model_agreement_chart")


def _saved_runs(current_sha: str | None) -> None:
    st.subheader("Saved run configurations", icon=":material/history:")
    st.caption(
        "Every detection run saves its model settings, seeds, reference sampling, features, "
        "threshold, dataset SHA-256, and library versions under models/runs/. Applying a "
        "configuration to the same dataset reproduces the run."
    )
    runs = list_runs()
    if not runs:
        st.info("No saved runs yet. Start a detection run on the Threat Dashboard.")
        return
    table = pd.DataFrame([{
        "run_id": run["run_id"],
        "created_at": run.get("created_at"),
        "model": run.get("model"),
        "dataset": (run.get("dataset") or {}).get("name"),
        "same dataset": (
            "Yes" if current_sha and (run.get("dataset") or {}).get("sha256") == current_sha
            else "No" if current_sha else "—"
        ),
        "flagged": (run.get("results") or {}).get("flagged"),
        "prediction rate": (run.get("results") or {}).get("prediction_rate"),
    } for run in runs])
    st.dataframe(table, hide_index=True, width="stretch", height=240)
    run_id = st.selectbox("Inspect a run", table["run_id"].tolist(), key="model_saved_run")
    config = load_run_config(run_id)
    with st.expander("Configuration", expanded=False):
        st.json(config)
    actions = st.columns(2)
    actions[0].download_button(
        "Download configuration", json.dumps(config, indent=2).encode("utf-8"),
        file_name=f"{run_id}.json", mime="application/json", key="download_run_config",
    )
    if actions[1].button("Apply these settings on the Threat Dashboard", key="apply_run_config"):
        dataset_sha = (config.get("dataset") or {}).get("sha256")
        note = (
            f"Settings from {run_id} applied. Start Threat Detection to reproduce the run."
            if dataset_sha and dataset_sha == current_sha else
            f"Settings from {run_id} applied, but the current upload is a different dataset, "
            "so results will differ from the saved run."
        )
        _apply_settings(dashboard_settings(config), note)


def render_model_performance_page(context: dict | None) -> None:
    st.markdown('<div id="soc-model-performance-page"></div>', unsafe_allow_html=True)
    st.title("Model performance", icon=":material/insights:")
    st.caption(
        "Compare detectors on equal terms, check how strong each detection signal is, and "
        "reproduce earlier runs. No model is described as more accurate without measured evidence."
    )

    if context is None:
        st.info("Upload a CSV and run threat detection on the Threat Dashboard to see run metrics.")
    else:
        _current_run(context["results"], context["info"])
        st.markdown("#### Model selection")
        choice_columns = st.columns(len(MODEL_NAMES))
        for column, name in zip(choice_columns, MODEL_NAMES):
            if column.button(f"Use {name} for the next run", key=f"select_model_{name}"):
                _apply_settings(
                    {"detection_model_choice": name},
                    f"{name} selected. Start Threat Detection to run it.",
                )
        _heldout_results()
        _agreement(context)
    _saved_runs(st.session_state.get("dataset_sha256"))

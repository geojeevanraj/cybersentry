"""M3 Evaluation harness: compare Rules, Behavioral Baselines, Unsupervised GRU
Sequence Model, and Calibrated Fusion under the identical 1% triage budget.
"""
from __future__ import annotations

import json
import joblib
import mlflow
import pandas as pd

from .config import ARTIFACTS, CONFIGS, MLFLOW_URI, PROCESSED, REPORTS, load_cfg
from .evaluate import block
from .features import build_features
from .fusion import layer_scores, load_sequence_scorer
from .tracking import flatten


def main():
    cfg = load_cfg(CONFIGS / "m3.yaml")
    budget = cfg["triage_budget"]
    run_id = json.loads((ARTIFACTS / "m3_last_run.json").read_text())["run_id"]

    baselines = joblib.load(ARTIFACTS / "baselines.joblib")
    seq_scorer = load_sequence_scorer()
    fusion = joblib.load(ARTIFACTS / "m3_fusion.joblib")

    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    scen = pd.read_parquet(PROCESSED / "scenarios.parquet")
    te = df[df.split == "test"].reset_index(drop=True)
    scen_te = scen[scen.event_id.isin(te.event_id)]

    X_te = layer_scores(te, baselines, seq_scorer)
    fused_te = fusion.predict_proba(X_te)[:, 1]

    m_rules = block(te, X_te["rule_score"].to_numpy(), scen_te, budget)
    m_base = block(te, X_te["baseline_score"].to_numpy(), scen_te, budget)
    m_seq = block(te, X_te["sequence_score"].to_numpy(), scen_te, budget)
    m_fused = block(te, fused_te, scen_te, budget)

    n_scen = int(scen_te.scenario.nunique())
    report = {
        "run_id": run_id,
        "test_events": int(len(te)),
        "test_scenarios": n_scen,
        "rules": m_rules,
        "baseline": m_base,
        "sequence": m_seq,
        "fused": m_fused,
        "derived": {
            "sequence_vs_rules_pr_auc_lift": (
                (m_seq["pr_auc"] - m_rules["pr_auc"]) / max(m_rules["pr_auc"], 1e-6)
            ),
            "fused_vs_rules_pr_auc_lift": (
                (m_fused["pr_auc"] - m_rules["pr_auc"]) / max(m_rules["pr_auc"], 1e-6)
            ),
            "fused_precision_gain_vs_rules": (
                m_fused["precision_at_budget"] - m_rules["precision_at_budget"]
            ),
        },
    }

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "eval_m3.json").write_text(json.dumps(report, indent=2, default=float))

    mlflow.set_tracking_uri(MLFLOW_URI)
    with mlflow.start_run(run_id=run_id):
        mlflow.log_metrics({f"test.{k}": v for k, v in flatten(report).items()})
        mlflow.log_artifact(str(REPORTS / "eval_m3.json"), "evaluation")

    print(
        f"GRU seq pr_auc={m_seq['pr_auc']:.3f} vs rules={m_rules['pr_auc']:.3f} | "
        f"Fused T1110={m_fused.get('coverage_T1110', 0):.2f} "
        f"T1021={m_fused.get('coverage_T1021', 0):.2f} "
        f"prec@1%={m_fused['precision_at_budget']:.2f}"
    )


if __name__ == "__main__":
    main()

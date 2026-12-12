"""Calibrated 3-layer score fusion (FR-8).

Fuses the three M3 detection layers — Sigma-style RuleEngine, per-entity
BehavioralBaselines (self + peer deviation), and unsupervised GRU SequenceScorer —
using logistic-regression + isotonic calibration fit strictly on the validation
window, and logs the fused model bundle to MLflow.
"""
from __future__ import annotations

import json
import joblib
import mlflow
import numpy as np
import pandas as pd
import torch
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

from .baseline import RuleEngine
from .baselines import BehavioralBaselines
from .config import ARTIFACTS, CONFIGS, MLFLOW_URI, PROCESSED, SEED, load_cfg
from .features import build_features
from .sequence import NextEventGRU, SequenceScorer


def load_sequence_scorer() -> SequenceScorer:
    ckpt = torch.load(ARTIFACTS / "gru_sequence.pt", map_location="cpu", weights_only=False)
    scorer = SequenceScorer(**ckpt["params"])
    scorer.user_vocab = ckpt["user_vocab"]
    scorer.comp_vocab = ckpt["comp_vocab"]
    scorer.unk_comp = ckpt["unk_comp"]
    scorer.nll_scale = ckpt["nll_scale"]
    scorer.model = NextEventGRU(
        n_users=len(scorer.user_vocab),
        n_comps=len(scorer.comp_vocab),
        emb_dim=scorer.emb_dim,
        hidden_dim=scorer.hidden_dim,
    )
    scorer.model.load_state_dict(ckpt["state_dict"])
    scorer.model.eval()
    return scorer


def layer_scores(df: pd.DataFrame, baselines: BehavioralBaselines,
                 seq_scorer: SequenceScorer) -> pd.DataFrame:
    """Compute rule, behavioral baseline, and GRU sequence scores for df."""
    rule_s = RuleEngine().predict_proba(df)[:, 1]
    base_df = baselines.score_frame(df)
    seq_df = seq_scorer.predict_scores(df)
    return pd.DataFrame({
        "rule_score": rule_s,
        "baseline_score": base_df["baseline_score"].to_numpy(),
        "sequence_score": seq_df["sequence_score"].to_numpy(),
    }, index=df.index)


class CalibratedFusion:
    """Calibrated linear (Platt) fusion over [rule, baseline, sequence] scores."""

    def __init__(self):
        self.lr = LogisticRegression(class_weight="balanced", random_state=SEED)
        self.platt = LogisticRegression(random_state=SEED)

    def fit(self, X: pd.DataFrame, y: np.ndarray) -> "CalibratedFusion":
        cols = ["rule_score", "baseline_score", "sequence_score"]
        self.lr.fit(X[cols].to_numpy(), y)
        raw = self.lr.decision_function(X[cols].to_numpy()).reshape(-1, 1)
        self.platt.fit(raw, y)
        return self

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        cols = ["rule_score", "baseline_score", "sequence_score"]
        raw = self.lr.decision_function(X[cols].to_numpy()).reshape(-1, 1)
        return self.platt.predict_proba(raw)


def main():
    cfg = load_cfg(CONFIGS / "m3.yaml")
    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    va = df[df.split == "val"].reset_index(drop=True)

    baselines: BehavioralBaselines = joblib.load(ARTIFACTS / "baselines.joblib")
    seq_scorer = load_sequence_scorer()

    X_va = layer_scores(va, baselines, seq_scorer)
    y_va = va.malicious.to_numpy().astype(int)

    from cybersentry.fusion import CalibratedFusion as _CF
    fusion = _CF().fit(X_va, y_va)
    fused_va = fusion.predict_proba(X_va)[:, 1]

    metrics = {
        "val_rule_pr_auc": float(average_precision_score(y_va, X_va["rule_score"])),
        "val_baseline_pr_auc": float(average_precision_score(y_va, X_va["baseline_score"])),
        "val_sequence_pr_auc": float(average_precision_score(y_va, X_va["sequence_score"])),
        "val_fused_pr_auc": float(average_precision_score(y_va, fused_va)),
    }

    mlflow.set_tracking_uri(MLFLOW_URI)
    mlflow.set_experiment(cfg["experiment"])
    with mlflow.start_run(run_name=cfg.get("run_name", "m3-gru-fusion")) as r:
        mlflow.log_params({
            "gru.epochs": cfg["gru"]["epochs"],
            "gru.hidden_dim": cfg["gru"]["hidden_dim"],
            "baselines.k": baselines.best_k,
            "baselines.silhouette": round(baselines.best_silhouette, 4),
            "fusion.weights": json.dumps([round(float(w), 4) for w in fusion.lr.coef_[0]]),
        })
        mlflow.log_metrics(metrics)
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        joblib.dump(fusion, ARTIFACTS / "m3_fusion.joblib")
        mlflow.sklearn.log_model(fusion, "model")
        mlflow.log_artifact(str(ARTIFACTS / "m3_fusion.joblib"), "bundle")
        mlflow.log_artifact(str(ARTIFACTS / "baselines.joblib"), "bundle")
        mlflow.log_artifact(str(ARTIFACTS / "gru_sequence.pt"), "bundle")
        (ARTIFACTS / "m3_last_run.json").write_text(json.dumps({"run_id": r.info.run_id}))
        metrics["run_id"] = r.info.run_id

    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()

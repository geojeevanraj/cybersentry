"""M3 Writeback: score the test window with the promoted cybersentry-fusion-risk
champion, record per-layer (rule, baseline, sequence, fused) scores in
m3_layer_scores, and update auth_events.fused_score / fusion_version.
"""
from __future__ import annotations

import json
import joblib
import mlflow
import numpy as np
import pandas as pd
from mlflow.tracking import MlflowClient

from .config import ARTIFACTS, CONFIGS, MLFLOW_URI, PROCESSED, load_cfg
from .evaluate import budget_mask
from .features import build_features
from .fusion import layer_scores, load_sequence_scorer
from .promote_m3 import M3_MODEL_NAME
from . import db

ENTITY = "CS-E-{}"

UPSERT_M3 = """
INSERT INTO m3_layer_scores (event_ref, rule_score, baseline_score, sequence_score, fused_score, model_version)
VALUES (:ref, :rule, :base, :seq, :fused, :ver)
ON CONFLICT (event_ref) DO UPDATE
SET rule_score = EXCLUDED.rule_score,
    baseline_score = EXCLUDED.baseline_score,
    sequence_score = EXCLUDED.sequence_score,
    fused_score = EXCLUDED.fused_score,
    model_version = EXCLUDED.model_version,
    created_at = now()
"""

FILL_AUTH_M3 = """
UPDATE auth_events e
SET fused_score = m.fused_score,
    fusion_version = m.model_version
FROM m3_layer_scores m
WHERE m.model_version = :ver AND e.event_ref = m.event_ref
"""


def champion_m3() -> tuple[str, str]:
    mlflow.set_tracking_uri(MLFLOW_URI)
    mv = MlflowClient().get_model_version_by_alias(M3_MODEL_NAME, "champion")
    return f"{M3_MODEL_NAME}:v{mv.version}", mv.run_id


def main():
    cfg = load_cfg(CONFIGS / "m3.yaml")
    label, run_id = champion_m3()
    mlflow.set_tracking_uri(MLFLOW_URI)

    baselines = joblib.load(ARTIFACTS / "baselines.joblib")
    seq_scorer = load_sequence_scorer()
    fusion = joblib.load(mlflow.artifacts.download_artifacts(
        run_id=run_id, artifact_path="bundle/m3_fusion.joblib"))

    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    te = df[df.split == "test"].reset_index(drop=True)
    X_te = layer_scores(te, baselines, seq_scorer)
    fused = fusion.predict_proba(X_te)[:, 1]
    flagged = budget_mask(fused, cfg["triage_budget"])

    rows = []
    for eid, r, b, s, f in zip(
        te["event_id"], X_te["rule_score"], X_te["baseline_score"], X_te["sequence_score"], fused
    ):
        rows.append({
            "ref": ENTITY.format(int(eid)),
            "rule": float(r),
            "base": float(b),
            "seq": float(s),
            "fused": float(f),
            "ver": label,
        })

    from sqlalchemy import text
    with db.engine().begin() as cx:
        for i in range(0, len(rows), 1000):
            cx.execute(text(UPSERT_M3), rows[i:i + 1000])
    filled = db.run_sql(FILL_AUTH_M3, ver=label)
    print(f"{len(rows)} M3 layer scores stored as {label}; {filled} auth_events updated; {int(flagged.sum())} flagged")


if __name__ == "__main__":
    main()

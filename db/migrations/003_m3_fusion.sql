-- M3: store per-layer (rule, baseline, sequence) and fused scores for auditability.
ALTER TABLE auth_events
    ADD COLUMN IF NOT EXISTS fused_score DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS fusion_version TEXT;

CREATE TABLE IF NOT EXISTS m3_layer_scores (
    event_ref       TEXT PRIMARY KEY,
    rule_score      DOUBLE PRECISION NOT NULL,
    baseline_score  DOUBLE PRECISION NOT NULL,
    sequence_score  DOUBLE PRECISION NOT NULL,
    fused_score     DOUBLE PRECISION NOT NULL,
    model_version   TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

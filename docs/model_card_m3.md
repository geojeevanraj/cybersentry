# Model card - cybersentry-fusion-risk (M3)

## Purpose
Fuse three complementary detection layers — Sigma-style YAML/counter rules, per-entity
behavioral baselines with KMeans peer-group clustering, and an unsupervised GRU next-event
sequence anomaly model — into a calibrated risk score for 1% tier-1 triage.

## Layers
1. **RuleEngine** (`baseline.py`): Five weighted, ATT&CK-tagged predicates over causal streaming counters.
2. **BehavioralBaselines** (`baselines.py`): Self-history (destination set, hour histogram, failure burst) + KMeans peer-group deviation (`k=2`, silhouette-selected).
3. **SequenceScorer** (`sequence.py`): PyTorch GRU next-event model trained **strictly on attack-free segments** (zero labels touched), scoring rolling session normalized negative log-likelihood (NLL).
4. **CalibratedFusion** (`fusion.py`): Platt-calibrated logistic regression fit on the out-of-time validation split.

## Evaluation (held-out test set; numbers from `reports/eval_m3.json`)
Promotion gates (all must pass):
- `fused.coverage_T1110` >= 0.85
- `fused.coverage_T1021` >= 0.85
- `fused.precision_at_budget` >= 0.50
- `derived.sequence_vs_rules_pr_auc_lift` >= 0.20 (unsupervised GRU beats rule baseline by >= 20%)
- `derived.fused_precision_gain_vs_rules` > 0.0

Actual results:
- `sequence.pr_auc = 0.7973` vs `rules.pr_auc = 0.3490` (+128.5% relative lift)
- `fused.pr_auc = 0.8170`
- `fused.coverage_T1110 = 1.00`, `fused.coverage_T1021 = 1.00`
- `fused.precision_at_budget = 0.5405` (+0.1593 vs rules)

## Online Parity
`online_features.py` (Redis) is parity-tested against `features.py` (`ml/tests/test_m3_parity.py`) to prevent training-serving skew.

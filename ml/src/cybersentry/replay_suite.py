"""M4 Replay Suite & Story Coverage Report.

Replays the held-out test stream through the M3 fused detector at the 1% triage
budget, correlates raw alerts into kill-chain stories via Union-Find entity
linkage, enriches stories with local threat intel, persists them to PostgreSQL,
and writes reports/coverage_m4.json.
"""
from __future__ import annotations

import json
import sys
import joblib
import numpy as np
import pandas as pd
from sqlalchemy import text

from .baseline import RuleEngine
from .config import ARTIFACTS, CONFIGS, PROCESSED, REPORTS, ROOT, load_cfg
from .evaluate import budget_mask
from .features import build_features
from .fusion import layer_scores, load_sequence_scorer
from .intel import enrich_entities, load_intel, seed_intel
from . import db

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from libs.sentry_domain.stories import AlertCandidate, correlate_alerts, score_story  # noqa: E402


UPSERT_STORY = """
INSERT INTO stories (story_key, title, severity, phase_map, techniques, entities, intel_hits, alert_count, status)
VALUES (:story_key, :title, :severity, CAST(:phase_map AS JSONB), :techniques, :entities, CAST(:intel_hits AS JSONB), :alert_count, 'new')
ON CONFLICT (story_key) DO UPDATE
SET title = EXCLUDED.title,
    severity = EXCLUDED.severity,
    phase_map = EXCLUDED.phase_map,
    techniques = EXCLUDED.techniques,
    entities = EXCLUDED.entities,
    intel_hits = EXCLUDED.intel_hits,
    alert_count = EXCLUDED.alert_count
RETURNING id
"""

UPSERT_STORY_ALERT = """
INSERT INTO story_alerts (story_id, event_ref, step, src_user, src_comp, dst_comp, score, techniques, rules)
VALUES (:story_id, :event_ref, :step, :src_user, :src_comp, :dst_comp, :score, :techniques, :rules)
ON CONFLICT (story_id, event_ref) DO UPDATE
SET score = EXCLUDED.score,
    rules = EXCLUDED.rules
"""


def main():
    cfg = load_cfg(CONFIGS / "m3.yaml")
    budget = cfg["triage_budget"]

    seed_intel()
    intel_feed = load_intel()

    baselines = joblib.load(ARTIFACTS / "baselines.joblib")
    seq_scorer = load_sequence_scorer()
    fusion = joblib.load(ARTIFACTS / "m3_fusion.joblib")

    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    scen = pd.read_parquet(PROCESSED / "scenarios.parquet")
    te = df[df.split == "test"].reset_index(drop=True)
    scen_te = scen[scen.event_id.isin(te.event_id)]

    X_te = layer_scores(te, baselines, seq_scorer)
    fused = fusion.predict_proba(X_te)[:, 1]
    flagged = budget_mask(fused, budget)
    rules_df = RuleEngine.fired(te)
    rule_names = np.array(rules_df.columns)

    candidates: list[AlertCandidate] = []
    flagged_idxs = np.where(flagged)[0]
    for idx in flagged_idxs:
        row = te.iloc[idx]
        fired_rules = tuple(rule_names[rules_df.iloc[idx].to_numpy()].tolist())
        candidates.append(AlertCandidate(
            event_ref=f"CS-E-{int(row['event_id'])}",
            step=int(row["step"]),
            src_user=str(row["src_user"]),
            src_comp=str(row["src_comp"]),
            dst_comp=str(row["dst_comp"]),
            score=float(fused[idx]),
            rules=fired_rules,
        ))

    stories = correlate_alerts(candidates, window_steps=24)

    # Enrich and persist to PostgreSQL
    enriched_count = 0
    with db.engine().begin() as cx:
        cx.execute(text("TRUNCATE TABLE stories CASCADE"))
        for st in stories:
            hits = enrich_entities(st.entities, intel_feed)
            if hits:
                enriched_count += 1
            sev = score_story(list(st.alerts), st.phase_map, intel_hits=len(hits))
            sid = cx.execute(text(UPSERT_STORY), {
                "story_key": st.story_key,
                "title": st.title,
                "severity": sev,
                "phase_map": json.dumps(st.phase_map),
                "techniques": list(st.techniques),
                "entities": list(st.entities),
                "intel_hits": json.dumps(hits),
                "alert_count": len(st.alerts),
            }).scalar()

            for al in st.alerts:
                cx.execute(text(UPSERT_STORY_ALERT), {
                    "story_id": sid,
                    "event_ref": al.event_ref,
                    "step": al.step,
                    "src_user": al.src_user,
                    "src_comp": al.src_comp,
                    "dst_comp": al.dst_comp,
                    "score": al.score,
                    "techniques": list(al.techniques),
                    "rules": list(al.rules),
                })

    # Coverage per technique + noise reduction
    flagged_refs = {a.event_ref for st in stories for a in st.alerts}
    scen_map = scen_te.assign(ref=scen_te["event_id"].map(lambda x: f"CS-E-{int(x)}"))
    hit_scens = set(scen_map.loc[scen_map["ref"].isin(flagged_refs), "scenario"])

    cov = {}
    for tech, grp in scen_map.groupby("technique"):
        total = grp["scenario"].nunique()
        cov[f"coverage_{tech}"] = len(set(grp["scenario"]) & hit_scens) / max(total, 1)

    raw_alerts = len(candidates)
    n_stories = len(stories)
    noise_reduction = (1.0 - n_stories / max(raw_alerts, 1)) * 100.0

    report = {
        "raw_alerts": raw_alerts,
        "stories_created": n_stories,
        "noise_reduction_pct": round(noise_reduction, 2),
        "intel_enriched_stories": enriched_count,
        "scenarios_total": int(scen_map["scenario"].nunique()),
        "scenarios_detected": len(hit_scens),
        **cov,
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "coverage_m4.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

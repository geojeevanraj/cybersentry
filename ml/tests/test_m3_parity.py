"""Parity tests between offline batch features (features.py) and
Redis streaming features (online_features.py).
"""
import fakeredis
import pandas as pd
from cybersentry.split import simulate
from cybersentry.features import build_features, feature_columns
from cybersentry.online_features import RedisFeatureStore


def test_redis_online_features_match_offline_exactly():
    cfg = {"n_users": 25, "n_comps": 20, "n_steps": 120, "n_scenarios": 4}
    df, _ = simulate(cfg, seed=99)

    offline = build_features(df)
    cols = feature_columns(offline)

    r = fakeredis.FakeRedis(decode_responses=True)
    store = RedisFeatureStore(client=r, prefix="test_parity")
    online = store.transform_stream(df)

    # Match dtypes on integer/float columns and verify exact numeric equality
    for c in cols:
        pd.testing.assert_series_equal(
            offline[c].astype(float).reset_index(drop=True),
            online[c].astype(float).reset_index(drop=True),
            check_names=True,
        )

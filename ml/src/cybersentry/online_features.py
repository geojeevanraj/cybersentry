"""Redis online feature layer (FR-4).

Maintains the exact same 13 causal per-entity behavioural counters as
`cybersentry.features.build_features` using atomic Redis counters and
bounded lists, guaranteeing zero training-serving skew.
"""
from __future__ import annotations

import os
import pandas as pd
import redis
from .features import AUTH_CODES, feature_columns


class RedisFeatureStore:
    """Streaming per-entity feature store backed by Redis (or FakeRedis)."""

    def __init__(self, client: redis.Redis | None = None, prefix: str = "cs"):
        if client is None:
            url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
            client = redis.Redis.from_url(url, decode_responses=True)
        self.r = client
        self.prefix = prefix

    def _k(self, *parts: str) -> str:
        return ":".join((self.prefix, *parts))

    def process_event(self, event: dict) -> dict[str, float | int]:
        """Update Redis state for one auth event and return its 13 causal features."""
        su = str(event["src_user"])
        sc = str(event["src_comp"])
        dc = str(event["dst_comp"])
        step = int(event["step"])
        is_fail = 1 if event["outcome"] == "fail" else 0
        auth_c = AUTH_CODES[str(event["auth_type"])]
        hour = step % 24
        off_hours = 1 if (hour < 6 or hour > 20) else 0

        # First pipeline: counters and pair novelty
        p1 = self.r.pipeline()
        p1.incr(self._k("u", su, "events"))
        p1.incrby(self._k("u", su, "fails"), is_fail)
        p1.incr(self._k("pair", f"{su}>{dc}"))
        p1.incr(self._k("src", f"{su}>{sc}"))
        u_ev_new, u_fail_new, pair_new, src_new = p1.execute()

        user_prior_events = int(u_ev_new) - 1
        user_prior_fails = int(u_fail_new) - is_fail
        pair_prior = int(pair_new) - 1
        new_dst = 1 if pair_prior == 0 else 0
        src_comp_new_for_user = 1 if int(src_new) == 1 else 0

        # Second pipeline: bounded rolling windows (newest at index 0)
        k_ufail = self._k("u", su, "fail_win")
        k_unew = self._k("u", su, "new_win")
        k_dfail = self._k("d", dc, "fail_win")

        p2 = self.r.pipeline()
        p2.lpush(k_ufail, is_fail)
        p2.ltrim(k_ufail, 0, 9)
        p2.lrange(k_ufail, 0, 9)

        p2.lpush(k_unew, new_dst)
        p2.ltrim(k_unew, 0, 19)
        p2.lrange(k_unew, 0, 19)

        p2.lpush(k_dfail, is_fail)
        p2.ltrim(k_dfail, 0, 19)
        p2.lrange(k_dfail, 0, 19)
        res = p2.execute()

        ufail_vals = [int(x) for x in res[2]]
        unew_vals = [int(x) for x in res[5]]
        dfail_vals = [int(x) for x in res[8]]

        return {
            "is_fail": is_fail,
            "user_prior_events": user_prior_events,
            "user_prior_fails": user_prior_fails,
            "user_fails_last10": float(sum(ufail_vals)),
            "pair_prior": pair_prior,
            "new_dst": new_dst,
            "novel_dst_last20": float(sum(unew_vals)),
            "novel_dst_last5": float(sum(unew_vals[:5])),
            "dst_fails_last20": float(sum(dfail_vals)),
            "src_comp_new_for_user": src_comp_new_for_user,
            "hour": hour,
            "off_hours": off_hours,
            "auth_c": auth_c,
        }

    def transform_stream(self, df: pd.DataFrame) -> pd.DataFrame:
        """Process a DataFrame in causal order and return the feature columns."""
        ordered = df.sort_values(["step", "event_id"], kind="stable").reset_index(drop=True)
        rows = [self.process_event(r) for r in ordered.to_dict("records")]
        cols = feature_columns(ordered)
        return pd.DataFrame(rows)[cols]

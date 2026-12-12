"""Behavioral baselines & peer-group clustering (FR-6).

Learns per-entity profiles (hour-of-day histogram, typical destination set,
baseline failure and novelty rates) over the training window, clusters entities
into peer groups via k-means with silhouette-based k selection, and scores each
event against both self-history and peer-group expectations.
"""
from __future__ import annotations

import json
import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.metrics import average_precision_score, silhouette_score
from sklearn.preprocessing import StandardScaler

from .config import ARTIFACTS, PROCESSED, SEED, load_cfg
from .features import build_features


PROFILE_COLS = [
    "fail_rate",
    "off_hours_rate",
    "novel_dst_rate",
    "mean_hour",
    "std_hour",
    "n_unique_dst",
    "log_events",
]


def _entity_vectors(tr: pd.DataFrame) -> pd.DataFrame:
    """Compute per-user behavior vectors from training events."""
    g = tr.groupby("src_user")
    vec = pd.DataFrame({
        "fail_rate": g["is_fail"].mean(),
        "off_hours_rate": g["off_hours"].mean(),
        "novel_dst_rate": g["new_dst"].mean(),
        "mean_hour": g["hour"].mean(),
        "std_hour": g["hour"].std().fillna(0.0),
        "n_unique_dst": g["dst_comp"].nunique(),
        "log_events": np.log1p(g.size()),
    })
    return vec[PROFILE_COLS].fillna(0.0)


class BehavioralBaselines:
    """Per-entity profiles + KMeans peer clustering + self/peer deviation scorer."""

    def __init__(self, k_range: tuple[int, int] = (2, 7)):
        self.k_range = k_range
        self.scaler = StandardScaler()
        self.kmeans: KMeans | None = None
        self.best_k: int = 2
        self.best_silhouette: float = 0.0
        self.user_cluster: dict[str, int] = {}
        self.user_dsts: dict[str, set[str]] = {}
        self.user_hours: dict[str, np.ndarray] = {}
        self.user_fail_rate: dict[str, float] = {}
        self.cluster_dsts: dict[int, set[str]] = {}
        self.cluster_hours: dict[int, np.ndarray] = {}
        self.cluster_fail_rate: dict[int, float] = {}
        self.global_fail_rate: float = 0.02

    def fit(self, tr: pd.DataFrame) -> "BehavioralBaselines":
        """Fit entity profiles and select optimal peer-cluster count k."""
        # Use attack-free training events when available so baselines reflect normal behaviour
        clean = tr[~tr["malicious"]] if "malicious" in tr.columns else tr
        if len(clean) == 0:
            clean = tr

        vecs = _entity_vectors(clean)
        X = self.scaler.fit_transform(vecs.values)

        lo, hi = self.k_range
        hi = min(hi, len(vecs) - 1)
        best_score = -1.0
        best_km = None
        best_k = lo
        for k in range(lo, hi + 1):
            km = KMeans(n_clusters=k, n_init=10, random_state=SEED)
            labels = km.fit_predict(X)
            if len(set(labels)) < 2:
                continue
            sc = float(silhouette_score(X, labels))
            if sc > best_score:
                best_score = sc
                best_km = km
                best_k = k

        if best_km is None:
            best_km = KMeans(n_clusters=1, n_init=10, random_state=SEED).fit(X)
            best_k = 1
            best_score = 0.0

        self.kmeans = best_km
        self.best_k = best_k
        self.best_silhouette = best_score
        labels = best_km.predict(X)
        self.user_cluster = dict(zip(vecs.index, map(int, labels)))
        self.global_fail_rate = float(clean["is_fail"].mean())

        # Self-history profiles
        for user, grp in clean.groupby("src_user"):
            self.user_dsts[user] = set(grp["dst_comp"].unique())
            hist = np.bincount(grp["hour"].to_numpy(dtype=int), minlength=24).astype(float)
            self.user_hours[user] = (hist + 0.1) / (hist.sum() + 2.4)
            self.user_fail_rate[user] = float(grp["is_fail"].mean())

        # Peer-group profiles
        clean_c = clean.assign(_cluster=clean["src_user"].map(self.user_cluster).fillna(0).astype(int))
        for cid, grp in clean_c.groupby("_cluster"):
            self.cluster_dsts[int(cid)] = set(grp["dst_comp"].unique())
            hist = np.bincount(grp["hour"].to_numpy(dtype=int), minlength=24).astype(float)
            self.cluster_hours[int(cid)] = (hist + 0.1) / (hist.sum() + 2.4)
            self.cluster_fail_rate[int(cid)] = float(grp["is_fail"].mean())

        return self

    def score_frame(self, df: pd.DataFrame) -> pd.DataFrame:
        """Return self_dev, peer_dev, and combined baseline_score in [0, 1]."""
        n = len(df)
        self_dev = np.zeros(n, dtype=float)
        peer_dev = np.zeros(n, dtype=float)

        users = df["src_user"].to_numpy()
        dsts = df["dst_comp"].to_numpy()
        hours = df["hour"].to_numpy(dtype=int)
        fails = df["is_fail"].to_numpy(dtype=float)
        user_fails10 = df["user_fails_last10"].to_numpy(dtype=float)
        novel5 = df["novel_dst_last5"].to_numpy(dtype=float)
        new_src = df["src_comp_new_for_user"].to_numpy(dtype=float)

        for i in range(n):
            u = users[i]
            d = dsts[i]
            h = hours[i]
            cid = self.user_cluster.get(u, 0)

            # Self deviation: unseen destination + rare hour + failure/fanout burst
            u_dst_set = self.user_dsts.get(u)
            unseen_self = 1.0 if (u_dst_set is None or d not in u_dst_set) else 0.0
            u_hr_p = self.user_hours[u][h] if u in self.user_hours else (1.0 / 24.0)
            hr_surprise_self = np.clip(-np.log(u_hr_p) / np.log(240.0), 0.0, 1.0)
            burst_self = np.clip(user_fails10[i] / 10.0, 0.0, 1.0)
            fanout_self = np.clip(novel5[i] / 5.0, 0.0, 1.0)
            self_dev[i] = (
                0.30 * unseen_self
                + 0.15 * hr_surprise_self
                + 0.30 * burst_self
                + 0.20 * fanout_self
                + 0.05 * new_src[i]
            )

            # Peer deviation: unseen by peer cluster + rare hour for peers + excess fails
            c_dst_set = self.cluster_dsts.get(cid, set())
            unseen_peer = 1.0 if d not in c_dst_set else 0.0
            c_hr_p = self.cluster_hours.get(cid, np.full(24, 1.0 / 24.0))[h]
            hr_surprise_peer = np.clip(-np.log(c_hr_p) / np.log(240.0), 0.0, 1.0)
            c_fail = self.cluster_fail_rate.get(cid, self.global_fail_rate)
            excess_fail = np.clip((fails[i] - c_fail) * 0.5 + (user_fails10[i] / 10.0) * 0.5, 0.0, 1.0)
            peer_dev[i] = 0.40 * unseen_peer + 0.20 * hr_surprise_peer + 0.40 * excess_fail

        combined = np.clip(0.6 * self_dev + 0.4 * peer_dev, 0.0, 1.0)
        return pd.DataFrame({
            "self_deviation": self_dev,
            "peer_deviation": peer_dev,
            "baseline_score": combined,
        }, index=df.index)


def main():
    from cybersentry.baselines import BehavioralBaselines as _BB
    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    tr = df[df.split == "train"].reset_index(drop=True)
    va = df[df.split == "val"].reset_index(drop=True)

    model = _BB().fit(tr)
    va_scores = model.score_frame(va)["baseline_score"].to_numpy()
    va_pr_auc = float(average_precision_score(va.malicious, va_scores))

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, ARTIFACTS / "baselines.joblib")
    print(json.dumps({
        "best_k": model.best_k,
        "silhouette": round(model.best_silhouette, 4),
        "val_pr_auc": round(va_pr_auc, 4),
    }, indent=2))


if __name__ == "__main__":
    main()

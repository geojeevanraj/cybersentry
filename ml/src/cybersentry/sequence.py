"""Unsupervised GRU next-event sequence anomaly model (FR-7).

Trained ONLY on attack-free segments of the training split (never touches labels
during training). Predicts the next event's (dst_comp, src_comp, outcome) given
the entity's recent event sequence; session anomaly score is the rolling
normalized negative log-likelihood (NLL) mapped to [0, 1].
"""
from __future__ import annotations

import json
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score
from torch.utils.data import DataLoader, TensorDataset

from .config import ARTIFACTS, CONFIGS, PROCESSED, SEED, load_cfg
from .features import AUTH_CODES, build_features


class NextEventGRU(nn.Module):
    """Entity-conditioned GRU predicting next-event destination, source, and outcome."""

    def __init__(self, n_users: int, n_comps: int, emb_dim: int = 24, hidden_dim: int = 48):
        super().__init__()
        self.user_emb = nn.Embedding(n_users + 1, emb_dim)
        self.dst_emb = nn.Embedding(n_comps + 2, emb_dim)   # 0=PAD, n_comps+1=UNK
        self.src_emb = nn.Embedding(n_comps + 2, emb_dim)   # 0=PAD, n_comps+1=UNK
        self.out_emb = nn.Embedding(3, 8)                   # 0=PAD, 1=success, 2=fail
        self.auth_emb = nn.Embedding(4, 8)                  # 0=PAD, 1..3=auth
        self.hour_emb = nn.Embedding(25, 8)                 # 0=PAD, 1..24=hour+1

        in_dim = emb_dim * 3 + 8 * 3
        self.gru = nn.GRU(in_dim, hidden_dim, batch_first=True)
        self.head_dst = nn.Linear(hidden_dim, n_comps + 2)
        self.head_src = nn.Linear(hidden_dim, n_comps + 2)
        self.head_out = nn.Linear(hidden_dim, 3)

    def forward(self, user_idx, prev_dst, prev_src, prev_out, auth_idx, hour_idx):
        u = self.user_emb(user_idx)
        x = torch.cat([
            u,
            self.dst_emb(prev_dst),
            self.src_emb(prev_src),
            self.out_emb(prev_out),
            self.auth_emb(auth_idx),
            self.hour_emb(hour_idx),
        ], dim=-1)
        h, _ = self.gru(x)
        return self.head_dst(h), self.head_src(h), self.head_out(h)


class SequenceScorer:
    """Wrapper handling vocabularies, chunked training, and causal per-event NLL scoring."""

    def __init__(self, seq_len: int = 32, stride: int = 16, emb_dim: int = 24,
                 hidden_dim: int = 48, epochs: int = 8, batch_size: int = 128,
                 lr: float = 0.003, session_window: int = 5):
        self.seq_len = seq_len
        self.stride = stride
        self.emb_dim = emb_dim
        self.hidden_dim = hidden_dim
        self.epochs = epochs
        self.batch_size = batch_size
        self.lr = lr
        self.session_window = session_window

        self.user_vocab: dict[str, int] = {}
        self.comp_vocab: dict[str, int] = {}
        self.unk_comp: int = 1
        self.nll_scale: float = 10.0
        self.model: NextEventGRU | None = None

    def _encode_df(self, df: pd.DataFrame) -> dict[str, np.ndarray]:
        u = df["src_user"].map(lambda x: self.user_vocab.get(x, 0)).to_numpy(dtype=np.int64)
        d = df["dst_comp"].map(lambda x: self.comp_vocab.get(x, self.unk_comp)).to_numpy(dtype=np.int64)
        s = df["src_comp"].map(lambda x: self.comp_vocab.get(x, self.unk_comp)).to_numpy(dtype=np.int64)
        o = np.where(df["outcome"].to_numpy() == "fail", 2, 1).astype(np.int64)
        a = (df["auth_type"].map(AUTH_CODES).to_numpy(dtype=np.int64) + 1)
        h = ((df["step"].to_numpy(dtype=np.int64) % 24) + 1)
        return {"u": u, "d": d, "s": s, "o": o, "a": a, "h": h}

    def _build_windows(self, df: pd.DataFrame) -> TensorDataset:
        enc = self._encode_df(df)
        seqs = {k: [] for k in ["u", "pd", "ps", "po", "a", "h", "td", "ts", "to", "mask"]}
        L = self.seq_len

        for _, idx in df.groupby("src_user", sort=False).groups.items():
            pos = np.asarray(list(idx), dtype=np.int64)
            n = len(pos)
            if n == 0:
                continue
            for start in range(0, n, self.stride):
                sl = pos[start:start + L]
                m = len(sl)
                pad = L - m
                u_arr = enc["u"][sl]
                d_arr = enc["d"][sl]
                s_arr = enc["s"][sl]
                o_arr = enc["o"][sl]
                a_arr = enc["a"][sl]
                h_arr = enc["h"][sl]

                pd_arr = np.concatenate([[0], d_arr[:-1]])
                ps_arr = np.concatenate([[0], s_arr[:-1]])
                po_arr = np.concatenate([[0], o_arr[:-1]])
                mask = np.ones(L, dtype=np.float32)

                if pad > 0:
                    z = np.zeros(pad, dtype=np.int64)
                    u_arr = np.concatenate([u_arr, z])
                    pd_arr = np.concatenate([pd_arr, z])
                    ps_arr = np.concatenate([ps_arr, z])
                    po_arr = np.concatenate([po_arr, z])
                    a_arr = np.concatenate([a_arr, z])
                    h_arr = np.concatenate([h_arr, z])
                    d_arr = np.concatenate([d_arr, z])
                    s_arr = np.concatenate([s_arr, z])
                    o_arr = np.concatenate([o_arr, z])
                    mask[m:] = 0.0

                seqs["u"].append(u_arr)
                seqs["pd"].append(pd_arr)
                seqs["ps"].append(ps_arr)
                seqs["po"].append(po_arr)
                seqs["a"].append(a_arr)
                seqs["h"].append(h_arr)
                seqs["td"].append(d_arr)
                seqs["ts"].append(s_arr)
                seqs["to"].append(o_arr)
                seqs["mask"].append(mask)
                if start + L >= n:
                    break

        return TensorDataset(*(torch.tensor(np.array(seqs[k])) for k in
                               ["u", "pd", "ps", "po", "a", "h", "td", "ts", "to", "mask"]))

    def fit(self, tr: pd.DataFrame) -> "SequenceScorer":
        """Train unsupervised GRU on attack-free training segments only."""
        torch.manual_seed(SEED)
        np.random.seed(SEED)

        clean = tr[~tr["malicious"]].sort_values(["step", "event_id"], kind="stable").reset_index(drop=True)
        users = sorted(clean["src_user"].unique())
        comps = sorted(set(clean["dst_comp"].unique()) | set(clean["src_comp"].unique()))
        self.user_vocab = {u: i + 1 for i, u in enumerate(users)}
        self.comp_vocab = {c: i + 1 for i, c in enumerate(comps)}
        self.unk_comp = len(comps) + 1

        self.model = NextEventGRU(
            n_users=len(users),
            n_comps=len(comps),
            emb_dim=self.emb_dim,
            hidden_dim=self.hidden_dim,
        )
        ds = self._build_windows(clean)
        dl = DataLoader(ds, batch_size=self.batch_size, shuffle=True)
        opt = torch.optim.Adam(self.model.parameters(), lr=self.lr)
        ce = nn.CrossEntropyLoss(reduction="none")

        self.model.train()
        for _ in range(self.epochs):
            for u, pd_, ps, po, a, h, td, ts, to, mask in dl:
                opt.zero_grad()
                ld, ls, lo = self.model(u, pd_, ps, po, a, h)
                loss_d = ce(ld.reshape(-1, ld.size(-1)), td.reshape(-1))
                loss_s = ce(ls.reshape(-1, ls.size(-1)), ts.reshape(-1))
                loss_o = ce(lo.reshape(-1, lo.size(-1)), to.reshape(-1))
                total = (loss_d + loss_s + loss_o) * mask.reshape(-1)
                loss = total.sum() / mask.sum().clamp(min=1.0)
                loss.backward()
                opt.step()

        # Calibrate NLL scale to 99th percentile of clean training events
        clean_nll = self._raw_event_nll(clean)
        self.nll_scale = float(np.percentile(clean_nll, 99.0))
        return self

    @torch.no_grad()
    def _raw_event_nll(self, df: pd.DataFrame) -> np.ndarray:
        """Compute causal per-event NLL for each row in df (preserving df order)."""
        assert self.model is not None
        self.model.eval()
        ordered = df.sort_values(["step", "event_id"], kind="stable")
        orig_pos = ordered.index.to_numpy()
        ordered = ordered.reset_index(drop=True)
        enc = self._encode_df(ordered)
        ce = nn.CrossEntropyLoss(reduction="none")
        nll = np.zeros(len(ordered), dtype=np.float32)

        for _, idx in ordered.groupby("src_user", sort=False).groups.items():
            pos = np.asarray(list(idx), dtype=np.int64)
            u_t = torch.tensor(enc["u"][pos]).unsqueeze(0)
            d_arr = enc["d"][pos]
            s_arr = enc["s"][pos]
            o_arr = enc["o"][pos]
            pd_t = torch.tensor(np.concatenate([[0], d_arr[:-1]])).unsqueeze(0)
            ps_t = torch.tensor(np.concatenate([[0], s_arr[:-1]])).unsqueeze(0)
            po_t = torch.tensor(np.concatenate([[0], o_arr[:-1]])).unsqueeze(0)
            a_t = torch.tensor(enc["a"][pos]).unsqueeze(0)
            h_t = torch.tensor(enc["h"][pos]).unsqueeze(0)

            ld, ls, lo = self.model(u_t, pd_t, ps_t, po_t, a_t, h_t)
            loss = (
                ce(ld.squeeze(0), torch.tensor(d_arr))
                + ce(ls.squeeze(0), torch.tensor(s_arr))
                + ce(lo.squeeze(0), torch.tensor(o_arr))
            ).numpy()
            nll[pos] = loss

        # Map back to original df index order
        out = pd.Series(nll, index=orig_pos).reindex(df.index).to_numpy()
        return out

    def predict_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        """Return event_nll, session_nll (causal rolling mean), and normalized sequence_score."""
        ordered = df.sort_values(["step", "event_id"], kind="stable")
        raw_nll = self._raw_event_nll(ordered)
        tmp = pd.DataFrame({
            "src_user": ordered["src_user"].to_numpy(),
            "nll": raw_nll,
        }, index=ordered.index)
        sess_nll = (
            tmp.groupby("src_user", group_keys=False)["nll"]
            .apply(lambda s: s.rolling(self.session_window, min_periods=1).mean())
        )
        # Combine instantaneous surprise and rolling session surprise
        blended = 0.4 * tmp["nll"] + 0.6 * sess_nll
        norm_score = 1.0 - np.exp(-np.clip(blended / max(self.nll_scale, 1e-6), 0.0, 10.0))
        res = pd.DataFrame({
            "event_nll": tmp["nll"],
            "session_nll": sess_nll,
            "sequence_score": norm_score,
        }, index=ordered.index)
        return res.reindex(df.index)


def main():
    cfg = load_cfg(CONFIGS / "m3.yaml")
    g = cfg["gru"]
    df = build_features(pd.read_parquet(PROCESSED / "dataset.parquet"))
    tr = df[df.split == "train"].reset_index(drop=True)
    va = df[df.split == "val"].reset_index(drop=True)

    scorer = SequenceScorer(**g).fit(tr)
    va_scores = scorer.predict_scores(va)["sequence_score"].to_numpy()
    va_pr_auc = float(average_precision_score(va.malicious, va_scores))

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    torch.save({
        "state_dict": scorer.model.state_dict(),
        "user_vocab": scorer.user_vocab,
        "comp_vocab": scorer.comp_vocab,
        "unk_comp": scorer.unk_comp,
        "nll_scale": scorer.nll_scale,
        "params": g,
    }, ARTIFACTS / "gru_sequence.pt")
    print(json.dumps({"val_pr_auc": round(va_pr_auc, 4), "nll_scale": round(scorer.nll_scale, 4)}, indent=2))


if __name__ == "__main__":
    main()

"""Per-family data audit: for each attack family, which windows can we build and how 'concentrated' are they?

Why: if a family always comes from one source IP or hits one victim, a trivial rule on that IP can
"detect" it without any reasoning. This module measures that so we can report it honestly.
Plain pandas, no ML.
"""
from __future__ import annotations

from collections import Counter

import numpy as np
import pandas as pd

from .loader import Windows

TOP_N = 3
CONCENTRATED = 0.90  # >= 90% from one source / to one victim counts as "single"
FEW_WINDOWS = 30  # fewer buildable windows than this = too rare for a stratified split


def _top_shares(values, n: int = TOP_N) -> list[tuple[str, float]]:
    counts = Counter(values)
    total = sum(counts.values()) or 1
    return [(str(k), round(v / total, 4)) for k, v in counts.most_common(n)]


def family_audit(flows: pd.DataFrame, wins: Windows) -> list[dict]:
    """One row per attack family found in `flows` (even if it has zero buildable windows)."""
    labels = flows["label"].astype(str)
    families = sorted(l for l in labels.unique() if l.upper() != "BENIGN")
    out = []
    for fam in families:
        win_ids = np.flatnonzero(wins.family == fam)
        flows_total = int((labels == fam).sum())
        row = {
            "family": fam,
            "attack_flows": flows_total,
            "windows": int(len(win_ids)),
            "mixed_windows": int(wins.mixed[win_ids].sum()),
            "top_src_ip_share_of_windows": [],
            "top_dst_ip_share_of_attack_flows": [],
            "top_dst_port_share_of_attack_flows": [],
        }
        if len(win_ids):
            sub = flows.iloc[wins.rows[win_ids].ravel()]
            sub = sub[sub["label"].astype(str) == fam]  # only this family's own flows inside its windows
            row["top_src_ip_share_of_windows"] = _top_shares(wins.host[win_ids])
            row["top_dst_ip_share_of_attack_flows"] = _top_shares(sub["dst_ip"].astype(str))
            row["top_dst_port_share_of_attack_flows"] = _top_shares(sub["dst_port"].astype("Int64").astype(str))
        top_src = row["top_src_ip_share_of_windows"][0][1] if win_ids.size else 0.0
        top_dst = row["top_dst_ip_share_of_attack_flows"][0][1] if win_ids.size else 0.0
        row["single_source"] = bool(top_src >= CONCENTRATED)
        row["single_victim"] = bool(top_dst >= CONCENTRATED)
        row["too_few_windows"] = row["windows"] < FEW_WINDOWS
        out.append(row)
    return out

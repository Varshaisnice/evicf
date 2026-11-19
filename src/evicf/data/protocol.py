"""The sampling protocol: HOW scenarios are chosen from the ~350k buildable windows.

Principles (kept visible on purpose):
  * Selection is random with a fixed seed and written-down rules. Nobody hand-picks scenarios.
  * We never change WHICH cases are chosen to make results look better; we only (elsewhere,
    in anonymise.py) change what agents SEE, and every such change is reported both ways.
  * Every rule below is fixed BEFORE any LLM experiment runs (see configs/protocol.json).

The rules, in order:
  1. Span rule: drop windows whose first->last flow spans more than `max_span_minutes`.
     (A host's 8 consecutive flows can be days apart, which is not a realistic investigation window.)
  2. Pure vs mixed: a window is PURE if all its flows are one class (all benign / all attack),
     MIXED if it has both. Headline sets use pure windows only; mixed ones go to a separate
     "ambiguous" set that is excluded from headline metrics.
  3. Malicious (headline): equal shares across attack families that have at least
     `min_pure_windows_for_headline` pure windows (small families take everything they have;
     see `allocate`). Families below that threshold become "case-study" families.
  4. Benign (headline): `benign_random` windows drawn at random with at most `benign_host_cap`
     per source IP (otherwise ~10 busy hosts, e.g. the DNS server, would be 73% of the sample),
     PLUS a named stratum of `benign_attacker_ip` windows from the attacker's own IP
     (exempt from the cap) so that "benign traffic from the attacker's address" is represented.
  5. Split: each stratum is cut 30% dev / 70% test with a seeded shuffle. Prompts are tuned on dev
     only; test is touched only for the final numbers.
  6. Ambiguous set: up to `ambiguous_per_family_cap` mixed windows per family, plus the pure
     windows of case-study families. Reported separately.
"""
from __future__ import annotations

import hashlib
import json
import random
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from ..schemas import Scenario
from .loader import Windows, scenarios_from_windows


@dataclass
class Protocol:
    seed: int = 42
    window: int = 8
    max_span_minutes: float = 60
    malicious_total: int = 250
    benign_random: int = 200
    benign_attacker_ip: int = 50
    attacker_ip: str = "172.16.0.1"
    benign_host_cap: int = 3
    dev_fraction: float = 0.3
    min_pure_windows_for_headline: int = 30
    ambiguous_per_family_cap: int = 10
    # Week-1 final run: a seeded 60-scenario subset of the real TEST split (see week1_real_subset)
    week1_real_malicious: int = 30
    week1_real_benign_random: int = 20
    week1_real_benign_attacker_ip: int = 10

    @classmethod
    def load(cls, path: str | Path) -> "Protocol":
        return cls(**json.loads(Path(path).read_text())["parameters"])

    def to_dict(self) -> dict:
        return asdict(self)


def window_span_minutes(flows: pd.DataFrame, wins: Windows) -> np.ndarray:
    """Minutes from the first to the last flow of every window (only the two end flows are parsed)."""
    ts = flows["timestamp"].to_numpy()
    first = pd.to_datetime(pd.Series(ts[wins.rows[:, 0]]))
    last = pd.to_datetime(pd.Series(ts[wins.rows[:, -1]]))
    return ((last - first).dt.total_seconds() / 60).to_numpy()


def allocate(avail: dict[str, int], total: int, rng: random.Random) -> dict[str, int]:
    """Split `total` as equally as possible across groups without exceeding what each group has.

    Groups that cannot reach the equal share take everything they have; the rest is shared out
    again. Left-over single units go to randomly chosen groups that still have spare capacity.
    """
    alloc = {g: 0 for g in avail}
    active = sorted(avail)
    remaining = total
    while remaining > 0 and active:
        base, extra = divmod(remaining, len(active))
        small = [g for g in active if avail[g] - alloc[g] <= base]
        if small:
            for g in small:
                remaining -= avail[g] - alloc[g]
                alloc[g] = avail[g]
                active.remove(g)
            continue
        for g in active:
            alloc[g] += base
        for g in rng.sample(active, extra):
            alloc[g] += 1
        remaining = 0
    return alloc


def _rng(p: Protocol, name: str) -> random.Random:
    return random.Random(f"{p.seed}:{name}")  # string seeds are deterministic across runs


def _split(ids: list[int], frac: float, rng: random.Random) -> dict[int, str]:
    ids = sorted(ids)
    rng.shuffle(ids)
    n_dev = int(frac * len(ids) + 0.5) if len(ids) >= 3 else 0  # too small to split -> all test
    return {w: ("dev" if i < n_dev else "test") for i, w in enumerate(ids)}


def select_windows(flows: pd.DataFrame, wins: Windows, p: Protocol) -> tuple[list[dict], dict]:
    """Apply the protocol. Returns (one dict per chosen window, an `info` dict of counts)."""
    span = window_span_minutes(flows, wins)
    ok = span <= p.max_span_minutes
    pure_ben = ok & (wins.n_attack == 0)
    pure_mal = ok & (wins.n_attack == wins.window)
    mixed = ok & wins.mixed
    is_attacker = wins.host == p.attacker_ip

    chosen: list[dict] = []  # {"window_id", "split", "stratum", "reason"}
    info: dict = {
        "windows_total": int(len(span)),
        "windows_within_span": int(ok.sum()),
        "windows_dropped_by_span": {
            "benign": int((~ok & ~wins.malicious).sum()),
            "malicious": int((~ok & wins.malicious).sum()),
        },
    }

    # ---- benign: random draw under a per-host cap (attacker IP handled as its own stratum)
    pool = np.flatnonzero(pure_ben & ~is_attacker).tolist()
    per_host = Counter(wins.host[pool].tolist())
    capacity = sum(min(c, p.benign_host_cap) for c in per_host.values())
    info["benign_random_pool"] = {
        "pure_benign_windows": len(pool),
        "distinct_hosts": len(per_host),
        "capacity_under_cap": capacity,
    }
    if capacity < p.benign_random:
        raise ValueError(f"only {capacity} benign windows fit under the per-host cap; need {p.benign_random}")
    _rng(p, "benign_random").shuffle(pool)
    taken: Counter = Counter()
    benign_random: list[int] = []
    for w in pool:
        h = wins.host[w]
        if taken[h] < p.benign_host_cap:
            taken[h] += 1
            benign_random.append(w)
            if len(benign_random) == p.benign_random:
                break
    info["benign_random_chosen"] = {
        "windows": len(benign_random),
        "distinct_hosts": len(taken),
        "max_per_host": max(taken.values()),
        "top_host_share": round(max(taken.values()) / len(benign_random), 4),
    }
    groups: dict[str, list[int]] = {"benign_random": benign_random}

    pool_a = np.flatnonzero(pure_ben & is_attacker).tolist()
    info["benign_attacker_ip_pool"] = len(pool_a)
    if len(pool_a) < p.benign_attacker_ip:
        raise ValueError(f"only {len(pool_a)} pure benign windows from {p.attacker_ip}; need {p.benign_attacker_ip}")
    groups["benign_attacker_ip"] = _rng(p, "benign_attacker").sample(pool_a, p.benign_attacker_ip)

    # ---- malicious: equal shares across families with enough PURE windows
    fam = wins.family
    families = sorted({f for f in fam[wins.malicious].tolist()})
    pure_by_fam = {f: np.flatnonzero(pure_mal & (fam == f)).tolist() for f in families}
    mixed_by_fam = {f: np.flatnonzero(mixed & (fam == f)).tolist() for f in families}
    headline = [f for f in families if len(pure_by_fam[f]) >= p.min_pure_windows_for_headline]
    case_study = [f for f in families if f not in headline]
    alloc = allocate({f: len(pure_by_fam[f]) for f in headline}, p.malicious_total, _rng(p, "alloc"))
    for f in headline:
        groups[f"malicious:{f}"] = _rng(p, f"mal:{f}").sample(pure_by_fam[f], alloc[f])
    info["families"] = {
        f: {
            "pure_windows": len(pure_by_fam[f]),
            "mixed_windows": len(mixed_by_fam[f]),
            "status": "headline" if f in headline else "case_study",
            "allocated": alloc.get(f, 0),
        }
        for f in families
    }

    # ---- split every headline stratum 30/70
    for stratum, ids in groups.items():
        for w, s in _split(ids, p.dev_fraction, _rng(p, f"split:{stratum}")).items():
            chosen.append({"window_id": int(w), "split": s, "stratum": stratum, "reason": ""})

    # ---- ambiguous set (mixed windows, plus the pure windows of case-study families)
    for f in families:
        for ids, reason in ((mixed_by_fam[f], "mixed"), (pure_by_fam[f] if f in case_study else [], "rare_family")):
            if ids:
                pick = _rng(p, f"amb:{reason}:{f}").sample(ids, min(p.ambiguous_per_family_cap, len(ids)))
                chosen += [
                    {"window_id": int(w), "split": "ambiguous", "stratum": f"ambiguous:{f}", "reason": reason}
                    for w in sorted(pick)
                ]
    return chosen, info


def build_dataset(flows: pd.DataFrame, wins: Windows, p: Protocol) -> tuple[list[Scenario], pd.DataFrame, dict]:
    """Choose windows, shuffle them into a neutral order, and turn them into Scenarios + a manifest."""
    chosen, info = select_windows(flows, wins, p)
    _rng(p, "order").shuffle(chosen)  # scenario ids carry no information about class or split
    ids = [f"scn-{i:04d}" for i in range(len(chosen))]
    scenarios = scenarios_from_windows(flows, wins, [c["window_id"] for c in chosen], ids)

    span = window_span_minutes(flows, wins)
    rows = []
    for sid, c in zip(ids, chosen):
        w = c["window_id"]
        rows.append(
            {
                "scenario_id": sid,
                "window_id": w,
                "split": c["split"],
                "stratum": c["stratum"],
                "reason": c["reason"],
                "label": "malicious" if wins.malicious[w] else "benign",
                "family": wins.family[w],
                "host": wins.host[w],
                "n_attack_flows": int(wins.n_attack[w]),
                "span_minutes": round(float(span[w]), 2),
                "first_timestamp": flows["timestamp"].iat[wins.rows[w, 0]],
            }
        )
    manifest = pd.DataFrame(rows)

    main = manifest[manifest["split"] != "ambiguous"]
    multi = sum(
        flows["label"].iloc[wins.rows[w]].astype(str).nunique() > 1
        for w in main.loc[main["label"] == "malicious", "window_id"]
    )
    info["main_malicious_windows_with_more_than_one_label"] = int(multi)
    info["counts"] = {
        "scenarios": len(manifest),
        "by_split_label": {
            f"{s}/{l}": int(n) for (s, l), n in manifest.groupby(["split", "label"]).size().items()
        },
        "by_split_stratum": {
            f"{s}/{t}": int(n) for (s, t), n in manifest.groupby(["split", "stratum"]).size().items()
        },
    }
    info["manifest_sha256"] = hashlib.sha256(
        manifest.drop(columns=["first_timestamp"]).to_csv(index=False).encode()
    ).hexdigest()
    return scenarios, manifest, info


def week1_real_subset(manifest: pd.DataFrame, p: Protocol) -> tuple[set[str], dict]:
    """Seeded subset of the real TEST split used for the week-1 final run (default 30 malicious + 30 benign).

    Malicious: equal shares across the headline families (same `allocate` rule as the main sample).
    Benign: `week1_real_benign_random` from the random-draw stratum and `week1_real_benign_attacker_ip` from the named
    attacker-address stratum. The attacker stratum is OVERSAMPLED on purpose (10 of 30 benign, versus 35 of 175 in the
    full test split) so that the with/without-stratum comparison has enough cases; this is stated in DECISIONS.md.
    Only test scenarios are eligible; dev is never touched. Returns (scenario ids, info).
    """
    test = manifest[manifest["split"] == "test"]
    mal = test[test["label"] == "malicious"]
    avail = {f: g["scenario_id"].tolist() for f, g in mal.groupby("family")}
    alloc = allocate({f: len(ids) for f, ids in avail.items()}, p.week1_real_malicious, _rng(p, "week1-real-alloc"))
    chosen: dict[str, list[str]] = {}
    for f, k in alloc.items():
        chosen[f"malicious:{f}"] = _rng(p, f"week1-real-mal:{f}").sample(sorted(avail[f]), k)
    for stratum, n in (("benign_random", p.week1_real_benign_random), ("benign_attacker_ip", p.week1_real_benign_attacker_ip)):
        pool = sorted(test.loc[test["stratum"] == stratum, "scenario_id"])
        if len(pool) < n:
            raise ValueError(f"week-1 real subset: only {len(pool)} test scenarios in {stratum}, need {n}")
        chosen[stratum] = _rng(p, f"week1-real-{stratum}").sample(pool, n)
    ids = {sid for v in chosen.values() for sid in v}
    info = {
        "scenarios": len(ids),
        "by_stratum": {k: len(v) for k, v in sorted(chosen.items())},
        "malicious": sum(len(v) for k, v in chosen.items() if k.startswith("malicious:")),
        "benign": sum(len(v) for k, v in chosen.items() if k.startswith("benign")),
        "scenario_ids_sha256": hashlib.sha256(",".join(sorted(ids)).encode()).hexdigest(),
    }
    return ids, info

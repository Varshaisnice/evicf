"""Shortcut audit: how well do trivial, non-AI rules do on our scenarios?

If a one-line rule on an IP address scores ~100%, then a high LLM score on the same data proves nothing.
So BEFORE any LLM experiment we measure these baselines. Rules are fitted on the DEV split and scored on
the TEST split, on both the raw and the anonymised scenarios. Plain pandas, no ML library.

Rule types
  * value-set rule: flag a scenario if ANY of its events has a value (IP, port, ...) that the rule "knows"
      mode "any"    : known = values seen in at least one malicious dev scenario   (the literal rule)
      mode "mostly" : known = values seen in MORE malicious than benign dev scenarios (a stronger rule)
  * threshold rule: flag if a number (time span, mean packets, mean bytes) is <= or >= a cut-off; the
    direction and cut-off are chosen on dev to maximise F1.
  * "always malicious": flags everything; its precision is simply the malicious share (a floor to compare to).
"""
from __future__ import annotations

from typing import Callable

import numpy as np
import pandas as pd

from ..cells import usable_int
from ..schemas import Scenario, is_absolute_timestamp, parse_offset

POSITIVE = 1  # "malicious" is the positive class


def _seconds(value) -> float | None:
    """Seconds for an absolute timestamp or a relative offset; None for missing/blurred values."""
    if is_absolute_timestamp(value):
        return pd.Timestamp(value).timestamp()
    return parse_offset(value)


def scenario_features(scenarios: list[Scenario]) -> pd.DataFrame:
    """One row per scenario with the values the rules look at.

    The features use only what an agent could see. With relative time there is no calendar date, so the
    "date" feature becomes the single token "unavailable" and carries no information.
    """
    rows = []
    for s in scenarios:
        ev = s.events
        secs = [x for x in (_seconds(e.timestamp) for e in ev) if x is not None]
        dates = {e.timestamp[:10] for e in ev if is_absolute_timestamp(e.timestamp)} or {"unavailable"}
        # corrupted views can hold None or blurred text ("~10^3") in number fields: those count as 0 (unknown)
        pkts = [(usable_int(e.fwd_pkts) or 0) + (usable_int(e.bwd_pkts) or 0) for e in ev]
        byts = [(usable_int(e.fwd_bytes) or 0) + (usable_int(e.bwd_bytes) or 0) for e in ev]
        rows.append(
            {
                "scenario_id": s.scenario_id,
                "y": int(s.label == "malicious"),
                "src_ip": {e.src_ip for e in ev},
                "dst_ip": {e.dst_ip for e in ev},
                "dst_port": {e.dst_port for e in ev},
                "dst_pair": {(e.dst_ip, e.dst_port) for e in ev},
                "date": dates,
                "span_min": (max(secs) - min(secs)) / 60 if secs else 0.0,
                "mean_pkts": float(np.mean(pkts)),
                "mean_bytes": float(np.mean(byts)),
            }
        )
    return pd.DataFrame(rows)


def prf(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((y == 1) & (pred == 1)).sum())
    fp = int(((y == 0) & (pred == 1)).sum())
    fn = int(((y == 1) & (pred == 0)).sum())
    tn = int(((y == 0) & (pred == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
        "fpr": round(fp / (fp + tn), 3) if fp + tn else 0.0,
        "accuracy": round((tp + tn) / len(y), 3) if len(y) else 0.0,
        "n": int(len(y)),
    }


class ValueSetRule:
    def __init__(self, column: str, mode: str):
        assert mode in ("any", "mostly")
        self.column, self.mode = column, mode
        self.known: set = set()

    def fit(self, dev: pd.DataFrame) -> "ValueSetRule":
        mal, ben = {}, {}
        for values, y in zip(dev[self.column], dev["y"]):
            table = mal if y == POSITIVE else ben
            for v in values:
                table[v] = table.get(v, 0) + 1
        if self.mode == "any":
            self.known = set(mal)
        else:
            self.known = {v for v, n in mal.items() if n > ben.get(v, 0)}
        return self

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        return np.array([int(bool(vals & self.known)) for vals in df[self.column]])


class ThresholdRule:
    def __init__(self, column: str):
        self.column = column
        self.direction, self.cut = "<=", 0.0

    def fit(self, dev: pd.DataFrame) -> "ThresholdRule":
        best = (-1.0, "<=", 0.0)
        for cut in np.unique(dev[self.column]):
            for direction in ("<=", ">="):
                f1 = prf(dev["y"].to_numpy(), self._flag(dev[self.column].to_numpy(), direction, cut))["f1"]
                if f1 > best[0]:
                    best = (f1, direction, float(cut))
        _, self.direction, self.cut = best
        return self

    @staticmethod
    def _flag(x: np.ndarray, direction: str, cut: float) -> np.ndarray:
        return (x <= cut if direction == "<=" else x >= cut).astype(int)

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        return self._flag(df[self.column].to_numpy(), self.direction, self.cut)


class AlwaysMalicious:
    def fit(self, dev):  # noqa: D102
        return self

    def predict(self, df):  # noqa: D102
        return np.ones(len(df), dtype=int)


RULES: dict[str, Callable[[], object]] = {
    "always malicious (floor)": AlwaysMalicious,
    "a. src IP, any-malicious": lambda: ValueSetRule("src_ip", "any"),
    "a. src IP, mostly-malicious": lambda: ValueSetRule("src_ip", "mostly"),
    "b. dst IP, any-malicious": lambda: ValueSetRule("dst_ip", "any"),
    "b. dst IP, mostly-malicious": lambda: ValueSetRule("dst_ip", "mostly"),
    "c. dst port, any-malicious": lambda: ValueSetRule("dst_port", "any"),
    "c. dst port, mostly-malicious": lambda: ValueSetRule("dst_port", "mostly"),
    "d. (dst IP, dst port) pair, mostly": lambda: ValueSetRule("dst_pair", "mostly"),
    "e. window time span": lambda: ThresholdRule("span_min"),
    "f. mean packets per flow": lambda: ThresholdRule("mean_pkts"),
    "f. mean bytes per flow": lambda: ThresholdRule("mean_bytes"),
    "g. calendar date, mostly (extra)": lambda: ValueSetRule("date", "mostly"),
}


def run_audit(raw: list[Scenario], anon: list[Scenario], manifest: pd.DataFrame) -> dict:
    """results[condition][raw|anon][rule] = {dev/test metrics, recall on the ambiguous set}.

    Conditions: "with_attacker_stratum" (all headline benign) and "without_attacker_stratum"
    (the benign windows from the attacker IP removed from dev AND test; rules are re-fitted).
    """
    meta = manifest.set_index("scenario_id")
    results: dict = {}
    for cond, drop_stratum in (("with_attacker_stratum", False), ("without_attacker_stratum", True)):
        results[cond] = {}
        for name, scns in (("raw", raw), ("anon", anon)):
            f = scenario_features(scns).join(meta[["split", "stratum"]], on="scenario_id")
            if drop_stratum:
                f = f[f["stratum"] != "benign_attacker_ip"]
            dev, test, amb = (f[f["split"] == s] for s in ("dev", "test", "ambiguous"))
            out = {}
            for rule_name, make in RULES.items():
                rule = make().fit(dev)
                entry = {
                    "dev": prf(dev["y"].to_numpy(), rule.predict(dev)),
                    "test": prf(test["y"].to_numpy(), rule.predict(test)),
                    "recall_on_ambiguous": round(float(rule.predict(amb).mean()), 3) if len(amb) else None,
                }
                if hasattr(rule, "cut"):
                    entry["fitted"] = f"{rule.column} {rule.direction} {rule.cut:g}"
                out[rule_name] = entry
            results[cond][name] = out
    return results


def format_markdown(results: dict) -> str:
    """Compact tables: test-split precision / recall / F1 / FPR, raw next to anonymised."""
    parts = []
    for cond, by_set in results.items():
        parts.append(f"**Condition: {cond}** (fit on dev, scored on test)\n")
        parts.append("| rule | raw P | raw R | raw F1 | raw FPR | anon P | anon R | anon F1 | anon FPR |")
        parts.append("|---|---|---|---|---|---|---|---|---|")
        for rule in RULES:
            r, a = by_set["raw"][rule]["test"], by_set["anon"][rule]["test"]
            parts.append(
                f"| {rule} | {r['precision']} | {r['recall']} | {r['f1']} | {r['fpr']} "
                f"| {a['precision']} | {a['recall']} | {a['f1']} | {a['fpr']} |"
            )
        parts.append("")
    return "\n".join(parts)

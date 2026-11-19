"""Load CIC-IDS2017 labelled flow CSVs and turn them into Scenarios.

IMPORTANT: use the *labelled flows with IPs and timestamps* CSVs (the 'TrafficLabelling' /
'GeneratedLabelledFlows' version). The 'MachineLearningCSV' version has no IPs/timestamps.
Column names in the raw files have stray spaces; we strip them. After downloading, check
`load_flows(...).head()` once to confirm the columns map correctly.

Limitation to state in the paper: real CIC attack windows are often easy (e.g. DoS bursts).
The interesting ambiguity comes from corruption + the synthetic benign-change scenarios
added later, not from the raw dataset alone.
"""
from __future__ import annotations

import json
import math
import random
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

from ..schemas import Event, Scenario

_COLMAP = {
    "Source IP": "src_ip",
    "Source Port": "src_port",
    "Destination IP": "dst_ip",
    "Destination Port": "dst_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
    "Flow Duration": "duration_us",
    "Total Fwd Packets": "fwd_pkts",
    "Total Backward Packets": "bwd_pkts",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Label": "label",
}
_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}
_NUMERIC = ["src_port", "dst_port", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes"]


# The capture ran Mon 3 July - Fri 7 July 2017. We use this to decide how to read ambiguous dates.
CAPTURE_START = pd.Timestamp("2017-07-03")
CAPTURE_END = pd.Timestamp("2017-07-08")  # exclusive
# Working hours start around 08:00, and the files use a 12-hour clock with no AM/PM, so an
# hour below this (1..7) is an afternoon hour (13..19). Raw hours seen: 1-5 and 8-12, never 0/6/7.
DAY_START_HOUR = 8

# d/m/yyyy h:mm[:ss] [AM|PM]  -- day, month and hour are not zero-padded, seconds may be absent.
_TS_RE = re.compile(r"^\s*(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AaPp][Mm])?\s*$")


def _assemble(year, month, day, hour, minute, second) -> pd.Series:
    parts = pd.DataFrame(
        {"year": year, "month": month, "day": day, "hour": hour, "minute": minute, "second": second}
    )
    return pd.to_datetime(parts, errors="coerce")  # impossible dates (month 13, hour 24) -> NaT


def parse_cic_timestamps(
    raw: pd.Series,
    week: tuple[pd.Timestamp, pd.Timestamp] = (CAPTURE_START, CAPTURE_END),
    day_start_hour: int = DAY_START_HOUR,
) -> tuple[pd.Series, dict]:
    """Parse CIC timestamps robustly; returns (datetime Series with NaT for failures, stats).

    Per row we build BOTH readings (day/month and month/day) and keep the one that falls
    inside the capture week; day-first wins if both do. A row matching neither is NaT.
    A missing AM/PM is resolved with `day_start_hour` (see DAY_START_HOUR).
    """
    m = raw.astype(str).str.extract(_TS_RE)
    ok = m[0].notna()
    a, b, year = (pd.to_numeric(m[i], errors="coerce") for i in (0, 1, 2))
    hour = pd.to_numeric(m[3], errors="coerce")
    minute = pd.to_numeric(m[4], errors="coerce")
    second = pd.to_numeric(m[5], errors="coerce").fillna(0)  # Tuesday has minute resolution only

    ampm = m[6].str.upper()
    explicit = ampm.notna()
    hour24 = hour.copy()
    hour24[explicit & (ampm == "PM") & (hour < 12)] += 12
    hour24[explicit & (ampm == "AM") & (hour == 12)] = 0
    guess_pm = ~explicit & (hour < day_start_hour)
    hour24[guess_pm] += 12

    dayfirst = _assemble(year, b, a, hour24, minute, second)
    monthfirst = _assemble(year, a, b, hour24, minute, second)
    in_df = dayfirst.ge(week[0]) & dayfirst.lt(week[1])
    in_mf = monthfirst.ge(week[0]) & monthfirst.lt(week[1])

    ts = dayfirst.where(in_df, monthfirst.where(in_mf))
    stats = {
        "rows": int(len(raw)),
        "unparseable": int((~ok).sum()),
        "dayfirst": int(in_df.sum()),
        "monthfirst": int((~in_df & in_mf).sum()),
        "out_of_week": int((ok & ~in_df & ~in_mf).sum()),
        "pm_inferred": int(guess_pm[ts.notna()].sum()),
    }
    return ts, stats


# One canonical spelling per label (the raw files mix cases, e.g. "DoS slowloris" vs "DoS Slowhttptest").
CANONICAL_LABELS = {
    name.lower(): name
    for name in (
        "BENIGN", "FTP-Patator", "SSH-Patator", "DoS Hulk", "DoS GoldenEye", "DoS slowloris",
        "DoS Slowhttptest", "Heartbleed", "Web Attack - Brute Force", "Web Attack - XSS",
        "Web Attack - SQL Injection", "Infiltration", "Bot", "PortScan", "DDoS",
    )
}


def _clean_label(x) -> str:
    # latin-1 turns the en-dash in e.g. "Web Attack <dash> Brute Force" into a control character
    s = re.sub(r"\s+", " ", re.sub(r"[^\x20-\x7e]+", "-", str(x))).strip()
    s = re.sub(r"\s*-\s*", " - ", s) if s.lower().startswith("web attack") else s
    return CANONICAL_LABELS.get(s.lower(), s)  # unknown labels pass through (and show up in the audit)


def normalise_flows(df: pd.DataFrame) -> pd.DataFrame:
    """Rename/clean a raw CIC-IDS2017 DataFrame into our canonical columns.

    Timestamp-parsing counts are kept in `result.attrs["timestamp_stats"]`.
    """
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    missing = [c for c in _COLMAP if c not in df.columns]
    if missing:
        raise ValueError(f"missing expected columns {missing}")
    out = df[list(_COLMAP)].rename(columns=_COLMAP)
    out["_ts"], stats = parse_cic_timestamps(out["timestamp"])
    # Some CIC files end with thousands of rows that are only commas (all fields empty): count them
    # separately so they are not mistaken for real timestamp failures.
    blank = int(out.drop(columns="_ts").isna().all(axis=1).sum())
    stats["blank_rows"] = blank
    stats["unparseable"] -= blank
    # stable sort: flows in the same second/minute keep their original file order
    out = out.dropna(subset=["_ts", "src_ip", "label"]).sort_values("_ts", kind="stable").reset_index(drop=True)
    out["timestamp"] = out["_ts"].dt.strftime("%Y-%m-%d %H:%M:%S")
    out["protocol"] = out["protocol"].map(lambda x: _PROTO.get(int(x), str(x)) if pd.notna(x) else None)
    out["label"] = out["label"].map(_clean_label)
    out = out.drop(columns=["_ts"])
    out.attrs["timestamp_stats"] = stats
    return out


def _wanted_column(name: str) -> bool:
    return name.strip() in _COLMAP  # raw headers have stray spaces, so usecols needs a callable


def load_flows(paths: Iterable[str | Path], nrows: int | None = None) -> pd.DataFrame:
    """Read one or more CIC-IDS2017 CSVs (only the columns we use) into a normalised DataFrame."""
    frames = [
        pd.read_csv(p, nrows=nrows, usecols=_wanted_column, encoding="latin-1", low_memory=False)
        for p in paths
    ]
    return normalise_flows(pd.concat(frames, ignore_index=True))


_CATEGORICAL = ("src_ip", "dst_ip", "protocol", "label")  # few distinct values -> store as compact categories
CACHE_VERSION = 2 # bump when normalisation logic changes so stale caches are rebuilt


def file_report(name: str, raw_rows: int, flows: pd.DataFrame) -> dict:
    """Quality numbers for ONE normalised file. Odd rows are reported, never removed."""
    ts = flows["timestamp"]
    hours = ts.str[11:13].astype(int)
    stats = flows.attrs["timestamp_stats"]
    failed = stats["unparseable"] + stats["out_of_week"]
    return {
        "file": name,
        "rows_raw": raw_rows,
        "blank_rows": stats["blank_rows"],  # rows with every field empty (dropped)
        "parse_failures": failed,
        "dropped_other": raw_rows - stats["blank_rows"] - failed - len(flows),  # e.g. a missing source IP
        "rows_kept": len(flows),
        "first": ts.iloc[0] if len(ts) else None,
        "last": ts.iloc[-1] if len(ts) else None,
        "dates": sorted(ts.str[:10].unique().tolist()),
        "hour_min": int(hours.min()) if len(hours) else None,
        "hour_max": int(hours.max()) if len(hours) else None,
        "dayfirst_rows": stats["dayfirst"],
        "monthfirst_rows": stats["monthfirst"],
        "pm_inferred_rows": stats["pm_inferred"],
        "labels": flows["label"].value_counts().to_dict(),
        "negative_durations": int((flows["duration_us"] < 0).sum()),
        "duplicate_rows": int(flows.duplicated().sum()),
        "protocol_0_rows": int((flows["protocol"] == "0").sum()),
    }


def _source_signature(paths: list[Path]) -> list[list]:
    return [[p.name, p.stat().st_size, int(p.stat().st_mtime)] for p in paths]


def load_all_flows(
    paths: Iterable[str | Path], cache_path: str | Path | None = None, refresh: bool = False
) -> tuple[pd.DataFrame, list[dict]]:
    """Load many CSVs into ONE time-sorted DataFrame + a per-file quality report.

    If `cache_path` is given, the result is saved there (pickle) and reused next time, as long as
    the CSVs (name, size, modified time) and CACHE_VERSION are unchanged.
    """
    paths = sorted(Path(p) for p in paths)
    sig = _source_signature(paths)
    if cache_path and Path(cache_path).exists() and not refresh:
        cached = pd.read_pickle(cache_path)
        if cached.get("version") == CACHE_VERSION and cached.get("sources") == sig:
            return cached["flows"], cached["reports"]

    frames, reports = [], []
    for p in paths:
        raw = pd.read_csv(p, usecols=_wanted_column, encoding="latin-1", low_memory=False)
        flows = normalise_flows(raw)
        reports.append(file_report(p.name, len(raw), flows))
        for c in _CATEGORICAL:
            flows[c] = flows[c].astype("category")
        frames.append(flows)
        del raw

    # concatenating categoricals with different categories would fall back to big object columns
    merged = {c: pd.api.types.union_categoricals([f[c] for f in frames]) for c in _CATEGORICAL}
    flows = pd.concat([f.drop(columns=list(_CATEGORICAL)) for f in frames], ignore_index=True)
    for c, values in merged.items():
        flows[c] = values
    # "YYYY-MM-DD HH:MM:SS" sorts correctly as text; stable keeps file order for same-second ties
    flows = flows.sort_values("timestamp", kind="stable").reset_index(drop=True)[list(_COLMAP.values())]
    if cache_path:
        Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
        pd.to_pickle({"version": CACHE_VERSION, "sources": sig, "flows": flows, "reports": reports}, cache_path)
    return flows, reports


def _num(x):
    if x is None or (isinstance(x, float) and (math.isnan(x) or math.isinf(x))):
        return None
    return int(x)


def _row_to_event(row, event_id: str) -> Event:
    return Event(
        event_id=event_id,
        timestamp=row["timestamp"],
        src_ip=row["src_ip"],
        dst_ip=row["dst_ip"],
        protocol=row["protocol"],
        **{f: _num(row[f]) for f in _NUMERIC},
    )


@dataclass
class Windows:
    """Every buildable window, as a table of row positions into the flows DataFrame.

    A window = `window` consecutive flows (in time order) from ONE source IP; a host's leftover
    tail shorter than `window` is dropped. Building this once makes counting, auditing and
    sampling all agree and keeps them fast (numpy instead of a Python loop per window).
    """

    rows: np.ndarray  # (n_windows, window): positions in `flows`
    n_attack: np.ndarray  # attack flows per window
    family: np.ndarray  # most common attack label in the window (alphabetical on ties); None if benign
    host: np.ndarray  # the source IP

    @property
    def window(self) -> int:
        return self.rows.shape[1]

    @property
    def malicious(self) -> np.ndarray:
        return self.n_attack > 0  # rule: malicious if ANY flow is an attack

    @property
    def mixed(self) -> np.ndarray:
        return self.malicious & (self.n_attack < self.window)  # malicious AND contains benign flows


def make_windows(flows: pd.DataFrame, window: int = 8) -> Windows:
    host_codes, host_names = pd.factorize(flows["src_ip"])
    order = np.argsort(host_codes, kind="stable")  # flows grouped by host, still in time order within a host
    counts = np.bincount(host_codes)
    starts = np.cumsum(counts) - counts
    blocks = [
        order[s : s + (c // window) * window].reshape(-1, window)
        for s, c in zip(starts, counts)
        if c >= window
    ]
    rows = np.vstack(blocks) if blocks else np.empty((0, window), dtype=np.int64)

    # label codes numbered alphabetically so "most common attack label" ties break deterministically
    lab_codes, lab_names = pd.factorize(flows["label"].astype(str))
    rank = np.argsort(np.argsort(lab_names.to_numpy(dtype=str)))
    lab_codes = rank[lab_codes]
    names = np.empty(len(lab_names), dtype=object)
    names[rank] = lab_names.to_numpy(dtype=object)
    benign_ids = [i for i, n in enumerate(names) if n.upper() == "BENIGN"]

    in_window = lab_codes[rows]  # (n_windows, window)
    per_label = np.stack([(in_window == k).sum(1) for k in range(len(names))], axis=1)
    n_benign = per_label[:, benign_ids].sum(1) if benign_ids else np.zeros(len(rows), dtype=int)
    n_attack = window - n_benign
    per_label[:, benign_ids] = -1  # never pick BENIGN as the "family"
    family = np.where(n_attack > 0, names[per_label.argmax(1)], None)
    host = host_names.to_numpy(dtype=object)[host_codes[rows[:, 0]]]
    return Windows(rows=rows, n_attack=n_attack, family=family, host=host)


def count_windows(flows: pd.DataFrame, window: int = 8, windows: Windows | None = None) -> dict:
    """How many benign / malicious windows can be built, and from which attack families.

    A window is malicious if ANY flow in it is an attack; `malicious_mixed` counts those that
    also contain benign flows. Its family is the most common attack label in the window.
    """
    w = windows or make_windows(flows, window)
    fam = Counter(w.family[w.malicious].tolist())
    return {
        "window": w.window,
        "flows": int(len(flows)),
        "benign": int((~w.malicious).sum()),
        "malicious": int(w.malicious.sum()),
        "malicious_mixed": int(w.mixed.sum()),
        "families": dict(sorted(fam.items())),
    }


def build_scenarios(
    flows: pd.DataFrame,
    n_scenarios: int = 300,
    window: int = 8,
    malicious_frac: float = 0.5,
    seed: int = 42,
) -> list[Scenario]:
    """Simple random sample (a fixed malicious fraction) -- used for quick tries and tests.

    The real, stratified, dev/test sampling protocol lives in data/protocol.py.
    """
    rng = random.Random(seed)
    wins = make_windows(flows, window)
    mal_pool = np.flatnonzero(wins.malicious).tolist()
    benign_pool = np.flatnonzero(~wins.malicious).tolist()
    n_mal = min(len(mal_pool), round(n_scenarios * malicious_frac))
    n_ben = min(len(benign_pool), n_scenarios - n_mal)
    picks = rng.sample(mal_pool, n_mal) + rng.sample(benign_pool, n_ben)
    rng.shuffle(picks)
    return scenarios_from_windows(flows, wins, picks)


def scenarios_from_windows(
    flows: pd.DataFrame, wins: Windows, window_ids: list[int], scenario_ids: list[str] | None = None
) -> list[Scenario]:
    """Turn chosen windows into Scenarios (ground truth stored on the Scenario, hidden by agent_view)."""
    scenarios = []
    for i, w in enumerate(window_ids):
        sid = scenario_ids[i] if scenario_ids else f"scn-{i:04d}"
        chunk = flows.iloc[wins.rows[w]]
        events = [_row_to_event(r, f"{sid}-e{j:02d}") for j, (_, r) in enumerate(chunk.iterrows())]
        scenarios.append(
            Scenario(
                scenario_id=sid,
                events=events,
                label="malicious" if wins.malicious[w] else "benign",
                attack_family=wins.family[w],
                context={"source_dataset": "CIC-IDS2017"},
            )
        )
    return scenarios


def save_scenarios(scenarios: list[Scenario], path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for s in scenarios:
            f.write(json.dumps(s.to_dict()) + "\n")


def load_scenarios(path: str | Path) -> list[Scenario]:
    with open(path, encoding="utf-8") as f:
        return [Scenario.from_dict(json.loads(line)) for line in f if line.strip()]


def synthetic_flows(n_hosts: int = 12, flows_per_host: int = 24, seed: int = 0) -> pd.DataFrame:
    """Tiny CIC-shaped dataset for tests and for trying the pipeline before downloading the real one."""
    rng = random.Random(seed)
    rows = []
    for h in range(n_hosts):
        attacker = h % 3 == 0
        ip = f"192.168.10.{h + 10}"
        for i in range(flows_per_host):
            bad = attacker and i >= flows_per_host // 2
            rows.append(
                {
                    "Source IP": ip,
                    "Source Port": rng.randint(1024, 65535),
                    "Destination IP": f"10.0.0.{rng.randint(1, 5)}",
                    "Destination Port": rng.choice([22, 23]) if bad else rng.choice([80, 443, 53]),
                    "Protocol": 6,
                    "Timestamp": f"7/7/2017 {8 + h % 4}:{i:02d}:00",
                    "Flow Duration": rng.randint(100, 5_000_000),
                    "Total Fwd Packets": rng.randint(1, 3 if bad else 40),
                    "Total Backward Packets": rng.randint(0, 2 if bad else 40),
                    "Total Length of Fwd Packets": rng.randint(0, 200 if bad else 20000),
                    "Total Length of Bwd Packets": rng.randint(0, 100 if bad else 50000),
                    "Label": "SSH-Patator" if bad else "BENIGN",
                }
            )
    return pd.DataFrame(rows)

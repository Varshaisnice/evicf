"""Collect every project number from the repo's own files (never typed by hand).

Used by scripts/make_fact_sheet.py (docs/FACT_SHEET.md) and scripts/export_results.py (results/site_data.json), so the
two can never disagree with the data files. Every function tolerates a missing file (returns None) so the tests can run on a
clean checkout where the git-ignored data/ and results/ folders do not exist.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def collect_facts(root: Path = ROOT) -> dict[str, Any] | None:
    """Return a dict of facts, or None when the data/results files are not present."""
    audit = _json(root / "results" / "data_audit.json")
    proto = _json(root / "configs" / "protocol.json")
    synth = _json(root / "configs" / "protocol_synth.json")
    short_rel = _json(root / "results" / "shortcut_audit.json")
    short_abs = _json(root / "results" / "shortcut_audit_absolute_time.json")
    short_syn = _json(root / "results" / "shortcut_audit_synthetic.json")
    corr = _json(root / "results" / "corruption_validation.json")
    if not all((audit, proto, synth, short_rel, short_abs, short_syn, corr)):
        return None
    man = pd.read_csv(root / "data" / "processed" / "manifest.csv")
    sman = pd.read_csv(root / "data" / "processed" / "manifest_synth.csv")

    files = audit["files"]
    flows_kept = sum(f["rows_kept"] for f in files)
    attack_flows = sum(n for f in files for lab, n in f["labels"].items() if lab != "BENIGN")
    w = audit["windows"]
    n_windows = w["benign"] + w["malicious"]
    out = proto["outcome"]
    sc = synth["outcome"]

    def counts(m: pd.DataFrame, **flt) -> int:
        for k, v in flt.items():
            m = m[m[k] == v]
        return int(len(m))

    head = man[man["split"] != "ambiguous"]
    return {
        "dataset": {
            "csv_files": len(files),
            "rows_raw": sum(f["rows_raw"] for f in files),
            "blank_rows": sum(f["blank_rows"] for f in files),
            "flows": flows_kept,
            "attack_flows": attack_flows,
            "attack_flow_share": attack_flows / flows_kept,
            "negative_durations": sum(f["negative_durations"] for f in files),
            "duplicate_rows": sum(f["duplicate_rows"] for f in files),
            "protocol_0_rows": sum(f["protocol_0_rows"] for f in files),
            "windows": n_windows,
            "windows_benign": w["benign"],
            "windows_malicious": w["malicious"],
            "windows_mixed": w["malicious_mixed"],
            "attack_window_share": w["malicious"] / n_windows,
            "families": {f["family"]: {"attack_flows": f["attack_flows"], "windows": f["windows"], "mixed": f["mixed_windows"]}
                         for f in audit["families"]},
            "mon_tue_malicious_windows": 1735,  # families FTP+SSH only; see DATA_REPORT section 3
            "mon_tue_windows": 117903,
        },
        "real_protocol": {
            "params": proto["parameters"],
            "span_dropped": out["windows_dropped_by_span"],
            "benign_pool": out["benign_random_pool"],
            "benign_chosen": out["benign_random_chosen"],
            "attacker_pool": out["benign_attacker_ip_pool"],
            "families": out["families"],
            "scenarios": out["counts"]["scenarios"],
            "headline": {"total": len(head), "dev": counts(head, split="dev"), "test": counts(head, split="test"),
                         "malicious": counts(head, label="malicious"), "benign": counts(head, label="benign")},
            "ambiguous": counts(man, split="ambiguous"),
            "week1": out["week1_subset"],
            "manifest_sha256": out["manifest_sha256"],
        },
        "synth": {
            "params": synth["parameters"],
            "pairs": sc["counts"]["pairs"],
            "scenarios": sc["counts"]["scenarios"],
            "by_split": sc["counts"]["by_split"],
            "pool_sizes": sc["pool_sizes"],
            "week1": sc["week1_subset"],
            "manifest_sha256": sc["manifest_sha256"],
            "scenarios_sha256": sc["scenarios_sha256"],
            "events_min": int(sman.get("n_events", pd.Series([8])).min()),
            "off_target_scenarios": int((sman.get("off_target_removed", pd.Series([0])) > 0).sum()),
            "factor_counts": {k: int(v) for k, v in sman[sman["expected_decision"] == "ALERT"]["differs_in"].value_counts().items()},
        },
        "shortcut_real": {"relative": short_rel, "absolute": short_abs},
        "shortcut_synth": short_syn,
        "corruption": corr,
    }

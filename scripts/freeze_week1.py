"""Write configs/frozen_week1.json: everything that must not change between now and the end of the final run (DECISIONS D36). No model calls.

  python scripts/freeze_week1.py          # refuses to overwrite an existing freeze unless --force (and --force is for the owner, never for tuning)

Records: the model and settings, the full prompt hashes and the SHA-256 of every prompt file, the shared contract, the gate and verifier source files, the confidence
threshold, the seeds, the exact week-1 test scenario ids, the saved job list, and the evidence that no test scenario was read during dev.
`tests/test_frozen.py` fails if any of it changes afterwards.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.agents import gate
from evicf.agents.pipeline import CONF_ABSTAIN_BELOW, SYSTEMS
from evicf.agents.promptlib import CURRENT, PROMPT_DIR, prompt_hashes
from evicf.config import ROOT, Settings

FROZEN = ROOT / "configs" / "frozen_week1.json"
CODE_FILES = ("src/evicf/agents/gate.py", "src/evicf/agents/verifier.py", "src/evicf/agents/promptlib.py", "src/evicf/data/corruption.py")
INFORMATIONAL_FILES = ("src/evicf/agents/pipeline.py", "src/evicf/llm/client.py", "src/evicf/runner.py", "scripts/run_final.py")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if FROZEN.exists() and not args.force:
        raise SystemExit("configs/frozen_week1.json already exists: the freeze is not rewritten (use --force only if the owner says so).")
    s = Settings()
    real = pd.read_csv(s.manifest_path)
    syn = pd.read_csv(s.manifest_synth_path)
    real_ids = sorted(real[(real["split"] == "test") & (real["week1"].astype(bool))]["scenario_id"])
    syn_ids = sorted(syn[(syn["split"] == "test") & (syn["week1"].astype(bool))]["scenario_id"])
    jobs_path = ROOT / "results" / "final" / "jobs.json"
    jobs = json.loads(jobs_path.read_text(encoding="utf-8"))["jobs"]
    ntr = json.loads((ROOT / "results" / "final" / "no_test_reads.json").read_text(encoding="utf-8"))
    assert ntr["ok"], "no_test_reads.json says a test scenario was read; fix before freezing"
    prompt_files = sorted({f"{stem}.md" for stem in CURRENT.values()} | {p.name for p in PROMPT_DIR.glob("_c1_contract_v2.md")})
    doc = {
        "frozen_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "purpose": "week-1 final run on the TEST split; nothing here may change until the final report is written",
        "model": s.model, "backend": s.backend, "temperature": s.temperature, "max_rounds": 2, "thinking": "off (0 reasoning tokens observed on every dev call)",
        "pacing": {"requests_per_minute_cap": s.rpm_cap(), "tokens_per_minute_cap": s.tpm_cap(), "workers": s.workers},
        "confidence_threshold": CONF_ABSTAIN_BELOW,
        "gate_version": gate.GATE_VERSION,
        "gate_rules": "v2: R1 flip under irrelevant perturbation; R2 unsupported claim; R3 analyst abstains or names a blocking gap; R4 plausible what-if flips an UNSUPPORTED verdict only; R5 decisive verdict without citations (DECISIONS D20, D31)",
        "seed": s.seed, "corruption_seed": 42, "corruption_levels": [0, 0.3, 0.5],
        "systems": list(SYSTEMS),
        "prompt_hashes": prompt_hashes(),
        "prompt_files_sha256": {n: sha(PROMPT_DIR / n) for n in prompt_files},
        "frozen_code_sha256": {n: sha(ROOT / n) for n in CODE_FILES},
        "informational_code_sha256": {n: sha(ROOT / n) for n in INFORMATIONAL_FILES},
        "prices_per_1m_tokens_usd": {"input": s.price_in_per_m, "output": s.price_out_per_m, "status": "UNVERIFIED (given by the owner); all costs are estimates"},
        "spend": {"pause_at_estimated_usd": s.billing().get("pause_spend_usd"), "billing_config": "configs/billing.json"},
        "test_scenarios": {"real": real_ids, "synthetic": syn_ids},
        "real_strata_counts": real[real["scenario_id"].isin(real_ids)]["stratum"].str.split(":").str[0].value_counts().to_dict(),
        "job_list": {"path": "results/final/jobs.json", "sha256": sha(jobs_path), "jobs": len(jobs)},
        "manifests_sha256": {"manifest.csv": sha(s.manifest_path), "manifest_synth.csv": sha(s.manifest_synth_path)},
        "protocol_sha256": {"protocol.json": sha(s.protocol_path), "protocol_synth.json": sha(s.protocol_synth_path)},
        "no_test_reads_during_dev": {k: ntr[k] for k in ("files_scanned", "cache_tags_with_ids", "scenario_ids_seen", "unknown_ids", "test_ids_seen", "ok")},
        "no_test_reads_note": ("checked by scripts/verify_no_test_reads.py over all dev result files, traces, replay files, bake-off files, the call logs and the cache tags; "
                               "the runner also refuses non-dev ids (TestSplitBlocked). The cache stores replies, not prompts, so it cannot be searched further. "
                               "Rule baselines (plain code, no model) were evaluated on the test split earlier; that is not a model read."),
    }
    FROZEN.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    print(f"written {FROZEN.relative_to(ROOT)}; analyst {doc['prompt_hashes']['analyst'][:12]}; {len(real_ids)} real + {len(syn_ids)} synthetic test scenarios; {len(jobs)} jobs")


if __name__ == "__main__":
    main()

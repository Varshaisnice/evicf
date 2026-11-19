"""One-off B2 edit (DECISIONS D43): retitle and soften counterfactual wording in NON-frozen text files. Safe to delete after running; kept for the record."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NEW = "EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs"
NOTE = ("The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline "
        "(post-hoc twin analysis, docs/FINAL_REPORT.md section 9).")

EDITS = {
    "CLAUDE.md": [
        ("Working title: **EviCF: Counterfactual-Guided Evidence Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.**",
         f"Title (retitled 2026-11-04, DECISIONS D43): **{NEW}.** (Earlier working title: \"Counterfactual-Guided ...\"; retired because the final run showed no accuracy benefit from the counterfactual step.)"),
        ("A verdict is trustworthy only if the minimal evidence supporting it is present AND it survives counterfactual changes to\nmissing/ambiguous details. Counterfactual testing also decides which missing field to request next.",
         "A verdict should be given only if the minimal evidence supporting it is present and verified; otherwise the system abstains and requests the one most useful record.\n" + NOTE),
        ("plus minimal supporting evidence, counterfactual stability, and (if abstaining)", "plus minimal supporting evidence, the model-reported what-if explanation, and (if abstaining)"),
    ],
    "docs/PROJECT_BRIEF.md": [
        ("# EviCF: Counterfactual-Guided Evidence Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs", f"# {NEW}"),
        ("> A verdict is trustworthy only if the **minimal evidence** supporting it is present **and** it survives *counterfactual* changes to\n> missing or ambiguous details. Counterfactual testing also decides which missing field to request next.",
         "> A verdict should be given only if the **minimal evidence** supporting it is present and verified; otherwise the system should abstain and ask for the one record it needs.\n> The Counterfactual call adds a model-reported *what-if* explanation. " + NOTE),
        ("how stable the verdict was under the what-ifs, and,", "what the model reported when asked \"what if this detail were different?\" (an explanation feature, not a proven robustness check), and,"),
        ("| **ALERT** | The cited evidence checks out and the conclusion holds up under what-if tests. |", "| **ALERT** | The cited evidence checks out (plain-code Verifier) and the model's own what-if answers did not contradict it. |"),
    ],
    "src/evicf/__init__.py": [
        ('"""EviCF: counterfactual-guided evidence sufficiency reasoning for explainable network anomaly detection under incomplete logs."""',
         '"""EviCF: evidence-sufficiency reasoning for explainable network anomaly detection under incomplete logs."""'),
    ],
    "docs/ARCHITECTURE.md": [
        ("An ablation\nwithout the Counterfactual call is PLANNED. Counterfactual flips in v1 are *described by the model*, not re-executed (D21).",
         "An ablation\nwithout the Counterfactual call (`evicf_nocf`) was run in the final matrix and showed no accuracy benefit from the Counterfactual step. Counterfactual flips in v1 are *described by the model*, not re-executed (D21); "
         "they are a model-reported explanation feature, and their predicted flips were no better than a trivial baseline (post-hoc twin analysis, docs/FINAL_REPORT.md section 9)."),
    ],
    "docs/EVAL_PLAN.md": [
        ("| Ablation (one or two) | evicf without counterfactuals | 360 | only if time allows |", "| Ablation (one or two) | evicf without counterfactuals | 360 | DONE in the final run (`evicf_nocf`); see docs/FINAL_REPORT.md |"),
    ],
    "src/evicf/factdocs.py": [
        ("- Counterfactual flips in EviCF v1 are produced by the model describing what-if variants (not by re-running it on edited cases).",
         "- Counterfactual flips in EviCF v1 are produced by the model describing what-if variants (not by re-running it on edited cases). The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis)."),
        ("    return f\"\"\"# Fact sheet (facts only)\n", f"    return f\"\"\"# Fact sheet (facts only)\n\n**Project:** {NEW}.\n"),
    ],
}


def main() -> None:
    for rel, pairs in EDITS.items():
        p = ROOT / rel
        t = p.read_text(encoding="utf-8")
        for old, new in pairs:
            if old not in t:
                print("NOT FOUND in", rel, ":", old[:70].replace("\n", " "))
                continue
            t = t.replace(old, new, 1)
        p.write_text(t, encoding="utf-8")
        print("edited", rel)


if __name__ == "__main__":
    main()

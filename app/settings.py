"""Switches and paths for the demo app. Flip a feature here; no other file needs to change (spec 10.3)."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
REPLAY_FINAL = RESULTS / "replay_final"  # the frozen final run; the app only ever reads it
SITE_DATA = RESULTS / "site_data.json"
DEMO_CASES = RESULTS / "demo" / "demo_cases.json"
DOCS = ROOT / "docs"
CONTENT = Path(__file__).resolve().parent / "content"

FEATURES = {
    # False: picking a condition shows the case file and waits for Run, so the audience watches the trace before the verdict.
    # True: the saved result appears as soon as a control changes.
    "replay_autoload": False,
    "show_ablation": True,  # offer evicf_nocf in the system selector, labelled as an ablation
    "export_case": True,  # download button for the case report (FR-21)
    "large_text_toggle": True,  # presenter text size in the sidebar (FR-22)
}

# Seconds between trace rows when Replay plays a saved run step by step. Pacing only; never shown on screen.
REPLAY_PAUSE_S = {"call_started": 0.45, "call_finished": 0.25, "default": 0.3}

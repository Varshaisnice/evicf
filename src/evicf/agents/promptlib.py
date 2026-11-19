"""Versioned prompt files + their hashes.

Each prompt is a markdown file `<agent>_v<N>.md` in `agents/prompts/` with a `---SYSTEM---` and a `---USER---` section. The shared
reading contract (`_c1_contract.md`, the C1 wording) is inserted where `{{C1}}` appears. The prompt's hash is the SHA-256 of the
final system text plus the user template, so editing either the prompt OR the shared contract changes the hash. Results record
the hashes (`condition.prompt_hashes`): that is how we prove which prompts produced which numbers (DECISIONS D09).

Only the case view and evidence enter a prompt (via `render`): no label, family, expected decision, twin id or factor name exists in
any template, and `tests/test_agents_leakage.py` scans every rendered prompt to keep it that way.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROMPT_DIR = Path(__file__).parent / "prompts"
CURRENT = {  # agent -> prompt file stem. Changing a version here is a deliberate, recorded act (docs/PROMPT_LOG.md).
    "analyst": "analyst_v3",
    "counterfactual": "counterfactual_v2",
    "requester": "requester_v2",
    "baseline_single": "baseline_single_v2",
    "baseline_conf": "baseline_conf_v2",
}


@dataclass(frozen=True)
class Prompt:
    agent: str
    stem: str
    version: int
    system: str
    user_template: str
    sha256: str

    def render(self, **values: Any) -> tuple[str, str]:
        """Return (system, user). Values that are not strings are written as indented JSON.

        `{{CONTEXT_GUIDE}}` in the system text is filled from the case itself (see `context_guide`), so a prompt can never mention a record type the case
        does not have (DECISIONS D32).
        """
        system = self.system
        if "{{CONTEXT_GUIDE}}" in system:
            system = system.replace("{{CONTEXT_GUIDE}}", context_guide(values["view"]["context"] if "view" in values else {}))
        user = self.user_template
        for key, val in values.items():
            text = val if isinstance(val, str) else json.dumps(val, indent=2, ensure_ascii=False)
            user = user.replace("{{" + key.upper() + "}}", text)
        if "{{" in user:
            left = sorted({p.split("}}")[0] for p in user.split("{{")[1:]})
            raise ValueError(f"prompt {self.stem}: unfilled placeholders {left}")
        return system, user


def context_guide(context: dict) -> str:
    """The per-case paragraph that tells the model exactly which context this case has (and has not)."""
    keys = list(context)
    types = context.get("record_types_available")
    if types is None:  # real traffic: there are no authorisation records at all
        return (
            "CONTEXT IN THIS CASE\n"
            f"The context contains only: {', '.join(keys) or 'nothing'}. A key such as source_dataset only names where the data came from; it is not evidence.\n"
            "This case has NO authorisation records of any kind (no device roles, approved changes, scheduled jobs or access policy exist for it), so there is\n"
            "nothing to look up and nothing to request. Judge the activity from the events alone: what the flows look like (ports, counts, timing, sizes,\n"
            "repetition). Gaps can only be about event cells (missing, blurred or conflicting values); never list a record type as a gap and never ask for one.\n"
            "Choose ABSTAIN only if an event cell you really need is missing or blurred."
        )
    absent = [t for t in types if t not in context]
    lines = [
        "CONTEXT IN THIS CASE",
        f"Keys present in the context: {', '.join(keys)}.",
        f"Record types that exist in this environment (record_types_available): {', '.join(types)}.",
        ("Not provided (listed above but absent from the context, so UNKNOWN and requestable): " + ", ".join(absent) + ".") if absent
        else "Every listed record type is present in the context (a visible [] means nothing is on record).",
        "Hosts are named by role keys: src_host (the host that originates the events), dst_host (the host that receives them), other_host_1 / other_host_2",
        "(hosts that do not appear in the events). Besides the record types above the context holds some unrelated notes; ignore anything that is not an",
        "authorisation record or a device role.",
        "An authorisation record covers the activity only if ALL of these hold: it names src_host as the actor and dst_host as the target, its required role",
        "matches the role src_host really has (device_roles), every destination port in the events is in its ports, and its time window contains every event",
        "time. A record about another host, another role, other ports or another time window does not authorise this activity, even if it says \"approved\"",
        "or \"authorized\".",
    ]
    return "\n".join(lines)


def load_prompt(agent: str, prompt_dir: Path = PROMPT_DIR) -> Prompt:
    stem = CURRENT[agent]
    raw = (prompt_dir / f"{stem}.md").read_text(encoding="utf-8")
    version = int(stem.rsplit("_v", 1)[1])
    cv = version  # the shared contract has its own version: use the newest contract file that is not newer than this prompt
    while cv > 1 and not (prompt_dir / f"_c1_contract_v{cv}.md").exists():
        cv -= 1
    c1 = (prompt_dir / f"_c1_contract_v{cv}.md").read_text(encoding="utf-8").strip()
    system_part, user_part = raw.split("---USER---", 1)
    system = system_part.replace("---SYSTEM---", "", 1).strip().replace("{{C1}}", c1)
    user_template = user_part.strip()
    digest = hashlib.sha256((system + "\n=====\n" + user_template).encode("utf-8")).hexdigest()
    return Prompt(agent, stem, int(stem.rsplit("_v", 1)[1]), system, user_template, digest)


def all_prompts(prompt_dir: Path = PROMPT_DIR) -> dict[str, Prompt]:
    return {a: load_prompt(a, prompt_dir) for a in CURRENT}


def prompt_hashes(agents: list[str] | None = None) -> dict[str, str]:
    prompts = all_prompts()
    return {a: prompts[a].sha256 for a in (agents or list(prompts))}

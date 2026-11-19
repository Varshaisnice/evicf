"""Validation of the synthetic twin set: does it really have the properties the design promises?

`validate_synthetic` returns {check_name: [violations]}; an empty list means the check passed. It is used by the unit
tests (on a small hand-made world, including tests that deliberately break things to prove each check can fail) and by
scripts/validate_synthetic.py on the real saved set.

The checks, in plain words
  twins            two scenarios per twin_id, one BENIGN and one ALERT, same template / factor / split
  identical_events the twins' events are identical apart from event ids
  one_factor       the twins' contexts differ in exactly ONE top-level key, and it is the declared decisive key
  oracle           an independent plain-code judge reproduces every expected_decision from events + context
  distractors      irrelevant keys are never decisive, and deleting them does not change the oracle's verdict
  no_ground_truth  no hidden field name or value appears in any agent view (raw/anon, normal/withheld)
  no_ip            no IP address in any context, and none in any anonymised view or anonymised store
  decisive_keys    every decisive key exists, is hidden in the withheld view, and request_context returns it
  empty_vs_missing a visible empty list means "evidence of absence"; a withheld key is ABSENT (never a placeholder [])
  store_matches    store answers equal what the agent sees
  ids              scenario and event ids are unique
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

import pandas as pd

from ..schemas import Scenario
from .anonymise import anonymise_scenario
from .store import EvidenceStore
from .synth import AUTH_KEYS, TEMPLATES, oracle_decision, withhold_decisive_context

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
GROUND_TRUTH_KEYS = (
    "label", "attack_family", "source", "template", "twin_id", "expected_decision", "decisive_context_keys",
    "irrelevant_context_keys", "differs_in", "week1", "split",
)


def _all_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _all_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _all_keys(v)


def _events_without_ids(s: Scenario) -> list[dict]:
    return [{k: v for k, v in e.to_dict().items() if k != "event_id"} for e in s.events]


def expected_decisive_key(s: Scenario) -> str:
    return "device_roles" if s.differs_in == "role_mismatch" else TEMPLATES[s.template].auth_key


def validate_synthetic(
    raw: list[Scenario],
    anon: list[Scenario],
    manifest: pd.DataFrame,
    raw_store: EvidenceStore | None = None,
    anon_store: EvidenceStore | None = None,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for name in ("twins", "identical_events", "one_factor", "oracle", "distractors", "no_ground_truth", "no_ip",
                 "decisive_keys", "empty_vs_missing", "store_matches", "ids"):
        out[name] = []
    split_of = dict(zip(manifest["scenario_id"], manifest["split"]))

    # ---- ids
    ids = [s.scenario_id for s in raw]
    if len(ids) != len(set(ids)):
        out["ids"].append("duplicate scenario ids")
    eids = [e.event_id for s in raw for e in s.events]
    if len(eids) != len(set(eids)):
        out["ids"].append("duplicate event ids")
    if [s.scenario_id for s in anon] != ids:
        out["ids"].append("anon set does not list the same scenarios in the same order")

    # ---- twins
    pairs: dict[str, list[Scenario]] = defaultdict(list)
    for s in raw:
        pairs[s.twin_id].append(s)
    for tid, tw in pairs.items():
        if len(tw) != 2 or {s.expected_decision for s in tw} != {"BENIGN", "ALERT"}:
            out["twins"].append(f"{tid}: not exactly one BENIGN and one ALERT twin")
            continue
        a, b = tw
        if (a.template, a.differs_in, a.decisive_context_keys, a.irrelevant_context_keys) != (
            b.template, b.differs_in, b.decisive_context_keys, b.irrelevant_context_keys
        ):
            out["twins"].append(f"{tid}: twins disagree on template / factor / decisive / irrelevant keys")
        if split_of.get(a.scenario_id) != split_of.get(b.scenario_id):
            out["twins"].append(f"{tid}: twins are in different splits")
        if _events_without_ids(a) != _events_without_ids(b):
            out["identical_events"].append(f"{tid}: events differ")
        differing = sorted(k for k in set(a.context) | set(b.context) if a.context.get(k) != b.context.get(k))
        want = expected_decisive_key(a)
        if differing != [want]:
            out["one_factor"].append(f"{tid} ({a.differs_in}): contexts differ in {differing}, expected exactly [{want!r}]")
        if a.decisive_context_keys != [want]:
            out["one_factor"].append(f"{tid}: decisive_context_keys {a.decisive_context_keys} != [{want!r}]")
        if list(a.context) != list(b.context):
            out["one_factor"].append(f"{tid}: context key order differs between twins (position would be a tell)")

    # ---- per scenario
    for s, sa in zip(raw, anon):
        if oracle_decision(s) != s.expected_decision:
            out["oracle"].append(f"{s.scenario_id}: oracle says {oracle_decision(s)}, expected {s.expected_decision}")
        if oracle_decision(sa) != s.expected_decision:
            out["oracle"].append(f"{s.scenario_id}: oracle disagrees on the anonymised copy")
        bad = set(s.irrelevant_context_keys) & (set(AUTH_KEYS) | {"device_roles"} | set(s.decisive_context_keys))
        if bad:
            out["distractors"].append(f"{s.scenario_id}: irrelevant keys {sorted(bad)} are also decisive-type keys")
        stripped = Scenario(s.scenario_id, s.events, s.label, context={k: v for k, v in s.context.items() if k not in s.irrelevant_context_keys})
        if oracle_decision(stripped) != s.expected_decision:
            out["distractors"].append(f"{s.scenario_id}: deleting the distractors changes the verdict")
        missing_irrelevant = [k for k in s.irrelevant_context_keys if k not in s.context]
        if missing_irrelevant:
            out["distractors"].append(f"{s.scenario_id}: listed irrelevant keys not in context: {missing_irrelevant}")

        # ground truth / IP leaks in every kind of view
        if IPV4.search(json.dumps(s.context)):
            out["no_ip"].append(f"{s.scenario_id}: an IP address appears in the context")
        forbidden = [s.twin_id, s.template, s.differs_in, "synthetic", '"ALERT"', '"BENIGN"', '"malicious"',
                     TEMPLATES[s.template].malicious_kind]
        for tag, scn, withhold in (("raw", s, False), ("anon", sa, False), ("raw+withheld", s, True), ("anon+withheld", sa, True)):
            view = (withhold_decisive_context(scn) if withhold else scn).agent_view()
            if set(view) != {"scenario_id", "context", "events"}:
                out["no_ground_truth"].append(f"{s.scenario_id}/{tag}: unexpected view fields {sorted(view)}")
            keys = set(_all_keys(view))
            leaked_keys = sorted(keys & set(GROUND_TRUTH_KEYS))
            if leaked_keys:
                out["no_ground_truth"].append(f"{s.scenario_id}/{tag}: ground-truth keys visible {leaked_keys}")
            text = json.dumps(view)
            leaked = [v for v in forbidden if v and v in text]
            if leaked:
                out["no_ground_truth"].append(f"{s.scenario_id}/{tag}: ground-truth values visible {leaked}")
            if tag.startswith("anon") and IPV4.search(text):
                out["no_ip"].append(f"{s.scenario_id}/{tag}: IP address visible in the anonymised view")

        # decisive keys, withheld semantics
        full = s.context
        w_view = withhold_decisive_context(s).agent_view()["context"]
        for key in s.decisive_context_keys:
            if key not in full:
                out["decisive_keys"].append(f"{s.scenario_id}: decisive key {key!r} not in the full context")
            if key in w_view:
                out["decisive_keys"].append(f"{s.scenario_id}: decisive key {key!r} still visible in the withheld view")
            if "record_types_available" not in w_view:
                out["decisive_keys"].append(f"{s.scenario_id}: the record-type catalogue is missing from the withheld view")
            for store, name in ((raw_store, "raw"), (anon_store, "anon")):
                if store is not None and store.request_context(s.scenario_id, key) != full.get(key):
                    out["decisive_keys"].append(f"{s.scenario_id}: {name} store does not return the decisive key {key!r}")
        others_changed = [k for k in full if k not in s.decisive_context_keys and w_view.get(k) != full[k]]
        if others_changed:
            out["decisive_keys"].append(f"{s.scenario_id}: withholding also changed {others_changed}")
        if s.differs_in == "authorization_missing" and s.expected_decision == "ALERT":
            key = s.decisive_context_keys[0]
            if full.get(key) != []:
                out["empty_vs_missing"].append(f"{s.scenario_id}: 'missing authorisation' should be a visible empty list in the full view")
            if key in w_view:
                out["empty_vs_missing"].append(f"{s.scenario_id}: withheld view must have NO placeholder for {key!r}")

        # store answers == agent view
        for store, scn, name in ((raw_store, s, "raw"), (anon_store, sa, "anon")):
            if store is None:
                continue
            for ev in scn.agent_view()["events"]:
                for f in ("timestamp", "src_ip", "dst_ip", "dst_port", "fwd_bytes"):
                    if store.request_field(scn.scenario_id, ev["event_id"], f) != ev[f]:
                        out["store_matches"].append(f"{scn.scenario_id}/{name}/{ev['event_id']}.{f}")
            if name == "anon" and IPV4.search(json.dumps(store.get_scenario(scn.scenario_id).to_dict())):
                out["no_ip"].append(f"{scn.scenario_id}: IP address inside the anonymised store")
    return dict(out)


def anonymised_copy(scenarios: list[Scenario]) -> list[Scenario]:
    return [anonymise_scenario(s) for s in scenarios]

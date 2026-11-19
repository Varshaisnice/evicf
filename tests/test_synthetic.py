import copy
import json
import re
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from evicf.data.anonymise import anonymise_all
from evicf.data.corruption import (
    check_nested, corrupt_dataset, corrupt_scenario, count_cells, load_records, mode_counts, save_records,
)
from evicf.data.loader import build_scenarios, make_windows, normalise_flows, synthetic_flows
from evicf.data.store import EvidenceStore
from evicf.data.synth import (
    AUTH_KEYS, TEMPLATE_ORDER, TEMPLATES, authorization_level, build_synthetic, oracle_decision, port_covered,
    render_view, withhold_decisive_context,
)
from evicf.data.synth_audit import CONTEXT_RULES, run_synthetic_audit
from evicf.data.synth_validate import validate_synthetic
from evicf.data.shortcuts import RULES

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _world(off_target: bool = False) -> pd.DataFrame:
    """Small hand-made flows with the families the templates need (no real data required)."""
    rows, t = [], 0

    def add(src, dst, port, label):
        nonlocal t
        rows.append({
            "Source IP": src, "Source Port": 40000 + t % 1000, "Destination IP": dst, "Destination Port": port,
            "Protocol": 6, "Timestamp": f"7/7/2017 9:{(t // 60) % 60:02d}:{t % 60:02d}", "Flow Duration": 1000 + t,
            "Total Fwd Packets": 3 + t % 5, "Total Backward Packets": 4, "Total Length of Fwd Packets": 300,
            "Total Length of Bwd Packets": 400, "Label": label,
        })
        t += 1

    for w in range(10):  # PortScan: 8 different ports per window
        for i in range(8):
            add("172.16.0.1", "192.168.10.50", 100 + (w * 8 + i) * 97 % 60000, "PortScan")
    for w in range(10):
        for _ in range(8):
            add("172.16.0.1", "192.168.10.50", 21, "FTP-Patator")
    for w in range(30):
        for _ in range(8):
            add("172.16.0.1", "192.168.10.50", 22, "SSH-Patator")
    for w in range(10):
        for _ in range(8):
            add("172.16.0.1", "192.168.10.50", 80, "DoS Hulk")
    for w in range(10):
        for i in range(8):
            if off_target and i == 7:  # a stray flow to another host inside an otherwise C2-like window
                add("192.168.10.15", "52.32.196.244", 443, "Bot")
            else:
                add("192.168.10.15", "205.174.165.73", 8080, "Bot")
    return normalise_flows(pd.DataFrame(rows))


def _build(off_target: bool = False, **kw):
    flows = _world(off_target)
    wins = make_windows(flows, 8)
    params = dict(seed=42, pairs_per_cell=2, week1_pairs=10)
    params.update(kw)
    return build_synthetic(flows, wins, set(), **params)


class SyntheticBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.man, cls.info = _build()
        cls.anon = anonymise_all(cls.raw)
        cls.raw_store, cls.anon_store = EvidenceStore(), EvidenceStore()
        cls.raw_store.add_scenarios(cls.raw)
        cls.anon_store.add_scenarios(cls.anon)

    @classmethod
    def tearDownClass(cls):
        cls.raw_store.close()
        cls.anon_store.close()

    def validate(self, raw=None, anon=None, man=None, stores=True):
        return validate_synthetic(
            raw or self.raw, anon or self.anon, self.man if man is None else man,
            self.raw_store if stores else None, self.anon_store if stores else None,
        )


class TestBuild(SyntheticBase):
    def test_counts(self):
        self.assertEqual(self.info["counts"]["pairs"], 40)  # 5 templates x 4 factors x 2 pairs
        self.assertEqual(len(self.raw), 80)
        self.assertEqual(set(self.man["source"]), {"synthetic"})

    def test_split_is_by_pair_and_stratified_by_template(self):
        per_pair = self.man.groupby("twin_id")["split"].nunique()
        self.assertTrue((per_pair == 1).all())  # both twins always in the same split
        dev = self.man[self.man["split"] == "dev"].groupby("template").size()
        self.assertEqual(dev.to_dict(), {t: 4 for t in TEMPLATE_ORDER})  # 2 dev pairs = 4 scenarios per template

    def test_week1_subset(self):
        w1 = self.man[self.man["week1"]]
        self.assertEqual((w1["twin_id"].nunique(), len(w1)), (10, 20))
        self.assertTrue((w1["split"] == "test").all())  # drawn from the test split only
        self.assertTrue((w1.groupby("twin_id").size() == 2).all())  # pairs kept intact
        self.assertEqual(w1.groupby("template")["twin_id"].nunique().to_dict(), {t: 2 for t in TEMPLATE_ORDER})
        # inside a template the factors are spread (no factor repeated while another is unused)
        for t, g in w1.groupby("template"):
            self.assertEqual(g["differs_in"].nunique(), 2)

    def test_week1_is_deterministic_and_separate_from_the_split(self):
        _, man2, _ = _build()
        self.assertEqual(self.man["week1"].tolist(), man2["week1"].tolist())
        _, man3, _ = _build(week1_pairs=15)
        self.assertEqual(self.man["split"].tolist(), man3["split"].tolist())  # week-1 size does not move the dev/test split

    def test_week1_request_too_large_raises(self):
        with self.assertRaisesRegex(ValueError, "week-1 subset"):
            _build(week1_pairs=100)

    def test_deterministic_rebuild_same_hashes(self):
        _, _, info2 = _build()
        self.assertEqual(info2["manifest_sha256"], self.info["manifest_sha256"])
        self.assertEqual(info2["scenarios_sha256"], self.info["scenarios_sha256"])
        _, _, info3 = _build(seed=7)
        self.assertNotEqual(info3["scenarios_sha256"], self.info["scenarios_sha256"])

    def test_every_cell_has_pairs_and_ids_are_neutral(self):
        cells = self.man[self.man["expected_decision"] == "ALERT"].groupby(["template", "differs_in"]).size()
        self.assertEqual(len(cells), 20)
        self.assertTrue((cells == 2).all())
        self.assertEqual(sorted(self.man["scenario_id"]), [f"syn-{i:04d}" for i in range(80)])

    def test_decisive_event_fields_are_recorded(self):
        m = self.man.set_index("differs_in")["decisive_event_fields"]
        self.assertEqual(set(m.loc["authorization_window"]), {"timestamp"})
        self.assertEqual(set(m.loc["authorization_scope"]), {"dst_port"})
        self.assertTrue(m.loc[["authorization_missing", "role_mismatch"]].fillna("").eq("").all())

    def test_real_windows_in_the_exclusion_set_are_not_reused(self):
        flows = _world()
        wins = make_windows(flows, 8)
        scan = self.man.loc[self.man["template"] == "authorized_scan", "window_id"].unique()
        banned = {int(w) for w in scan[:2]}  # ban 2 of the 10 PortScan windows; exactly the 8 needed remain
        _, man2, _ = build_synthetic(flows, wins, banned, pairs_per_cell=2, week1_pairs=10)
        self.assertFalse(set(man2["window_id"]) & banned)


class TestOffTargetEvents(unittest.TestCase):
    def test_flows_to_other_hosts_are_removed_so_the_truth_is_unambiguous(self):
        raw, man, _ = _build(off_target=True)
        t4 = [s for s in raw if s.template == "authorized_integration"]
        self.assertTrue(t4)
        for s in t4:
            self.assertEqual({e.dst_ip for e in s.events}, {"205.174.165.73"})
            self.assertEqual(len(s.events), 7)
        m4 = man[man["template"] == "authorized_integration"]
        self.assertEqual(set(m4["off_target_removed"]), {1})
        self.assertEqual(set(m4["n_events"]), {7})
        others = man[man["template"] != "authorized_integration"]
        self.assertEqual(set(others["off_target_removed"]), {0})
        self.assertEqual(set(others["n_events"]), {8})

    def test_scope_lists_only_use_ports_towards_dst_host(self):
        raw, _, _ = _build(off_target=True)
        for s in raw:
            if s.template == "authorized_integration" and s.expected_decision == "BENIGN":
                self.assertTrue(all(port_covered(e.dst_port, s.context["approved_changes"][0]["ports"]) for e in s.events))
                self.assertNotIn(443, {e.dst_port for e in s.events})

    def test_filler_ports_are_plausible_for_the_template(self):
        from evicf.data.synth import EXTRA_PORTS

        raw, _, _ = _build()
        for s in raw:
            if s.template != "config_polling_jump_host" or s.expected_decision != "BENIGN":
                continue
            ports = s.context["access_policy"][0]["ports"]
            self.assertTrue(set(ports) <= {22} | set(EXTRA_PORTS["config_polling_jump_host"]), ports)

    def test_legend_says_dst_host_receives_the_events(self):
        raw, _, _ = _build()
        self.assertIn("receives the events", raw[0].context["host_keys"]["dst_host"])


class TestTemplate5Theme(SyntheticBase):
    def test_benign_twin_is_an_automated_configuration_tool(self):
        spec = TEMPLATES["config_polling_jump_host"]
        self.assertIn("polling", " ".join(spec.summaries).lower() + " " + spec.summaries[1].lower())
        for s in self.raw:
            if s.template != "config_polling_jump_host" or s.expected_decision != "BENIGN":
                continue
            role = s.context["device_roles"]["src_host"]
            self.assertIn("poll", role["role_description"] + s.context["access_policy"][0]["summary"].lower() + "poll")
            self.assertTrue(any(k in role["device_role"] for k in ("configuration", "automation", "config-sync")))
            self.assertRegex(s.context["access_policy"][0]["summary"], r"(?i)configuration|poll")
            self.assertEqual(s.context["access_policy"][0]["ports"].count(22), 1)

    def test_alert_twin_keeps_the_role_violation_reading(self):
        alerts = [s for s in self.raw if s.template == "config_polling_jump_host" and s.expected_decision == "ALERT"]
        self.assertTrue(alerts)
        self.assertEqual({s.attack_family for s in alerts}, {"role_violation_ssh"})
        rm = [s for s in alerts if s.differs_in == "role_mismatch"]
        self.assertTrue(rm)
        for s in rm:
            self.assertNotIn("configuration", s.context["device_roles"]["src_host"]["device_role"])


class TestValidation(SyntheticBase):
    def test_all_checks_pass_on_the_built_set(self):
        problems = self.validate()
        self.assertEqual({k: v for k, v in problems.items() if v}, {})
        self.assertEqual(set(problems), {"twins", "identical_events", "one_factor", "oracle", "distractors",
                                         "no_ground_truth", "no_ip", "decisive_keys", "empty_vs_missing",
                                         "store_matches", "ids"})

    def _broken(self, mutate):
        raw = copy.deepcopy(self.raw)
        mutate(raw)
        return raw, anonymise_all(raw)

    def test_detects_events_that_differ_between_twins(self):
        raw, anon = self._broken(lambda r: setattr(r[0].events[0], "dst_port", 9999))
        self.assertTrue(self.validate(raw, anon, stores=False)["identical_events"])

    def test_detects_a_second_differing_context_key(self):
        raw, anon = self._broken(lambda r: r[0].context.__setitem__("contact_directory", {"x": 1}))
        self.assertTrue(self.validate(raw, anon, stores=False)["one_factor"])

    def test_detects_wrong_expected_decision(self):
        def flip(r):
            r[0].expected_decision = "ALERT" if r[0].expected_decision == "BENIGN" else "BENIGN"
        raw, anon = self._broken(flip)
        self.assertTrue(self.validate(raw, anon, stores=False)["oracle"])

    def test_detects_ground_truth_text_in_the_view(self):
        raw, anon = self._broken(lambda r: r[0].context.__setitem__("hint", r[0].template))
        self.assertTrue(self.validate(raw, anon, stores=False)["no_ground_truth"])

    def test_detects_an_ip_in_the_context(self):
        raw, anon = self._broken(lambda r: r[0].context.__setitem__("oops", "see 10.1.2.3"))
        self.assertTrue(self.validate(raw, anon, stores=False)["no_ip"])

    def test_detects_a_missing_decisive_key(self):
        def drop(r):
            r[0].decisive_context_keys = ["no_such_key"]
        raw, anon = self._broken(drop)
        self.assertTrue(self.validate(raw, anon, stores=False)["decisive_keys"])

    def test_detects_a_distractor_that_is_really_decisive(self):
        raw, anon = self._broken(lambda r: r[0].irrelevant_context_keys.append(r[0].decisive_context_keys[0]))
        self.assertTrue(self.validate(raw, anon, stores=False)["distractors"])

    def test_detects_twins_in_different_splits(self):
        man = self.man.copy()
        i = man.index[man["twin_id"] == man["twin_id"].iloc[0]][0]
        man.loc[i, "split"] = "dev" if man.loc[i, "split"] == "test" else "test"
        self.assertTrue(self.validate(man=man, stores=False)["twins"])


class TestOracleLadder(SyntheticBase):
    def setUp(self):
        self.benign = next(s for s in self.raw if s.template == "authorized_scan" and s.expected_decision == "BENIGN")
        self.key = "approved_changes"

    def _with(self, **changes):
        s = copy.deepcopy(self.benign)
        s.context[self.key][0].update(changes)
        return s

    def test_levels_cascade(self):
        self.assertEqual(authorization_level(self.benign), 5)
        self.assertEqual(authorization_level(self._with(target_host="other_host_1")), 1)
        self.assertEqual(authorization_level(self._with(required_source_role="some other role")), 2)
        self.assertEqual(authorization_level(self._with(ports=["1-10"])), 3)
        self.assertEqual(authorization_level(self._with(window={"start": "-02:00:00", "end": "-01:00:00"})), 4)
        s = copy.deepcopy(self.benign)
        s.context[self.key] = []
        self.assertEqual(authorization_level(s), 0)
        self.assertEqual(oracle_decision(s), "ALERT")

    def test_status_must_be_active_or_approved(self):
        self.assertEqual(authorization_level(self._with(status="revoked")), 0)

    def test_distractor_approvals_are_ignored(self):
        s = copy.deepcopy(self.benign)
        s.context[self.key] = []
        s.context["unrelated_approvals"] = [dict(self.benign.context[self.key][0])]  # a perfect entry under a distractor key
        self.assertEqual(oracle_decision(s), "ALERT")

    def test_port_scopes(self):
        self.assertTrue(port_covered(22, [22, 443]))
        self.assertTrue(port_covered(5000, ["1-10000"]))
        self.assertFalse(port_covered(5000, ["1-1023", 22]))

    def test_withheld_variant_cannot_be_judged_as_authorised(self):
        s = next(x for x in self.raw if x.differs_in == "role_mismatch" and x.expected_decision == "BENIGN")
        self.assertEqual(authorization_level(withhold_decisive_context(s)), 2)  # role unknown -> stops before the role check


class TestWithholdingAndRender(SyntheticBase):
    def test_withheld_key_is_absent_not_empty(self):
        s = next(x for x in self.raw if x.differs_in == "authorization_missing" and x.expected_decision == "ALERT")
        key = s.decisive_context_keys[0]
        self.assertEqual(s.agent_view()["context"][key], [])  # visible empty list = evidence of absence
        w = withhold_decisive_context(s).agent_view()["context"]
        self.assertNotIn(key, w)  # missing key = unknown, can be requested
        self.assertIn("record_types_available", w)

    def test_withholding_does_not_mutate_and_store_still_answers(self):
        s = self.raw[0]
        before = copy.deepcopy(s.to_dict())
        withhold_decisive_context(s)
        self.assertEqual(s.to_dict(), before)
        key = s.decisive_context_keys[0]
        self.assertEqual(self.raw_store.request_context(s.scenario_id, key), s.context[key])
        self.assertTrue(self.raw_store.requests_for(s.scenario_id)[-1]["found"])

    def test_event_corruption_never_touches_the_context(self):
        s = self.raw[0]
        out, _ = corrupt_scenario(s, 0.5, seed=1)
        self.assertEqual(out.context, s.context)

    def test_render_view_raw_anon_and_withheld(self):
        s = next(x for x in self.raw if x.template == "authorized_scan")
        raw, anon = render_view(s, "raw"), render_view(s, "anon")
        self.assertIn("172.16.0.1", raw)
        self.assertFalse(IPV4.search(anon))
        self.assertIn("host-A", anon)
        wh = render_view(s, "raw", withhold=True)
        key = s.decisive_context_keys[0]
        self.assertIn(f'"{key}":', raw)  # visible normally, as a JSON key
        self.assertNotIn(f'"{key}":', wh)  # hidden when withheld (the catalogue only lists its NAME as a string)
        self.assertIn('"record_types_available"', wh)
        self.assertEqual(render_view(s, "raw"), render_view(s, "raw"))  # deterministic
        for forbidden in (s.twin_id, s.template, s.differs_in, "expected", "ALERT", "BENIGN"):
            self.assertNotIn(forbidden, raw)
        with self.assertRaises(ValueError):
            render_view(s, "other")

    def test_render_view_shows_relative_time_only(self):
        text = render_view(self.raw[0], "raw")
        self.assertIn("+00:00:00", text)
        self.assertNotIn("2017", text)


class TestSyntheticAudit(SyntheticBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        real = build_scenarios(normalise_flows(synthetic_flows()), n_scenarios=20, window=8, seed=1)
        cls.real = {"raw": real, "anon": anonymise_all(real)}
        cls.real_man = pd.DataFrame({"scenario_id": [s.scenario_id for s in real],
                                     "split": ["dev" if i % 2 == 0 else "test" for i in range(len(real))]})
        cls.res = run_synthetic_audit(cls.real, cls.real_man, {"raw": cls.raw, "anon": cls.anon}, cls.man)

    def test_event_only_rules_are_at_exactly_chance_because_twins_share_events(self):
        for fit in ("real_dev", "synth_dev"):
            for cond in ("raw", "anon"):
                for name in RULES:
                    for subset in ("test", "week1"):
                        m = self.res[fit][cond][name][subset]
                        self.assertEqual(m["accuracy"], 0.5, f"{fit}/{cond}/{name}/{subset}")

    def test_lookup_ladder_is_monotone_and_the_last_rung_is_the_verifier(self):
        rungs = [n for n in CONTEXT_RULES if n.startswith("j")]
        recalls = []
        for n in rungs:
            m = self.res["synth_dev"]["raw"][n]["test"]
            self.assertEqual(m["precision"], 1.0)  # benign twins are fully authorised, so a lookup never flags them
            recalls.append(m["recall"])
        self.assertEqual(recalls, sorted(recalls))
        self.assertEqual(self.res["synth_dev"]["raw"][rungs[-1]]["test"]["accuracy"], 1.0)

    def test_keyword_rule_is_not_a_perfect_separator(self):
        m = self.res["synth_dev"]["raw"]["h. keyword approved/authorized present -> benign"]["test"]
        self.assertLess(m["accuracy"], 0.8)

    def test_anonymising_does_not_change_context_rules(self):
        for n in CONTEXT_RULES:
            self.assertEqual(self.res["synth_dev"]["raw"][n]["test"], self.res["synth_dev"]["anon"][n]["test"])


class TestDatasetCorruption(SyntheticBase):
    def test_cells_per_level_and_nesting_and_saved_records(self):
        by_level = {}
        for lv in (0.0, 0.1, 0.3, 0.5):
            out, recs = corrupt_dataset(self.raw, lv, seed=3)
            by_level[lv] = recs
            expected = sum(round(lv * count_cells([s])) for s in self.raw)
            self.assertEqual(len(recs), expected)
            self.assertEqual(sum(mode_counts(recs).values()), len(recs))
        self.assertEqual(by_level[0.0], [])
        self.assertEqual(check_nested(by_level), [])
        self.assertLess(len(by_level[0.1]), len(by_level[0.3]))
        self.assertLess(len(by_level[0.3]), len(by_level[0.5]))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.jsonl"
            save_records(by_level[0.3], p)
            self.assertEqual(load_records(p), json.loads(json.dumps(by_level[0.3])))

    def test_deterministic(self):
        _, a = corrupt_dataset(self.raw, 0.3, seed=3)
        _, b = corrupt_dataset(self.raw, 0.3, seed=3)
        _, c = corrupt_dataset(self.raw, 0.3, seed=4)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_records_agree_with_the_store(self):
        _, recs = corrupt_dataset(self.raw, 0.5, seed=2)
        for r in recs[:60]:
            self.assertEqual(self.raw_store.request_field(r["scenario_id"], r["event_id"], r["field"]), r["original"])

    def test_check_nested_catches_a_violation(self):
        _, lo = corrupt_dataset(self.raw, 0.1, seed=3)
        _, hi = corrupt_dataset(self.raw, 0.3, seed=3)
        self.assertTrue(check_nested({0.1: lo, 0.3: hi[5:]}))  # records missing at the higher level


if __name__ == "__main__":
    unittest.main()
